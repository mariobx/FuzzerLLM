import json
import re
import sys
from collections.abc import Callable
from dataclasses import asdict, is_dataclass
from pathlib import Path
from typing import Any

import typer

from fuzzer_llm.ingestion.range_violation import analyze_project_range_violations
from fuzzer_llm.remediation.patch_verifier import verify_c_patch_against_pov
from fuzzer_llm.remediation.root_cause_analyzer import analyze_crash_root_cause
from fuzzer_llm.verification.bandit_scheduler import (
    TargetTelemetryState,
    allocate_bandit_cores,
)
from fuzzer_llm.verification.branch_magic_extractor import (
    extract_branch_constraints,
    synthesize_branch_seeds,
)
from fuzzer_llm.verification.cmin_seed_ranker import rank_corpus_seeds
from fuzzer_llm.verification.crash_to_sarif import build_crash_sarif
from fuzzer_llm.verification.crash_validator import CrashValidation
from fuzzer_llm.verification.exploitability_matrix import assess_crash_exploitability
from fuzzer_llm.verification.false_crash_guard import (
    check_false_crash_risks,
    is_low_false_crash_risk,
)
from fuzzer_llm.verification.false_crash_reducer import analyze_crash_context
from fuzzer_llm.verification.g2fuzz_generator import run_g2fuzz_boost
from fuzzer_llm.verification.seed_synth import (
    run_seed_generator_in_bwrap,
    validate_seed_generator_ast,
)

app = typer.Typer()

STREAM_OPT = typer.Option(
    False,
    "--stream",
    help="Emit JSONL progress lines before final result",
)

_ALLOWED_COMPILERS = {"clang", "clang++", "gcc", "g++"}


def _to_dict(obj: Any) -> Any:
    """Recursively convert dataclasses or Pydantic models to dict."""
    if is_dataclass(obj) or hasattr(obj, "model_dump"):
        return asdict(obj) if is_dataclass(obj) else obj.model_dump()
    if isinstance(obj, list):
        return [_to_dict(i) for i in obj]
    if isinstance(obj, dict):
        return {k: _to_dict(v) for k, v in obj.items()}
    return obj


def _emit_progress(
    emit_progress: Callable[[dict[str, Any]], None] | None,
    *,
    target_id: str,
    stage: str,
    message: str,
) -> None:
    """Stream a clean JSONL progress event (no-op when not streaming)."""
    if emit_progress:
        emit_progress({
            "event": "progress",
            "target_id": target_id,
            "stage": stage,
            "message": message,
            "cov_before": 0,
            "cov_after": None,
            "done": False,
        })


def handle_bridge_request(
    req: dict[str, Any], *, emit_progress: Callable[[dict[str, Any]], None] | None = None
) -> dict[str, Any]:
    """
    Main dispatcher for the Arena Bridge.
    Processes JSON requests from the Rust Arena process.
    """
    action = req.get("action")

    try:
        if action == "false_crash_check":
            language = str(req.get("language", "python"))
            harness_path = Path(req.get("harness_path", ""))
            if not harness_path.exists():
                return {"ok": False, "error": f"harness_path {harness_path} does not exist"}

            code = harness_path.read_text(encoding="utf-8")
            risks = check_false_crash_risks(language, code)
            low = is_low_false_crash_risk(risks)
            return {
                "ok": True,
                "low_risk": low,
                "risks": [_to_dict(r) for r in risks],
                "error": None,
            }

        elif action == "export_sarif":
            crashes = req.get("crashes", [])
            out_path_str = req.get("out_path")
            validations: list[dict[str, Any]] = []

            for c in crashes:
                # Map dict to CrashValidation fields with safe defaults
                val = CrashValidation(
                    bundle_dir=str(c.get("bundle_dir", "")),
                    signature_hash=str(c.get("signature_hash", "")),
                    error_kind=str(c.get("error_kind", "unknown")),
                    top_frame_location=str(c.get("top_frame_location", "")),
                    origin=c.get("origin", "unknown"),
                    confidence=c.get("confidence", "low"),
                    is_likely_false_positive=bool(c.get("is_likely_false_positive", False)),
                    reasons=list(c.get("reasons", [])),
                    minimized_artifact=str(c.get("minimized_artifact", "")),
                    minimized_size_bytes=int(c.get("minimized_size_bytes", 0)),
                )
                validations.append(asdict(val))

            sarif = build_crash_sarif(validations)

            if out_path_str:
                out_path = Path(out_path_str)
                out_path.parent.mkdir(parents=True, exist_ok=True)
                with open(out_path, "w", encoding="utf-8") as f:
                    json.dump(sarif, f, indent=2)

            return {
                "ok": True,
                "sarif_path": str(out_path_str) if out_path_str else None,
                "sarif": sarif,
                "error": None,
            }

        elif action == "triage_false_crash":
            stack_trace = str(req.get("stack_trace", ""))
            error_kind = str(req.get("error_kind", ""))
            language = str(req.get("language", "c"))

            harness_code = str(req.get("harness_code", ""))
            if not harness_code:
                harness_path = req.get("harness_path")
                if harness_path:
                    hp = Path(harness_path)
                    if hp.exists():
                        harness_code = hp.read_text(encoding="utf-8", errors="replace")

            target_source = str(req.get("target_source", ""))
            if not target_source:
                target_path = req.get("target_path")
                if target_path:
                    tp = Path(target_path)
                    if tp.exists():
                        target_source = tp.read_text(encoding="utf-8", errors="replace")

            verdict = analyze_crash_context(
                stack_trace=stack_trace,
                harness_code=harness_code,
                target_source=target_source,
                error_kind=error_kind,
                language=language,
            )
            return {"ok": True, "error": None, **verdict.to_dict()}

        elif action == "exploit_advisory":
            assessment = assess_crash_exploitability(
                crash_id=str(req.get("crash_id", "unknown")),
                error_kind=str(req.get("error_kind", "unknown")),
                raw_stderr=str(req.get("raw_stderr", "")),
                sanitizer=str(req.get("sanitizer", "asan")),
            )
            advisory_md = assessment.to_advisory_markdown(
                target_name=str(req.get("target_name", "target")),
                pov_sha256=str(req.get("pov_sha256", "")),
                stack_excerpt=str(req.get("stack_excerpt", "")),
            )
            return {
                "ok": True,
                "error": None,
                **assessment.to_dict(),
                "advisory_markdown": advisory_md,
            }

        elif action == "bandit_schedule":
            raw_targets = req.get("targets") or []
            states = [
                TargetTelemetryState(
                    target_id=str(t.get("target_id", f"t{i}")),
                    current_cores=int(t.get("current_cores", 1)),
                    execs_total=int(t.get("execs_total", 0)),
                    execs_per_sec=float(t.get("execs_per_sec", 0.0)),
                    cov_edges=int(t.get("cov_edges", 0)),
                    recent_edge_gain=int(t.get("recent_edge_gain", 0)),
                    plateau_secs=float(t.get("plateau_secs", 0.0)),
                    crashes_found=int(t.get("crashes_found", 0)),
                    static_roi_score=float(t.get("static_roi_score", 1.0)),
                    pulls=int(t.get("pulls", 1)),
                )
                for i, t in enumerate(raw_targets)
            ]
            total_cores = int(req.get("total_cores", max(1, len(states))))
            total_rounds = int(req.get("total_rounds", 10))
            report = allocate_bandit_cores(states, total_cores, total_rounds=total_rounds)
            return {"ok": True, "error": None, **report.to_dict()}

        elif action == "verify_patch":
            if not bool(
                req.get("dangerously_execute_created_code") or req.get("dangerously_execute")
            ):
                return {
                    "ok": False,
                    "error": "verify_patch requires dangerously_execute_created_code=true",
                }

            source_dir = Path(req["source_dir"])
            pov_path = Path(req["pov_path"])
            language = str(req.get("language", "c"))

            patch_diff = str(req.get("patch_diff", ""))
            if not patch_diff:
                patch_path = req.get("patch_path")
                if patch_path:
                    pp = Path(patch_path)
                    if pp.exists():
                        patch_diff = pp.read_text(encoding="utf-8", errors="replace")

            harness_relpath = str(req.get("harness_relpath", "harness.c"))

            kwargs: dict[str, Any] = {
                "source_dir": source_dir,
                "harness_relpath": harness_relpath,
                "pov_path": pov_path,
                "patch_diff": patch_diff,
                "dangerously_execute_created_code": True,
            }

            compiler = req.get("compile_cmd")
            if compiler is not None:
                if not isinstance(compiler, str) or compiler not in _ALLOWED_COMPILERS:
                    return {"ok": False, "error": "unsupported compiler"}
                kwargs["compiler"] = compiler

            if req.get("harness_path"):
                kwargs["extra_c_files"] = [req["harness_path"]]

            regression_corpus_dir = req.get("regression_corpus_dir")
            if regression_corpus_dir is not None:
                if isinstance(regression_corpus_dir, (str, Path)):
                    d = Path(regression_corpus_dir)
                    if d.is_dir():
                        kwargs["regression_inputs"] = [
                            p for p in sorted(d.iterdir()) if p.is_file() and not p.is_symlink()
                        ]
                elif isinstance(regression_corpus_dir, list):
                    kwargs["regression_inputs"] = [Path(p) for p in regression_corpus_dir]

            result = verify_c_patch_against_pov(**kwargs)
            return {"ok": True, "error": None, **_to_dict(result)}

        elif action == "ai_boost":
            # HARD SECURITY GATE: accept both flag spellings, refuse everything else.
            if not bool(
                req.get("dangerously_execute_created_code") or req.get("dangerously_execute")
            ):
                return {
                    "ok": False,
                    "target_id": str(req.get("target_id", "")),
                    "mode": str(req.get("mode", "seeds")),
                    "seeds_added": [],
                    "evolved_harness": None,
                    "cov_before": 0,
                    "cov_after": None,
                    "error": "ai_boost requires dangerously_execute_created_code=true",
                }

            mode = req.get("mode", "seeds")
            target_id = str(req.get("target_id", ""))

            if mode == "seeds":
                corpus_dir = Path(req.get("corpus_dir", ""))
                script_src = req.get("script_src")

                if not corpus_dir.exists():
                    corpus_dir.mkdir(parents=True, exist_ok=True)

                if script_src:
                    # Backward-compatible custom-generator path.
                    if emit_progress:
                        emit_progress({
                            "event": "progress",
                            "stage": "seed_synth",
                            "message": "Validating AST",
                            "cov_before": 0,
                            "cov_after": 0,
                            "done": False,
                        })

                    errors = validate_seed_generator_ast(script_src)
                    if errors:
                        return {
                            "ok": False,
                            "error": f"AST validation failed: {', '.join(errors)}",
                        }

                    if emit_progress:
                        emit_progress({
                            "event": "progress",
                            "stage": "seed_synth",
                            "message": "Running seed generator in bwrap",
                            "cov_before": 0,
                            "cov_after": 0,
                            "done": False,
                        })

                    res = run_seed_generator_in_bwrap(script_src, corpus_dir)
                    if not res.ok:
                        return {"ok": False, "error": res.error}

                    return {
                        "ok": True,
                        "target_id": target_id,
                        "mode": mode,
                        "seeds_added": res.seed_files,
                        "evolved_harness": None,
                        "cov_before": 0,
                        "cov_after": 0,  # Placeholder as per spec requirements
                    }

                # Real live Arena UI Boost click: full G2FUZZ pipeline.
                max_seeds = int(req.get("max_seeds", 24))
                blockers = list(req.get("uncovered_blockers") or [])

                _emit_progress(
                    emit_progress,
                    target_id=target_id,
                    stage="g2fuzz_synth",
                    message="Synthesizing G2FUZZ generator for uncovered blockers",
                )

                res = run_g2fuzz_boost(
                    target_id=target_id,
                    corpus_dir=corpus_dir,
                    blockers=blockers,
                    dangerously_execute_created_code=True,
                    max_seeds=max_seeds,
                )

                _emit_progress(
                    emit_progress,
                    target_id=target_id,
                    stage="g2fuzz_synth",
                    message=(
                        "G2FUZZ boost complete: "
                        f"{res.unique_seeds_added} unique seeds added"
                    ),
                )

                return {
                    "ok": res.ok,
                    "target_id": target_id,
                    "mode": mode,
                    "seeds_added": [s.filename for s in res.seeds],
                    "evolved_harness": None,
                    "cov_before": 0,
                    "cov_after": None,
                    "error": res.error,
                }

            elif mode == "evolve":
                bundle_dir = Path(req.get("bundle_dir", ""))
                harness_filename = str(req.get("harness_filename", "harness.py"))

                if not bundle_dir.exists():
                    return {"ok": False, "error": f"bundle_dir {bundle_dir} not found"}

                corpus_dir = Path(req.get("corpus_dir") or (bundle_dir / "corpus"))
                corpus_dir.mkdir(parents=True, exist_ok=True)

                _emit_progress(
                    emit_progress,
                    target_id=target_id,
                    stage="range_analysis",
                    message=f"Scanning {bundle_dir} for range violations",
                )

                profile = analyze_project_range_violations(bundle_dir)

                if profile.dictionary_tokens:
                    dict_path = bundle_dir / "range_hints.dict"
                    dict_path.write_text(
                        "".join(f'"{token}"\n' for token in profile.dictionary_tokens),
                        encoding="utf-8",
                    )

                added_range_seeds: list[str] = []
                for idx, seed in enumerate(profile.priority_seeds):
                    if not seed:
                        continue
                    seed_path = corpus_dir / f"range_seed_{idx:04d}.bin"
                    seed_path.write_bytes(bytes(seed))
                    added_range_seeds.append(seed_path.name)

                blockers: list[dict[str, Any]] = list(req.get("uncovered_blockers") or [])
                for hint in profile.hints:
                    blockers.append(hint.to_dict())

                max_seeds = int(req.get("max_seeds", 24))

                _emit_progress(
                    emit_progress,
                    target_id=target_id,
                    stage="g2fuzz_synth",
                    message=(
                        "Synthesizing G2FUZZ generator from "
                        f"{len(blockers)} blocker/range hints"
                    ),
                )

                res = run_g2fuzz_boost(
                    target_id=target_id,
                    corpus_dir=corpus_dir,
                    blockers=blockers,
                    dangerously_execute_created_code=True,
                    max_seeds=max_seeds,
                )

                _emit_progress(
                    emit_progress,
                    target_id=target_id,
                    stage="g2fuzz_synth",
                    message=(
                        "G2FUZZ boost complete: "
                        f"{res.unique_seeds_added} unique seeds added"
                    ),
                )

                return {
                    "ok": res.ok,
                    "target_id": target_id,
                    "mode": mode,
                    "seeds_added": added_range_seeds + [s.filename for s in res.seeds],
                    "evolved_harness": str(bundle_dir / harness_filename),
                    "cov_before": 0,
                    "cov_after": None,
                    "error": res.error,
                }

            else:
                return {"ok": False, "error": f"unknown mode: {mode}"}

        elif action == "root_cause":
            raw_stderr = str(req.get("raw_stderr", ""))
            source_code = str(req.get("source_code", ""))
            source_path = req.get("source_path")
            language = str(req.get("language", "c"))
            error_kind = str(req.get("error_kind", ""))

            if not source_code and source_path:
                try:
                    sp = Path(str(source_path))
                    if sp.exists():
                        source_code = sp.read_text(encoding="utf-8", errors="ignore")[:131072]
                except OSError:
                    source_code = ""

            diag = analyze_crash_root_cause(
                raw_stderr,
                source_code=source_code,
                language=language,
                error_kind=error_kind,
            )
            return {"ok": True, "error": None, **diag.to_dict(), "markdown": diag.to_markdown()}

        elif action == "rank_seeds":
            corpus_dir = Path(str(req.get("corpus_dir", "")))
            rep = rank_corpus_seeds(corpus_dir)
            return {"ok": True, "error": None, **rep.to_dict()}

        elif action == "branch_seeds":
            source_files = [Path(str(p)) for p in (req.get("source_files") or [])][:16]
            corpus_dir = Path(str(req.get("corpus_dir", "")))
            max_seeds = max(1, min(64, int(req.get("max_seeds", 32))))

            all_constraints = []
            for sf in source_files:
                try:
                    if sf.exists() and sf.is_file():
                        text = sf.read_text(encoding="utf-8", errors="replace")[:131072]
                        all_constraints.extend(
                            extract_branch_constraints(text, file_path=str(sf))
                        )
                except OSError:
                    continue

            seeds = synthesize_branch_seeds(all_constraints, max_seeds=max_seeds)

            corpus_dir.mkdir(parents=True, exist_ok=True)

            written_names: list[str] = []
            for seed in seeds:
                safe_name = re.sub(r"[^A-Za-z0-9_.-]", "_", seed.name[:48])
                fname = f"branch_{safe_name}_{seed.sha256[:8]}.bin"
                (corpus_dir / fname).write_bytes(seed.payload)
                written_names.append(fname)

            return {
                "ok": True,
                "error": None,
                "corpus_dir": str(corpus_dir),
                "constraints_found": len(all_constraints),
                "seeds_written": len(written_names),
                "seed_filenames": written_names,
            }

        else:
            return {"ok": False, "error": f"unknown action: {action}"}

    except Exception as e:
        return {"ok": False, "error": f"Internal bridge error: {str(e)}"}


@app.command()
def arena_bridge_command(stream: bool = STREAM_OPT) -> None:
    """
    CLI entry point for the Arena Bridge.
    Reads JSON from stdin and writes JSON to stdout.
    """
    try:
        input_data = sys.stdin.read()
        if not input_data.strip():
            return

        req = json.loads(input_data)

        def progress_callback(p: dict[str, Any]) -> None:
            if stream:
                sys.stdout.write(json.dumps(p) + "\n")
                sys.stdout.flush()

        result = handle_bridge_request(req, emit_progress=progress_callback)

        if stream:
            final_payload = {"event": "result", **result}
            sys.stdout.write(json.dumps(final_payload) + "\n")
        else:
            sys.stdout.write(json.dumps(result) + "\n")
        sys.stdout.flush()

    except Exception as e:
        error_resp = {"ok": False, "error": f"Fatal bridge error: {str(e)}"}
        sys.stdout.write(json.dumps(error_resp) + "\n")
        sys.stdout.flush()
        sys.exit(1)


if __name__ == "__main__":
    app()
