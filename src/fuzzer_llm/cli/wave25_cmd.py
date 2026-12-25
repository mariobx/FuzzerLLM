"""Wave 25 CLI commands: concolic-solve, cmin-set-cover, verify-c-patch, seed-lineage, stat-compare, coverage-ceiling, campaign-report."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Literal

import typer

from fuzzer_llm.export.fuzzing_campaign_report import (
    CampaignFindingSummary,
    CampaignReportInput,
    generate_campaign_report,
)
from fuzzer_llm.verification.concolic_constraint_solver import (
    BufferConstraint,
    ConstraintKind,
    solve_buffer_constraints,
)
from fuzzer_llm.verification.corpus_seed_lineage import (
    SeedLineageNode,
    analyze_seed_lineage,
)
from fuzzer_llm.verification.coverage_guided_minimizer import (
    SeedCoverageProfile,
    minimize_corpus_set_cover,
)
from fuzzer_llm.verification.differential_patch_harness import (
    verify_c_security_patch,
)
from fuzzer_llm.verification.fuzzbench_telemetry_exporter import (
    compare_fuzzer_trials,
)
from fuzzer_llm.verification.harness_coverage_estimator import (
    estimate_directory_coverage_ceiling,
    estimate_source_complexity,
)

# Module-level typer.Option / typer.Argument constants (Ruff B008).
CONSTRAINTS_JSON_OPT = typer.Option(
    ...,
    "--constraints-json",
    help="Path to JSON list of constraint objects.",
)
BASE_LENGTH_OPT = typer.Option(16, "--base-length", help="Base buffer length.")
OUT_SEED_OPT = typer.Option(None, "--out-seed", help="Write solved payload bytes here.")
JSON_OPT = typer.Option(False, "--json", help="Emit JSON output.")

PROFILES_JSON_OPT = typer.Option(
    ...,
    "--profiles-json",
    help="Path to JSON list of seed coverage profiles.",
)
PREFER_SPEED_OPT = typer.Option(False, "--prefer-speed", help="Prefer faster seeds.")

PRE_PATCH_OPT = typer.Option(..., "--pre-patch", help="Pre-patch source file.")
POST_PATCH_OPT = typer.Option(..., "--post-patch", help="Post-patch source file.")
POC_SEED_OPT = typer.Option(..., "--poc-seed", help="PoC seed file.")
BENIGN_DIR_OPT = typer.Option(None, "--benign-dir", help="Directory of benign seeds.")
LANGUAGE_OPT = typer.Option("c", "--language", help="Language: c or cpp.")
TIMEOUT_OPT = typer.Option(15.0, "--timeout", help="Timeout in seconds.")
DANGEROUSLY_OPT = typer.Option(
    False,
    "--dangerously-execute-created-code",
    help="Allow compiling/executing generated C code.",
)

NODES_JSON_OPT = typer.Option(
    ...,
    "--nodes-json",
    help="Path to JSON list of seed lineage nodes.",
)
MERMAID_OPT = typer.Option(False, "--mermaid", help="Emit Mermaid diagram.")

TRIALS_JSON_OPT = typer.Option(
    ...,
    "--trials-json",
    help="Path to JSON object with fuzzer trial scores.",
)
ALPHA_OPT = typer.Option(0.05, "--alpha", help="Significance level for Mann-Whitney U test.")

TARGET_PATH_OPT = typer.Option(..., "--target-path", help="Target source file or directory.")
INPUT_JSON_OPT = typer.Option(..., "--input-json", help="Path to campaign report JSON spec.")
OUT_DIR_OPT = typer.Option(None, "--out-dir", help="Directory to write report artifacts.")


def _parse_value(raw: Any) -> bytes | int:
    """Convert a JSON value to bytes or int for BufferConstraint."""
    if isinstance(raw, str):
        if raw.startswith("0x"):
            return bytes.fromhex(raw[2:])
        return raw.encode("utf-8")
    if isinstance(raw, int):
        return raw
    raise ValueError(f"Unsupported constraint value type: {type(raw)!r}")


def _load_constraints(path: Path) -> list[BufferConstraint]:
    data = json.loads(path.read_text(encoding="utf-8"))
    out: list[BufferConstraint] = []
    for obj in data:
        kind: ConstraintKind = obj["kind"]
        out.append(
            BufferConstraint(
                kind=kind,
                offset=int(obj.get("offset", 0)),
                value=_parse_value(obj.get("value", 0)),
                span_start=int(obj.get("span_start", 0)),
                span_end=obj.get("span_end"),
            )
        )
    return out


def _load_profiles(path: Path) -> list[SeedCoverageProfile]:
    data = json.loads(path.read_text(encoding="utf-8"))
    out: list[SeedCoverageProfile] = []
    for obj in data:
        out.append(
            SeedCoverageProfile(
                seed_id=str(obj["seed_id"]),
                size_bytes=int(obj["size_bytes"]),
                covered_edges=frozenset(obj.get("covered_edges", [])),
                exec_time_us=float(obj.get("exec_time_us", 100.0)),
            )
        )
    return out


def _load_lineage_nodes(path: Path) -> list[SeedLineageNode]:
    data = json.loads(path.read_text(encoding="utf-8"))
    out: list[SeedLineageNode] = []
    for obj in data:
        out.append(
            SeedLineageNode(
                seed_id=str(obj["seed_id"]),
                parent_id=obj.get("parent_id"),
                operator=str(obj.get("operator", "initial")),
                new_edges=int(obj.get("new_edges", 0)),
                is_crash=bool(obj.get("is_crash", False)),
                size_bytes=int(obj.get("size_bytes", 0)),
            )
        )
    return out


def concolic_solve_command(
    constraints_json: Path = CONSTRAINTS_JSON_OPT,
    base_length: int = BASE_LENGTH_OPT,
    out_seed: Path | None = OUT_SEED_OPT,
    json_out: bool = JSON_OPT,
) -> None:
    """Solve buffer constraints and optionally write the solved payload."""
    try:
        constraints = _load_constraints(constraints_json)
        solved = solve_buffer_constraints(constraints, base_length=base_length)
        if out_seed is not None:
            out_seed.write_bytes(solved.payload)
        if json_out:
            typer.echo(json.dumps(solved.to_dict(), indent=2))
        else:
            typer.echo(
                f"satisfiable={solved.satisfiable} "
                f"size_bytes={len(solved.payload)} "
                f"payload_hex={solved.payload_hex}"
            )
    except typer.Exit:
        raise
    except Exception as exc:
        raise typer.Exit(code=1) from exc


def cmin_set_cover_command(
    profiles_json: Path = PROFILES_JSON_OPT,
    prefer_speed: bool = PREFER_SPEED_OPT,
    json_out: bool = JSON_OPT,
) -> None:
    """Minimize a seed corpus via set-cover."""
    try:
        profiles = _load_profiles(profiles_json)
        rep = minimize_corpus_set_cover(profiles, prefer_speed=prefer_speed)
        if json_out:
            typer.echo(json.dumps(rep.to_dict(), indent=2))
        else:
            typer.echo(rep.to_markdown())
    except typer.Exit:
        raise
    except Exception as exc:
        raise typer.Exit(code=1) from exc


def verify_c_patch_command(
    pre_patch: Path = PRE_PATCH_OPT,
    post_patch: Path = POST_PATCH_OPT,
    poc_seed: Path = POC_SEED_OPT,
    benign_dir: Path | None = BENIGN_DIR_OPT,
    language: Literal["c", "cpp"] = LANGUAGE_OPT,
    timeout: float = TIMEOUT_OPT,
    dangerously_execute_created_code: bool = DANGEROUSLY_OPT,
    json_out: bool = JSON_OPT,
) -> None:
    """Verify a C security patch via differential replay."""
    if not dangerously_execute_created_code:
        typer.echo(
            "Refusing to compile/execute C patch verification "
            "without --dangerously-execute-created-code."
        )
        raise typer.Exit(code=2)
    try:
        benign_seeds: list[bytes] = []
        if benign_dir is not None:
            for p in sorted(benign_dir.iterdir()):
                if p.is_file():
                    benign_seeds.append(p.read_bytes())
        rep = verify_c_security_patch(
            pre_patch_source=pre_patch.read_text(encoding="utf-8"),
            post_patch_source=post_patch.read_text(encoding="utf-8"),
            poc_seed=poc_seed.read_bytes(),
            benign_seeds=benign_seeds,
            language=language,
            timeout_secs=timeout,
            dangerously_execute_created_code=True,
        )
        if json_out:
            typer.echo(json.dumps(rep.to_dict(), indent=2))
        else:
            typer.echo(rep.to_markdown())
        raise typer.Exit(code=0 if rep.verdict == "PATCH_VERIFIED" else 1)
    except typer.Exit:
        raise
    except Exception as exc:
        raise typer.Exit(code=1) from exc


def seed_lineage_command(
    nodes_json: Path = NODES_JSON_OPT,
    mermaid: bool = MERMAID_OPT,
    json_out: bool = JSON_OPT,
) -> None:
    """Analyze seed lineage and emit JSON, Mermaid, or summary text."""
    try:
        nodes = _load_lineage_nodes(nodes_json)
        rep = analyze_seed_lineage(nodes)
        if json_out:
            typer.echo(json.dumps(rep.to_dict(), indent=2))
        elif mermaid:
            typer.echo(rep.to_mermaid())
        else:
            typer.echo(
                f"total_seeds={rep.total_seeds} "
                f"root_count={rep.root_count} "
                f"crash_count={rep.crash_count} "
                f"max_depth={rep.max_depth} "
                f"most_productive_root={rep.most_productive_root}"
            )
    except typer.Exit:
        raise
    except Exception as exc:
        raise typer.Exit(code=1) from exc


def stat_compare_command(
    trials_json: Path = TRIALS_JSON_OPT,
    alpha: float = ALPHA_OPT,
    json_out: bool = JSON_OPT,
) -> None:
    """Compare two fuzzer trial score arrays via Mann-Whitney U + Vargha-Delaney A12."""
    try:
        data = json.loads(trials_json.read_text(encoding="utf-8"))
        comp = compare_fuzzer_trials(
            benchmark=str(data["benchmark"]),
            fuzzer_a=str(data["fuzzer_a"]),
            scores_a=[float(x) for x in data["scores_a"]],
            fuzzer_b=str(data["fuzzer_b"]),
            scores_b=[float(x) for x in data["scores_b"]],
            alpha=alpha,
        )
        if json_out:
            typer.echo(json.dumps(comp.to_dict(), indent=2))
        else:
            typer.echo(comp.to_markdown())
    except typer.Exit:
        raise
    except Exception as exc:
        raise typer.Exit(code=1) from exc


def coverage_ceiling_command(
    target_path: Path = TARGET_PATH_OPT,
    json_out: bool = JSON_OPT,
) -> None:
    """Estimate the maximum reachable coverage ceiling for a target."""
    try:
        if target_path.is_dir():
            rep = estimate_directory_coverage_ceiling(target_path)
            if json_out:
                typer.echo(json.dumps(rep.to_dict(), indent=2))
            else:
                typer.echo(rep.to_markdown())
        else:
            est = estimate_source_complexity(
                target_path.read_text(encoding="utf-8"), file_path=str(target_path)
            )
            if json_out:
                typer.echo(json.dumps(est.to_dict(), indent=2))
            else:
                typer.echo(
                    f"lines_of_code={est.lines_of_code} "
                    f"decision_points={est.decision_points} "
                    f"cyclomatic_complexity={est.cyclomatic_complexity} "
                    f"estimated_edges={est.estimated_edges} "
                    f"difficulty_tier={est.difficulty_tier}"
                )
    except typer.Exit:
        raise
    except Exception as exc:
        raise typer.Exit(code=1) from exc


def campaign_report_command(
    input_json: Path = INPUT_JSON_OPT,
    out_dir: Path | None = OUT_DIR_OPT,
    json_out: bool = JSON_OPT,
) -> None:
    """Generate a fuzzing campaign report from a JSON spec."""
    try:
        data = json.loads(input_json.read_text(encoding="utf-8"))
        findings: tuple[CampaignFindingSummary, ...] = tuple(
            CampaignFindingSummary(
                crash_id=str(f["crash_id"]),
                target=str(f["target"]),
                cwe_id=str(f["cwe_id"]),
                cvss_score=float(f["cvss_score"]),
                exploitability=str(f["exploitability"]),
                summary=str(f["summary"]),
            )
            for f in data.get("findings", [])
        )
        verdict_raw = str(data["sla_verdict"])
        if verdict_raw not in ("PASS", "WARN", "BLOCK_RELEASE"):
            raise ValueError(f"invalid sla_verdict: {verdict_raw}")
        sla_verdict: Literal["PASS", "WARN", "BLOCK_RELEASE"] = verdict_raw  # type: ignore[assignment]
        spec = CampaignReportInput(
            campaign_name=str(data["campaign_name"]),
            sla_verdict=sla_verdict,
            total_execs=int(data["total_execs"]),
            peak_edges=int(data["peak_edges"]),
            corpus_size=int(data["corpus_size"]),
            duration_secs=float(data["duration_secs"]),
            findings=findings,
            coverage_delta_pct=(
                float(data["coverage_delta_pct"])
                if data.get("coverage_delta_pct") is not None
                else None
            ),
            statistical_winner=(
                str(data["statistical_winner"])
                if data.get("statistical_winner") is not None
                else None
            ),
            statistical_p_value=(
                float(data["statistical_p_value"])
                if data.get("statistical_p_value") is not None
                else None
            ),
            recommendations=tuple(str(r) for r in data.get("recommendations", [])),
        )
        rep = generate_campaign_report(spec)
        if out_dir is not None:
            rep.write(out_dir)
        if json_out:
            typer.echo(json.dumps(rep.to_dict(), indent=2))
        else:
            typer.echo(rep.markdown)
    except typer.Exit:
        raise
    except Exception as exc:
        raise typer.Exit(code=1) from exc
