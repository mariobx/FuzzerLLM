from __future__ import annotations

import contextlib
import re
import sys
from pathlib import Path
from typing import Annotated

import typer

from fuzzer_llm.cli.verify_cmd import (
    _detect_bundle_language,
    _extract_python_code,
    _find_bundle_dirs,
)
from fuzzer_llm.system_config import SYSTEM_CONFIG
from fuzzer_llm.verification.coverage_feedback import build_coverage_mutation_plan
from fuzzer_llm.verification.evolve_loop import EvolutionResult, evolve_harness
from fuzzer_llm.verification.fake_def_guard import check_fake_definitions
from fuzzer_llm.verification.runtime_feedback import (
    diagnose_smoke_result,
    format_runtime_feedback_for_repair,
)
from fuzzer_llm.verification.sandbox import SandboxPolicy
from fuzzer_llm.verification.seed_synth import run_seed_generator_in_bwrap
from fuzzer_llm.verification.smoke_runner import SmokeResult, run_smoke_verification
from fuzzer_llm.verification.uncovered_lines import (
    collect_python_coverage_gaps,
    format_gap_prompt_block,
)

_SEED_FORBIDDEN = (
    "os, subprocess, socket, urllib, http, shutil, eval, exec, __import__"
)

_HARNESS_BY_LANG = {
    "python": "atheris_harness.py",
    "c": "fuzz_target.c",
    "cpp": "fuzz_target.cc",
    "rust": "fuzz_target.rs",
    "go": "fuzz_target_test.go",
    "js": "fuzz_target.js",
    "ts": "fuzz_target.ts",
    "kotlin": "fuzz_target.kt",
    "swift": "fuzz_target.swift",
}


def _find_harness_file(bundle_dir: Path, lang: str) -> str | None:
    """Locate the harness source file for a given language."""
    if lang == "python":
        return "atheris_harness.py"
    if lang == "c":
        return "fuzz_target.c"
    if lang == "cpp":
        return "fuzz_target.cc"
    if lang == "rust":
        candidates = [
            bundle_dir / "fuzz_target.rs",
            bundle_dir / "fuzz_target.cpp",
        ]
        for path in candidates:
            if path.is_file():
                return str(path.relative_to(bundle_dir))
        for pattern in ("fuzz_*.rs", "fuzz/fuzz_targets/*.rs"):
            matches = sorted(bundle_dir.glob(pattern))
            if matches:
                return str(matches[0].relative_to(bundle_dir))
        return None
    if lang == "go":
        candidates = [
            bundle_dir / "fuzz_target_test.go",
            bundle_dir / "fuzz_target.go",
        ]
        for path in candidates:
            if path.is_file():
                return str(path.relative_to(bundle_dir))
        matches = sorted(bundle_dir.glob("*_test.go"))
        if matches:
            return str(matches[0].relative_to(bundle_dir))
        return None
    if lang == "js":
        candidates = [
            bundle_dir / "fuzz_target.js",
            bundle_dir / "harness/fuzz_target.js",
        ]
        for path in candidates:
            if path.is_file():
                return str(path.relative_to(bundle_dir))
        for pattern in ("fuzz_*.js", "harness/fuzz_*.js"):
            matches = sorted(bundle_dir.glob(pattern))
            if matches:
                return str(matches[0].relative_to(bundle_dir))
        return None
    if lang == "ts":
        candidates = [
            bundle_dir / "fuzz_target.ts",
            bundle_dir / "harness/fuzz_target.ts",
        ]
        for path in candidates:
            if path.is_file():
                return str(path.relative_to(bundle_dir))
        for pattern in ("fuzz_*.ts", "harness/fuzz_*.ts"):
            matches = sorted(bundle_dir.glob(pattern))
            if matches:
                return str(matches[0].relative_to(bundle_dir))
        return None
    if lang == "kotlin":
        candidates = [
            bundle_dir / "fuzz_target.kt",
            bundle_dir / "harness/fuzz_target.kt",
        ]
        for path in candidates:
            if path.is_file():
                return str(path.relative_to(bundle_dir))
        for pattern in ("*.kt", "harness/*.kt"):
            matches = sorted(bundle_dir.glob(pattern))
            if matches:
                return str(matches[0].relative_to(bundle_dir))
        return None
    if lang == "swift":
        candidates = [
            bundle_dir / "fuzz_target.swift",
            bundle_dir / "harness/fuzz_target.swift",
        ]
        for path in candidates:
            if path.is_file():
                return str(path.relative_to(bundle_dir))
        for pattern in ("*.swift", "harness/*.swift"):
            matches = sorted(bundle_dir.glob(pattern))
            if matches:
                return str(matches[0].relative_to(bundle_dir))
        return None
    return None


def _call_lm(lm: object, prompt: str) -> str | None:
    with contextlib.suppress(Exception):
        raw = lm(prompt)  # type: ignore[operator]
        if isinstance(raw, list):
            return str(raw[0]) if raw else None
        return str(raw)
    return None


def _synthesize_seed_script(lm: object, harness_hint: str = "") -> str | None:
    prompt = (
        "Write a single pure-stdlib Python module defining "
        "generate_seeds(out_dir) that writes up to 16 diverse valid and edge-case seed files into "
        "Path(out_dir) (using pathlib.Path(out_dir) / 's_01.bin').\n"
        f"Hard rules: only stdlib imports; never use {_SEED_FORBIDDEN}; "
        "no network, no subprocesses, no filesystem writes outside out_dir.\n"
        "Output ONLY Python code inside a fenced code block."
        + (f"\n\nTarget harness context:\n{harness_hint[:1500]}" if harness_hint else "")
    )
    raw = _call_lm(lm, prompt)
    if raw is None:
        return None
    return _extract_python_code(raw)


def _extract_code_block(text: str, language: str) -> str | None:
    if language == "python":
        return _extract_python_code(text)

    fence_map = {
        "rust": r"rust|rs",
        "rs": r"rust|rs",
        "go": r"go|golang",
        "golang": r"go|golang",
        "js": r"js|javascript",
        "javascript": r"js|javascript",
        "ts": r"ts|typescript",
        "typescript": r"ts|typescript",
        "kotlin": r"kotlin|kt",
        "kt": r"kotlin|kt",
        "swift": r"swift",
    }
    fence_pattern = fence_map.get(language)
    if fence_pattern:
        pattern = (
            rf"```(?:{fence_pattern})\s*\n(.*?)```"
        )
        match = re.search(pattern, text, re.DOTALL)
        if match:
            block = match.group(1).strip()
            if block:
                return block

    stripped = text.strip()
    if stripped and "LLVMFuzzerTestOneInput" in stripped:
        return stripped
    return None


def _load_target_name(bdir: Path, lang: str) -> str:
    candidates = [
        bdir / "metadata" / "symbol.json",
        bdir / "reports" / "static_checks.json",
    ]
    for path in candidates:
        if not path.is_file():
            continue
        try:
            data = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if lang == "python":
            match = re.search(r'"name"\s*:\s*"([^"]+)"', data)
        else:
            match = re.search(r'"(?:name|target|function)"\s*:\s*"([^"]+)"', data)
        if match:
            return match.group(1)
    return ""


def register_evolve_cmd(app: typer.Typer) -> None:
    @app.command("evolve")
    def evolve_cmd(
        run_dir: Annotated[
            Path, typer.Argument(exists=True, file_okay=False, resolve_path=True)
        ],
        dangerously_execute_created_code: Annotated[
            bool,
            typer.Option(
                "--dangerously-execute-created-code/--no-execute",
                help="Allow executing LLM-created harness code.",
            ),
        ] = False,
        src_dir: Annotated[
            Path | None,
            typer.Option(
                "--src-dir",
                exists=True,
                file_okay=False,
                resolve_path=True,
                help="Target source tree (coverage gaps & read-only /src mount).",
            ),
        ] = None,
        generations: Annotated[int, typer.Option("--generations", min=1, max=10)] = 3,
        seconds: Annotated[int, typer.Option("--seconds", min=1, max=120)] = 5,
        limit: Annotated[int, typer.Option("--limit", min=0)] = 0,
        sandbox: Annotated[str, typer.Option("--sandbox")] = "bwrap",
        model: Annotated[str | None, typer.Option("--model")] = None,
        api_base: Annotated[str | None, typer.Option("--api-base")] = None,
        g2fuzz_seeds: Annotated[bool, typer.Option("--g2fuzz-seeds")] = False,
        python_bin: Annotated[str | None, typer.Option("--python-bin")] = None,
        max_mem_mb: Annotated[int, typer.Option("--max-mem-mb", min=1)] = 512,
    ) -> None:
        if not dangerously_execute_created_code:
            print(
                "[evolve] refusing to run: LLM-created code execution is "
                "disabled. Re-run with --dangerously-execute-created-code to "
                "acknowledge the risk.",
                file=sys.stderr,
            )
            raise typer.Exit(code=2)
        if not run_dir.is_dir():
            print(f"[evolve] run_dir not found: {run_dir}", file=sys.stderr)
            raise typer.Exit(code=2)
        if src_dir is None:
            print(
                "[evolve] --src-dir is required (coverage gaps & RO /src mount).",
                file=sys.stderr,
            )
            raise typer.Exit(code=2)

        bundle_dirs = _find_bundle_dirs(run_dir)
        if limit > 0:
            bundle_dirs = bundle_dirs[:limit]
        if not bundle_dirs:
            print(f"[evolve] no bundles found under {run_dir}", file=sys.stderr)
            return

        cfg = SYSTEM_CONFIG.resolve_stage_llm_config(
            "repair",
            model=model
            or SYSTEM_CONFIG.fuzzer_llm_model
            or SYSTEM_CONFIG.atheris_llm_model,
            api_base=api_base,
            max_tokens=4096,
            temperature=0.2,
        )
        lm = SYSTEM_CONFIG.build_dspy_lm(cfg)

        def _verify_fn(bdir: Path) -> SmokeResult:
            return run_smoke_verification(
                bdir,
                language=_detect_bundle_language(bdir),
                src_dir=src_dir,
                python_bin=python_bin,
                seconds=seconds,
                sandbox_mode=sandbox,
                policy=SandboxPolicy(
                    timeout_seconds=float(seconds), max_memory_mb=max_mem_mb
                ),
                use_dict=True,
            )

        def _gap_fn(bdir: Path) -> str:
            if _detect_bundle_language(bdir) == "python":
                return format_gap_prompt_block(
                    collect_python_coverage_gaps(
                        bdir,
                        src_dir,
                        python_bin=python_bin,
                        max_seeds=32,
                        timeout_seconds=max(5, seconds),
                    )
                )
            return (
                "C/C++ harness: libFuzzer coverage feedback will be used "
                "instead of Python line coverage."
            )

        def _mutate_fn(
            current_src: str, smoke_res: SmokeResult, gap_hint: str
        ) -> str | None:
            diag = diagnose_smoke_result(smoke_res)
            feedback = format_runtime_feedback_for_repair(smoke_res, diag)
            plan = build_coverage_mutation_plan(smoke_res)
            bundle_path = Path(smoke_res.bundle_dir)
            lang = _detect_bundle_language(bundle_path)
            is_python = lang == "python"

            if is_python:
                prompt = (
                    "Improve this atheris fuzz harness to increase coverage.\n\n"
                    "Current harness:\n"
                    f"{current_src}\n\n"
                    f"Runtime feedback:\n{feedback}\n\n"
                    f"Coverage gaps (uncovered lines):\n{gap_hint}\n\n"
                    f"Mutation plan:\n{plan.prompt_block}\n\n"
                    "Requirements:\n"
                    "- Target the uncovered lines above.\n"
                    "- Keep every target import inside "
                    "`with atheris.instrument_imports():`.\n"
                    "- Keep exception handling narrow (catch only what you expect).\n"
                    "- Output ONLY Python code inside a fenced code block."
                )
            else:
                entry_guard = (
                    "LLVMFuzzerTestOneInput"
                    if lang in ("c", "cpp", "swift")
                    else (
                        "fuzz_target!"
                        if lang == "rust"
                        else (
                            "func Fuzz"
                            if lang == "go"
                            else (
                                "function fuzz"
                                if lang in ("js", "ts")
                                else "fuzzerTestOneInput"
                            )
                        )
                    )
                )
                prompt = (
                    f"Improve this {lang} fuzz harness to increase coverage.\n\n"
                    "Current harness:\n"
                    f"{current_src}\n\n"
                    f"Runtime feedback:\n{feedback}\n\n"
                    f"Coverage gaps:\n{gap_hint}\n\n"
                    f"Mutation plan:\n{plan.prompt_block}\n\n"
                    "Requirements:\n"
                    "- Target the uncovered lines above.\n"
                    f"- Keep the {entry_guard} entry point intact.\n"
                    "- Keep exception handling narrow (catch only what you expect).\n"
                    "- Output ONLY code inside a fenced code block."
                )

            raw = _call_lm(lm, prompt)
            if raw is None:
                return None

            candidate = _extract_code_block(raw, lang)
            if candidate is None:
                return None

            if not is_python:
                entry_guards = {
                    "c": "LLVMFuzzerTestOneInput",
                    "cpp": "LLVMFuzzerTestOneInput",
                    "swift": "LLVMFuzzerTestOneInput",
                    "rust": "fuzz_target!",
                    "go": "func Fuzz",
                    "js": "function fuzz",
                    "ts": "function fuzz",
                    "kotlin": "fuzzerTestOneInput",
                }
                guard = entry_guards.get(lang)
                if guard is not None and guard not in candidate:
                    return None

            target_name = _load_target_name(bundle_path, lang)
            if not check_fake_definitions(lang, candidate, target_name).clean:
                return None

            return candidate

        for bundle_dir in bundle_dirs:
            lang = _detect_bundle_language(bundle_dir)
            harness_name = _HARNESS_BY_LANG.get(lang)
            if harness_name is None:
                print(
                    f"[skip] {bundle_dir.name} (unsupported lang={lang})",
                    file=sys.stderr,
                )
                continue

            if g2fuzz_seeds:
                harness_file = bundle_dir / harness_name
                hint = (
                    harness_file.read_text(encoding="utf-8", errors="replace")
                    if harness_file.is_file()
                    else ""
                )
                script = _synthesize_seed_script(lm, hint)
                if script is None:
                    print(
                        f"[g2fuzz] {bundle_dir.name}: no script extracted; skipped"
                    )
                else:
                    seed_res = run_seed_generator_in_bwrap(
                        script,
                        bundle_dir / "seeds",
                        max_seeds=16,
                        timeout_seconds=10,
                    )
                    print(
                        f"[g2fuzz] {bundle_dir.name}: ok={seed_res.ok} "
                        f"written={seed_res.seeds_written} "
                        f"rejected={len(seed_res.rejected_reasons)}"
                        + (f" err={seed_res.error}" if seed_res.error else "")
                    )

            res: EvolutionResult = evolve_harness(
                bundle_dir,
                harness_filename=harness_name,
                verify_fn=_verify_fn,
                mutate_fn=_mutate_fn,
                gap_fn=_gap_fn,
                generations=generations,
            )
            print(
                f"[evolved] {bundle_dir.name}: {res.initial_cov} -> "
                f"{res.final_cov} cov "
                f"(accepted={res.accepted_count}/{res.generations_run}, "
                f"improved={res.improved})"
            )
