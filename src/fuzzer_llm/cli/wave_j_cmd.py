"""Wave K M565: First-Class Typer CLI Commands for Wave J SOTA Engines.

Pure Typer + stdlib, 100% offline, zero execution of untrusted code.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated, Any

import typer

from fuzzer_llm.export.repro_bundle_exporter import (
    CrashBundleSpec,
    export_repro_bundle,
)
from fuzzer_llm.verification.cfg_grammar_fuzzer import (
    compile_cfg_grammar,
    generate_cfg_corpus,
)
from fuzzer_llm.verification.coverage_delta_tracker import compute_coverage_delta
from fuzzer_llm.verification.harness_grader_v2 import grade_harness_v2


def _dump(obj: Any) -> None:
    typer.echo(json.dumps(obj, indent=2, default=str))


def register_wave_j_cmds(app: typer.Typer) -> None:
    """Register four offline CLI commands on *app*."""

    @app.command("grade-harness")
    def grade_harness_cmd(
        harness_path: Annotated[Path, typer.Argument(help="Path to the fuzz harness source file.")],
        language: Annotated[str, typer.Option("--language", help="Target language.")] = "c",
        as_json: Annotated[bool, typer.Option("--json", help="Emit JSON instead of Markdown.")] = False,
    ) -> None:
        """Grade a fuzz harness across six static quality dimensions."""
        resolved = harness_path.resolve()
        if not resolved.is_file():
            raise typer.BadParameter(f"Not a file: {resolved}")

        source = resolved.read_text(encoding="utf-8", errors="replace")
        grade = grade_harness_v2(source, language)

        if as_json:
            _dump(grade.to_dict())
        else:
            typer.echo(grade.to_markdown())

    @app.command("export-repro")
    def export_repro_cmd(
        crash_id: Annotated[str, typer.Argument(help="Unique crash identifier.")],
        target_name: Annotated[str, typer.Option("--target", help="Target binary name.")] = "target",
        signature: Annotated[str, typer.Option("--signature", help="Crash signature string.")] = "crash",
        out_dir: Annotated[Path, typer.Option("--out-dir", help="Root output directory for bundles.")] = Path("repro_bundles"),
        seed_path: Annotated[Path | None, typer.Option("--seed", help="Optional seed file to embed.")] = None,
        language: Annotated[str, typer.Option("--language", help="Target language hint.")] = "c",
    ) -> None:
        """Export a dry-run crash reproducer bundle (zero execution)."""
        seed_bytes = b""
        if seed_path is not None:
            resolved_seed = seed_path.resolve()
            if not resolved_seed.is_file():
                raise typer.BadParameter(f"Seed file not found: {resolved_seed}")
            seed_bytes = resolved_seed.read_bytes()

        spec = CrashBundleSpec(
            crash_id=crash_id,
            target_name=target_name,
            language=language,
            signature=signature,
            seed_bytes=seed_bytes,
        )
        bundle = export_repro_bundle(spec, out_dir)
        _dump(bundle.to_dict())

    @app.command("cov-delta")
    def cov_delta_cmd(
        baseline_json: Annotated[Path, typer.Argument(help="Baseline coverage JSON list.")],
        candidate_json: Annotated[Path, typer.Argument(help="Candidate coverage JSON list.")],
        fail_on_regress: Annotated[bool, typer.Option("--fail-on-regress", help="Exit 1 on regression verdict.")] = True,
    ) -> None:
        """Compare baseline vs candidate coverage and emit a gate report."""
        for p in (baseline_json, candidate_json):
            if not p.resolve().is_file():
                raise typer.BadParameter(f"File not found: {p.resolve()}")

        baseline_raw = json.loads(baseline_json.read_text(encoding="utf-8"))
        candidate_raw = json.loads(candidate_json.read_text(encoding="utf-8"))

        if not isinstance(baseline_raw, list) or not isinstance(candidate_raw, list):
            raise typer.BadParameter("Both inputs must be JSON arrays of coverage snapshots.")

        report = compute_coverage_delta(baseline_raw, candidate_raw)
        _dump(report.to_dict())

        if fail_on_regress and report.verdict == "regress":
            raise typer.Exit(code=1)

    @app.command("cfg-seeds")
    def cfg_seeds_cmd(
        grammar_path: Annotated[Path, typer.Argument(help="Path to JSON or BNF grammar file.")],
        count: Annotated[int, typer.Option("--count", help="Number of seeds to generate.")] = 16,
        seed: Annotated[int, typer.Option("--seed", help="RNG seed for determinism.")] = 42,
        max_depth: Annotated[int, typer.Option("--max-depth", help="Maximum derivation depth.")] = 8,
    ) -> None:
        """Generate a CFG-based seed corpus from a grammar file."""
        resolved = grammar_path.resolve()
        if not resolved.is_file():
            raise typer.BadParameter(f"Grammar file not found: {resolved}")

        raw_text = resolved.read_text(encoding="utf-8")

        # Attempt JSON dict spec first, fall back to BNF string
        try:
            spec: dict[str, list[str]] | str = json.loads(raw_text)
        except (json.JSONDecodeError, ValueError):
            spec = raw_text  # type: ignore[assignment]

        grammar = compile_cfg_grammar(spec)
        corpus = generate_cfg_corpus(grammar, count=count, seed=seed, max_depth=max_depth)

        seeds_utf8 = [s.decode("utf-8", errors="replace") for s in corpus]
        _dump({"count": len(seeds_utf8), "seeds_utf8": seeds_utf8})