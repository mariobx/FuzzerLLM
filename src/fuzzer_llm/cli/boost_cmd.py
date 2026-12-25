"""M254 Unified Seed & Mutator Boost CLI."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import typer

from fuzzer_llm.export.structured_mutator_bank import (
    emit_c_custom_mutator,
    emit_python_custom_mutator,
)
from fuzzer_llm.ingestion.range_violation import analyze_project_range_violations
from fuzzer_llm.verification.branch_solver import (
    SolvedSeed,
    solve_file_for_seeds,
    write_solved_seeds,
)
from fuzzer_llm.verification.g2fuzz_generator import run_g2fuzz_boost

ARG_TARGET_PATH = typer.Argument(
    ...,
    help="Source file or directory to analyze.",
)
OPT_OUT_DIR = typer.Option(
    Path("boost_corpus"),
    "--out",
    help="Output directory for seeds, dictionary, and mutators.",
)
OPT_TARGET_LINE = typer.Option(
    None,
    "--target-line",
    help="Optional Locus-style directed line number.",
)
OPT_MAX_SEEDS = typer.Option(
    16,
    "--max-seeds",
    help="Maximum number of seeds to generate.",
)
OPT_MUTATOR_FORMAT = typer.Option(
    None,
    "--mutator",
    help="Optional mutator format (e.g. tlv_binary, json, http_request).",
)
OPT_G2FUZZ = typer.Option(
    False,
    "--g2fuzz",
    help="Also run G2FUZZ generator inside bwrap.",
)
OPT_DANGER = typer.Option(
    False,
    "--dangerously-execute-created-code",
    help="Allow execution of generated code (required with --g2fuzz).",
)
OPT_JSON = typer.Option(
    False,
    "--json",
    help="Output JSON summary instead of human-readable text.",
)

SOURCE_EXTENSIONS = {".c", ".h", ".cpp", ".py", ".rs", ".go"}


def boost_command(
    target_path: Path = ARG_TARGET_PATH,
    out_dir: Path = OPT_OUT_DIR,
    target_line: int | None = OPT_TARGET_LINE,
    max_seeds: int = OPT_MAX_SEEDS,
    mutator_format: str | None = OPT_MUTATOR_FORMAT,
    g2fuzz: bool = OPT_G2FUZZ,
    dangerously_execute_created_code: bool = OPT_DANGER,
    as_json: bool = OPT_JSON,
) -> None:
    """Unified seed & mutator boost: static solver + range analysis + optional mutators + G2FUZZ."""
    # 1. Validate target path
    if not target_path.exists():
        typer.echo(f"error: target path does not exist: {target_path}", err=True)
        raise typer.Exit(2)

    # 2. Enforce --g2fuzz danger gate
    if g2fuzz and not dangerously_execute_created_code:
        typer.echo(
            "error: --g2fuzz requires --dangerously-execute-created-code",
            err=True,
        )
        raise typer.Exit(2)

    # 3. Create output directory
    out_dir.mkdir(parents=True, exist_ok=True)

    # 4. Stage 1: Static Branch Constraint Solver
    seeds: list[SolvedSeed] = []
    if target_path.is_file():
        report = solve_file_for_seeds(
            target_path,
            target_line=target_line,
            max_seeds=max_seeds,
        )
        seeds = report.seeds
    elif target_path.is_dir():
        source_files = [
            p
            for p in sorted(target_path.rglob("*"))
            if p.is_file() and p.suffix in SOURCE_EXTENSIONS
        ][:20]
        for sf in source_files:
            if len(seeds) >= max_seeds:
                break
            try:
                rep = solve_file_for_seeds(
                    sf,
                    target_line=target_line,
                    max_seeds=max_seeds - len(seeds),
                )
                seeds.extend(rep.seeds)
            except Exception:
                continue
    seed_paths = write_solved_seeds(seeds, out_dir)

    # 5. Stage 2: Static Spatial Range-Violation Analysis
    scan_root = target_path if target_path.is_dir() else target_path.parent
    profile = analyze_project_range_violations(scan_root)
    if profile.dictionary_tokens:
        dict_path = out_dir / "range_hints.dict"
        dict_path.write_text("\n".join(profile.dictionary_tokens) + "\n")
    for i, seed_bytes in enumerate(profile.priority_seeds):
        (out_dir / f"range_seed_{i:03d}.bin").write_bytes(seed_bytes)

    # 6. Optional Stage 3: Mutator export
    mutator_artifacts: list[dict[str, Any]] = []
    if mutator_format is not None:
        mut_dir = out_dir / "mutators"
        mut_dir.mkdir(parents=True, exist_ok=True)
        c_art = emit_c_custom_mutator(mutator_format)  # type: ignore[arg-type]
        py_art = emit_python_custom_mutator(mutator_format)  # type: ignore[arg-type]
        (mut_dir / c_art.filename).write_text(c_art.code)
        (mut_dir / py_art.filename).write_text(py_art.code)
        mutator_artifacts = [c_art.to_dict(), py_art.to_dict()]

    # 7. Optional Stage 4: G2FUZZ boost
    g2fuzz_result: dict[str, Any] | None = None
    if g2fuzz and dangerously_execute_created_code:
        blockers = [h.to_dict() for h in profile.hints]
        g2fuzz_result = run_g2fuzz_boost(
            target_id=target_path.stem,
            corpus_dir=out_dir,
            blockers=blockers,
            dangerously_execute_created_code=True,
            max_seeds=max_seeds,
        ).to_dict()

    # 8. Output summary
    summary: dict[str, Any] = {
        "target": str(target_path),
        "out_dir": str(out_dir),
        "seeds_generated": len(seeds),
        "seed_files": [str(p) for p in seed_paths],
        "range_hints": len(profile.hints),
        "dictionary_tokens": len(profile.dictionary_tokens),
        "priority_seeds": len(profile.priority_seeds),
        "mutators": mutator_artifacts,
        "g2fuzz": g2fuzz_result,
    }
    if as_json:
        typer.echo(json.dumps(summary, indent=2))
    else:
        typer.echo(f"Target: {target_path}")
        typer.echo(f"Output: {out_dir}")
        typer.echo(f"Seeds generated: {len(seeds)}")
        typer.echo(f"Range hints: {len(profile.hints)}")
        typer.echo(f"Dictionary tokens: {len(profile.dictionary_tokens)}")
        typer.echo(f"Priority seeds: {len(profile.priority_seeds)}")
        if mutator_artifacts:
            typer.echo(f"Mutators exported: {len(mutator_artifacts)}")
        if g2fuzz_result is not None:
            typer.echo(
                f"G2FUZZ: {g2fuzz_result.get('seeds_generated', 0)} seeds, "
                f"ok={g2fuzz_result.get('ok', False)}"
            )
