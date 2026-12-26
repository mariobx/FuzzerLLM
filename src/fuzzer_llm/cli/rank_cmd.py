"""`fuzzerllm rank` CLI command — 0-token multi-language target ranking."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Annotated

import typer

from fuzzer_llm.ingestion.ckg_builder import build_ckg
from fuzzer_llm.ingestion.filters import filter_symbols
from fuzzer_llm.ingestion.ranker import (
    load_ranking_weights,
    rank_symbols,
    write_ranking_outputs,
)
from fuzzer_llm.ingestion.scanner import LanguageId, discover_source_files

_VALID_LANGS: frozenset[str] = frozenset({"python", "c", "cpp", "rust", "go", "js", "ts", "kotlin", "swift"})


def _parse_langs(raw_langs: list[str] | None) -> list[LanguageId] | None:
    if not raw_langs:
        return None
    parsed: list[LanguageId] = []
    for item in raw_langs:
        for part in item.split(","):
            lang = part.strip().lower()
            if not lang:
                continue
            if lang not in _VALID_LANGS:
                raise typer.BadParameter(f"Unsupported language {lang!r}; choose from {sorted(_VALID_LANGS)}")
            parsed.append(lang)  # type: ignore[arg-type]
    return parsed or None


def rank_command(
    src_dir: Annotated[Path, typer.Option("--src-dir", "-s", help="Source directory to scan.")],
    output_dir: Annotated[Path, typer.Option("--output-dir", "-o", help="Directory for ranking outputs.")],
    lang: Annotated[list[str] | None, typer.Option("--lang", help="Language filter (repeatable or comma-separated).")] = None,
    min_score: Annotated[float, typer.Option("--min-score", min=0.0, max=100.0, help="Minimum priority_score.")] = 0.0,
    limit: Annotated[int | None, typer.Option("--limit", "-n", min=1, help="Cap returned targets.")] = None,
    all_targets: Annotated[bool, typer.Option("--all-targets", help="Include every surviving target.")] = False,
    ranking_weights: Annotated[
        Path | None, typer.Option("--ranking-weights", help="Optional YAML/JSON priority_score weights override.")
    ] = None,
    visualize: Annotated[bool, typer.Option("--visualize/--no-visualize", help="Open Unified Studio Create mode after ranking.")] = False,
    legacy_visualizer: Annotated[bool, typer.Option("--legacy-visualizer", help="Use deprecated legacy aiohttp visualizer.")] = False,
    host: Annotated[str, typer.Option("--host", help="Visualizer bind host.")] = "127.0.0.1",
    port: Annotated[int, typer.Option("--port", help="Visualizer bind port.")] = 8787,
) -> None:
    """Scan a repository with 0 LLM tokens and write target_ranking.json + target_report.md."""
    if all_targets and limit is not None:
        typer.echo("error: --all-targets and --limit are mutually exclusive", err=True)
        raise typer.Exit(code=2)
    if not src_dir.is_dir():
        typer.echo(f"error: source directory does not exist: {src_dir}", err=True)
        raise typer.Exit(code=2)

    langs = _parse_langs(lang)
    files = discover_source_files(src_dir, languages=langs)
    ckg = build_ckg(src_dir, files)
    survivors, rejected = filter_symbols(list(ckg.symbols.values()), ckg.call_edges)
    weights = load_ranking_weights(ranking_weights)
    effective_limit = None if all_targets else (limit if limit is not None else 10)
    ranked = rank_symbols(
        survivors,
        ckg.usage_snippets,
        weights,
        min_score=min_score,
        limit=effective_limit,
        all_targets=all_targets,
    )
    json_path, md_path = write_ranking_outputs(output_dir, ranked, rejected, weights, str(src_dir))
    typer.echo(
        f"rank complete: {len(files)} files, {len(ckg.symbols)} symbols, "
        f"{len(survivors)} surviving, {len(rejected)} rejected, {len(ranked)} ranked"
    )
    typer.echo(f"  {json_path}")
    typer.echo(f"  {md_path}")

    if visualize:
        if not legacy_visualizer:
            from fuzzer_llm.cli.studio_cmd import find_arena_binary

            arena_bin = find_arena_binary()
            if arena_bin is not None:
                typer.echo(f"studio visualizer: http://{host}:{port}")
                subprocess.run(
                    [str(arena_bin), "--studio", "--mode", "create", "--host", host, "--port", str(port)],
                )
            else:
                from fuzzer_llm.cli.visualize_cmd import run_visualizer_server

                run_visualizer_server(output_dir, host=host, port=port)
        else:
            typer.echo(
                "DEPRECATION NOTICE: --legacy-visualizer is deprecated; use `fuzzerllm studio` instead.",
                err=True,
            )
            from fuzzer_llm.cli.visualize_cmd import run_visualizer_server

            run_visualizer_server(output_dir, host=host, port=port)