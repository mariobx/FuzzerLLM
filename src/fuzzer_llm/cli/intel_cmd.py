"""M262 Wave 12 Unified Intelligence CLI commands."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Literal

import typer

from fuzzer_llm.ingestion.bug_pattern_transfer import (
    export_transfer_seeds,
    scan_and_transfer_patterns,
)
from fuzzer_llm.ingestion.callgraph_centrality import build_callgraph_report
from fuzzer_llm.verification.ci_regression_gate import (
    CampaignMetrics,
    GateThresholds,
    evaluate_ci_gate,
    load_metrics_from_sqlite,
)
from fuzzer_llm.verification.crash_clusterer import (
    RawCrashInput,
    cluster_crashes,
)
from fuzzer_llm.verification.grammar_miner import (
    mine_corpus_grammar,
    synthesize_infilled_seeds,
    write_infilled_seeds,
)

# ---------------------------------------------------------------------------
# Module-level Typer argument/option singletons (ruff B008)
# ---------------------------------------------------------------------------

ARG_SOURCE_ROOT = typer.Argument(
    ...,
    help="Root directory to scan for source files.",
    show_default=False,
)
ARG_CORPUS_DIR = typer.Argument(
    ...,
    help="Directory containing corpus seeds to mine.",
    show_default=False,
)
ARG_CRASHES_PATH = typer.Argument(
    ...,
    help="Path to a JSON file or Arena SQLite DB containing crashes.",
    show_default=False,
)
ARG_BASELINE = typer.Argument(
    ...,
    help="Path to baseline metrics (.sqlite3/.db or .json).",
    show_default=False,
)
ARG_CANDIDATE = typer.Argument(
    ...,
    help="Path to candidate metrics (.sqlite3/.db or .json).",
    show_default=False,
)

OPT_TOP = typer.Option(
    15,
    "--top",
    help="Number of top-ranked targets to display.",
    show_default=True,
)
OPT_JSON = typer.Option(
    False,
    "--json",
    help="Emit machine-readable JSON instead of Markdown.",
    show_default=True,
)
OPT_OUT = typer.Option(
    None,
    "--out",
    help="Output directory or file path for generated artifacts.",
    show_default=False,
)
OPT_COUNT = typer.Option(
    24,
    "--count",
    help="Number of infilled seeds to synthesize.",
    show_default=True,
)
OPT_SEED = typer.Option(
    1337,
    "--seed",
    help="Deterministic RNG seed for seed synthesis.",
    show_default=True,
)
OPT_FORMAT = typer.Option(
    "markdown",
    "--format",
    help="Output format: markdown, json, sarif, or junit.",
    show_default=True,
)
OPT_MAX_COV_DROP = typer.Option(
    5.0,
    "--max-cov-drop",
    help="Maximum allowed coverage drop (percent) before FAIL.",
    show_default=True,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _load_crashes(path: Path) -> list[RawCrashInput]:
    """Load crashes from a JSON file or Arena SQLite DB."""
    if path.suffix in (".sqlite3", ".db"):
        if not path.is_file():
            raise FileNotFoundError(str(path))
        conn = sqlite3.connect(f"file:{path.resolve()}?mode=ro", uri=True)
        try:
            cur = conn.execute(
                "SELECT crash_id, error_kind, stack_trace, "
                "COALESCE(sanitizer, 'asan'), "
                "COALESCE(target_id, ''), "
                "COALESCE(artifact_path, '') "
                "FROM crashes"
            )
            rows = cur.fetchall()
        finally:
            conn.close()
        return [
            RawCrashInput(
                crash_id=str(r[0]),
                error_kind=str(r[1]),
                stack_trace=str(r[2]),
                sanitizer=str(r[3]),
                target_id=str(r[4]),
                artifact_path=str(r[5]),
            )
            for r in rows
        ]

    # JSON file: list of dicts or {"crashes": [...]}
    data: Any = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict):
        items: list[dict[str, Any]] = data.get("crashes", [])
    elif isinstance(data, list):
        items = data
    else:
        raise typer.Exit(code=1) from None

    return [
        RawCrashInput(
            crash_id=str(d.get("crash_id", "")),
            error_kind=str(d.get("error_kind", "")),
            stack_trace=str(d.get("stack_trace", "")),
            sanitizer=str(d.get("sanitizer", "asan")),
            target_id=str(d.get("target_id", "")),
            artifact_path=str(d.get("artifact_path", "")),
        )
        for d in items
    ]


def _load_campaign_metrics(path: Path) -> CampaignMetrics:
    """Load CampaignMetrics from a SQLite DB or JSON file."""
    if path.suffix in (".sqlite3", ".db"):
        return load_metrics_from_sqlite(path)

    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return CampaignMetrics(
        campaign_id=str(data.get("campaign_id", "")),
        cov_edges=int(data.get("cov_edges", 0)),
        total_execs=int(data.get("total_execs", 0)),
        execs_per_sec=float(data.get("execs_per_sec", 0.0)),
        crashes=list(data.get("crashes", [])),
    )


def _seed_to_dict(s: Any) -> dict[str, Any]:
    """Convert an InfilledSeed to a JSON-safe dict with hex payload."""
    return {
        "name": s.name,
        "template_id": s.template_id,
        "length": len(s.payload),
        "payload_hex": s.payload.hex(),
        "filled_slots": s.filled_slots,
    }


def _json_default(o: Any) -> str:
    """JSON default handler: bytes/bytearray -> hex, else str."""
    if isinstance(o, (bytes, bytearray)):
        return o.hex()
    return str(o)


# ---------------------------------------------------------------------------
# Command 1: introspect
# ---------------------------------------------------------------------------


def introspect_command(
    source_root: Path = ARG_SOURCE_ROOT,
    top: int = OPT_TOP,
    json_output: bool = OPT_JSON,
) -> None:
    """Build a call-graph centrality report and print it."""
    try:
        report = build_callgraph_report(source_root)
    except Exception as exc:
        raise typer.Exit(code=1) from exc

    if json_output:
        typer.echo(json.dumps(report.to_dict(), indent=2, default=_json_default))
    else:
        typer.echo(report.to_markdown())


# ---------------------------------------------------------------------------
# Command 2: bug-transfer
# ---------------------------------------------------------------------------


def bug_transfer_command(
    source_root: Path = ARG_SOURCE_ROOT,
    out: Path | None = OPT_OUT,
    json_output: bool = OPT_JSON,
) -> None:
    """Scan for known bug patterns and optionally export regression seeds."""
    try:
        report = scan_and_transfer_patterns(source_root)
    except Exception as exc:
        raise typer.Exit(code=1) from exc

    if out is not None:
        try:
            export_transfer_seeds(report, out)
        except Exception as exc:
            raise typer.Exit(code=1) from exc

    if json_output:
        typer.echo(json.dumps(report.to_dict(), indent=2, default=_json_default))
    else:
        typer.echo(report.to_markdown())


# ---------------------------------------------------------------------------
# Command 3: grammar-seeds
# ---------------------------------------------------------------------------


def grammar_seeds_command(
    corpus_dir: Path = ARG_CORPUS_DIR,
    out: Path = OPT_OUT,
    count: int = OPT_COUNT,
    seed: int = OPT_SEED,
    json_output: bool = OPT_JSON,
) -> None:
    """Mine a corpus grammar and synthesize infilled fuzz seeds."""
    if out is None:
        typer.echo("Error: --out is required for grammar-seeds", err=True)
        raise typer.Exit(code=1) from None

    try:
        grammar = mine_corpus_grammar(corpus_dir)
        seeds = synthesize_infilled_seeds(grammar, count=count, seed=seed)
        write_infilled_seeds(seeds, out)
    except Exception as exc:
        raise typer.Exit(code=1) from exc

    if json_output:
        typer.echo(
            json.dumps(
                {
                    "grammar": grammar.to_dict(),
                    "seeds": [_seed_to_dict(s) for s in seeds],
                },
                indent=2,
                default=_json_default,
            )
        )
    else:
        typer.echo(
            f"Mined {grammar.seeds_analyzed} seeds, "
            f"synthesized {len(seeds)} infilled seeds -> {out}"
        )


# ---------------------------------------------------------------------------
# Command 4: cluster-crashes
# ---------------------------------------------------------------------------


def cluster_crashes_command(
    crashes_path: Path = ARG_CRASHES_PATH,
    fmt: Literal["markdown", "json", "sarif", "junit"] = OPT_FORMAT,
    out: Path | None = OPT_OUT,
) -> None:
    """Cluster raw crashes and emit a report in the chosen format."""
    try:
        raw_crashes = _load_crashes(crashes_path)
        report = cluster_crashes(raw_crashes)
    except Exception as exc:
        raise typer.Exit(code=1) from exc

    if fmt == "json":
        output = json.dumps(report.to_dict(), indent=2, default=_json_default)
    elif fmt == "sarif":
        output = json.dumps(report.to_sarif(), indent=2, default=_json_default)
    elif fmt == "junit":
        output = report.to_junit_xml()
    else:
        output = report.to_markdown()

    if out is not None:
        out.write_text(output, encoding="utf-8")
        typer.echo(f"Report written to {out}")
    else:
        typer.echo(output)


# ---------------------------------------------------------------------------
# Command 5: ci-gate
# ---------------------------------------------------------------------------


def ci_gate_command(
    baseline: Path = ARG_BASELINE,
    candidate: Path = ARG_CANDIDATE,
    max_cov_drop: float = OPT_MAX_COV_DROP,
    json_output: bool = OPT_JSON,
) -> None:
    """Evaluate a CI regression gate between baseline and candidate metrics."""
    try:
        baseline_metrics = _load_campaign_metrics(baseline)
        candidate_metrics = _load_campaign_metrics(candidate)
        thresholds = GateThresholds(max_cov_drop_pct=max_cov_drop)
        decision = evaluate_ci_gate(
            baseline_metrics,
            candidate_metrics,
            thresholds=thresholds,
        )
    except Exception as exc:
        raise typer.Exit(code=1) from exc

    if json_output:
        typer.echo(json.dumps(decision.to_dict(), indent=2, default=_json_default))
    else:
        typer.echo(decision.to_markdown())

    raise typer.Exit(code=decision.exit_code) from None
