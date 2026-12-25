import json
from pathlib import Path

import typer

from fuzzer_llm.export.corpus_bundle_packer import (
    pack_corpus_bundle,
    unpack_corpus_bundle_safely,
)
from fuzzer_llm.export.github_security_bundle import generate_github_security_bundle
from fuzzer_llm.export.sarif_enrichment import enrich_sarif_report
from fuzzer_llm.verification.fuzz_sla_gate import (
    FuzzSlaMetrics,
    FuzzSlaPolicy,
    evaluate_fuzz_sla,
)

app = typer.Typer(
    help="Wave 22 Enterprise Security & Packaging CLIs.",
    no_args_is_help=True,
)

ARG_METRICS_JSON: Path = typer.Argument(
    ...,
    exists=True,
    dir_okay=False,
    readable=True,
    help="Path to the fuzz metrics JSON file.",
)
ARG_SARIF_FILE: Path = typer.Argument(
    ...,
    exists=True,
    dir_okay=False,
    readable=True,
    help="Path to the SARIF report file.",
)
ARG_REPO_DIR: Path = typer.Argument(
    ...,
    exists=True,
    dir_okay=True,
    readable=True,
    help="Path to the repository directory to secure.",
)
ARG_SOURCE_DIR: Path = typer.Argument(
    ...,
    exists=True,
    dir_okay=True,
    readable=True,
    help="Path to the source corpus directory to pack.",
)
ARG_OUT_ARCHIVE: Path = typer.Argument(
    ...,
    dir_okay=False,
    help="Path to the output corpus archive.",
)
ARG_ARCHIVE: Path = typer.Argument(
    ...,
    exists=True,
    dir_okay=False,
    readable=True,
    help="Path to the corpus archive to unpack.",
)
ARG_DEST_DIR: Path = typer.Argument(
    ...,
    dir_okay=True,
    help="Destination directory for unpacked corpus files.",
)

OPT_MIN_EXECS: int = typer.Option(
    10_000,
    "--min-execs",
    help="Minimum total executions required to pass.",
)
OPT_MIN_COV: float = typer.Option(
    50.0,
    "--min-coverage",
    help="Minimum coverage percentage required to pass.",
)
OPT_OUT_FILE: Path | None = typer.Option(
    None,
    "--out-file",
    "--output",
    help="Optional path to write the enriched SARIF report.",
)
OPT_OUT_DIR: Path = typer.Option(
    Path("security-bundle"),
    "--out-dir",
    help="Directory to write the security bundle into.",
)
OPT_PROJECT_NAME: str | None = typer.Option(
    None,
    "--project-name",
    help="Optional project name for the security bundle.",
)
OPT_BUNDLE_NAME: str = typer.Option(
    "corpus",
    "--bundle-name",
    help="Name of the corpus bundle.",
)
OPT_EXPECTED_SHA: str | None = typer.Option(
    None,
    "--expected-sha256",
    help="Expected SHA-256 of the archive to verify on unpack.",
)
OPT_JSON: bool = typer.Option(
    False,
    "--json",
    help="Emit JSON output instead of human-readable text.",
)


def _read_json(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def _write_json(path: Path, payload: object) -> None:
    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
        handle.write("\n")


def sla_gate_command(
    metrics_json: Path = ARG_METRICS_JSON,
    min_execs: int = OPT_MIN_EXECS,
    min_coverage: float = OPT_MIN_COV,
    json_output: bool = OPT_JSON,
) -> None:
    """Evaluate fuzz campaign metrics against an SLA gate."""
    try:
        data = _read_json(metrics_json)
        metrics = FuzzSlaMetrics(
            campaign_name=str(data.get("campaign_name", metrics_json.stem)),
            total_execs=int(data.get("total_execs", 0)),
            coverage_pct=float(data.get("coverage_pct", data.get("coverage", 0.0))),
            open_exploitable=int(data.get("open_exploitable", 0)),
            open_probably_exploitable=int(data.get("open_probably_exploitable", 0)),
            regressed_crashes=int(data.get("regressed_crashes", 0)),
            false_crash_rate_pct=float(data.get("false_crash_rate_pct", 0.0)),
            stability_pct=float(data.get("stability_pct", 100.0)),
        )
        policy = FuzzSlaPolicy(
            min_total_execs=min_execs,
            min_coverage_pct=min_coverage,
        )
        report = evaluate_fuzz_sla(metrics, policy)
        if json_output:
            typer.echo(json.dumps(report.to_dict(), indent=2))
        else:
            typer.echo(report.to_markdown())
        if report.recommended_exit_code != 0:
            raise typer.Exit(code=report.recommended_exit_code)
    except typer.Exit:
        raise
    except Exception as exc:  # noqa: BLE001
        typer.echo(f"SLA gate failed: {exc}", err=True)
        raise typer.Exit(code=1) from exc


def enrich_sarif_command(
    sarif_file: Path = ARG_SARIF_FILE,
    out_file: Path | None = OPT_OUT_FILE,
    json_output: bool = OPT_JSON,
) -> None:
    """Enrich a SARIF report with exploitability and CWE data."""
    try:
        sarif = _read_json(sarif_file)
        enriched, summary = enrich_sarif_report(sarif)
        if out_file is not None:
            _write_json(out_file, enriched)
        if json_output:
            typer.echo(json.dumps(summary.to_dict(), indent=2))
        else:
            typer.echo(json.dumps(enriched, indent=2))
    except typer.Exit:
        raise
    except Exception as exc:  # noqa: BLE001
        typer.echo(f"SARIF enrichment failed: {exc}", err=True)
        raise typer.Exit(code=1) from exc


def security_bundle_command(
    repo_dir: Path = ARG_REPO_DIR,
    out_dir: Path = OPT_OUT_DIR,
    project_name: str | None = OPT_PROJECT_NAME,
    json_output: bool = OPT_JSON,
) -> None:
    """Generate a GitHub security bundle for a repository."""
    try:
        result = generate_github_security_bundle(
            repo_dir,
            out_dir,
            project_name=project_name,
        )
        if json_output:
            typer.echo(json.dumps(result.to_dict(), indent=2))
        else:
            typer.echo(result.to_markdown())
    except typer.Exit:
        raise
    except Exception as exc:  # noqa: BLE001
        typer.echo(f"Security bundle generation failed: {exc}", err=True)
        raise typer.Exit(code=1) from exc


def pack_corpus_command(
    source_dir: Path = ARG_SOURCE_DIR,
    out_archive: Path = ARG_OUT_ARCHIVE,
    bundle_name: str = OPT_BUNDLE_NAME,
    json_output: bool = OPT_JSON,
) -> None:
    """Pack a corpus directory into a verified archive."""
    try:
        manifest = pack_corpus_bundle(
            source_dir,
            out_archive,
            bundle_name=bundle_name,
        )
        if json_output:
            typer.echo(json.dumps(manifest.to_dict(), indent=2))
        else:
            typer.echo(
                f"Packed {manifest.file_count} files "
                f"({manifest.total_bytes} bytes) into {out_archive} "
                f"[sha256={manifest.bundle_sha256}]"
            )
    except typer.Exit:
        raise
    except Exception as exc:  # noqa: BLE001
        typer.echo(f"Corpus packing failed: {exc}", err=True)
        raise typer.Exit(code=1) from exc


def unpack_corpus_command(
    archive_path: Path = ARG_ARCHIVE,
    dest_dir: Path = ARG_DEST_DIR,
    expected_sha256: str | None = OPT_EXPECTED_SHA,
    json_output: bool = OPT_JSON,
) -> None:
    """Safely unpack a verified corpus archive."""
    try:
        manifest = unpack_corpus_bundle_safely(
            archive_path,
            dest_dir,
            expected_sha256=expected_sha256,
        )
        if json_output:
            typer.echo(json.dumps(manifest.to_dict(), indent=2))
        else:
            typer.echo(
                f"Unpacked {manifest.file_count} files "
                f"({manifest.total_bytes} bytes) into {dest_dir} "
                f"[sha256={manifest.bundle_sha256}]"
            )
    except typer.Exit:
        raise
    except Exception as exc:  # noqa: BLE001
        typer.echo(f"Corpus unpacking failed: {exc}", err=True)
        raise typer.Exit(code=1) from exc
