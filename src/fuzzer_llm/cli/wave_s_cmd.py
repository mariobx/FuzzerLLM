"""Wave S M634: Offline Typer CLI subcommands for Wave S.

Pure Typer + stdlib, 100% offline, zero execution of untrusted code.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer

from fuzzer_llm.target_ingestion.build_system_detector import detect_all_build_systems, detect_build_system
from fuzzer_llm.verification.corpus_clusterer import cluster_corpus_dir


def register_wave_s_cmds(app: typer.Typer) -> None:
    """Register two offline Wave S commands on *app*."""

    @app.command("detect-build-system")
    def detect_build_system_cmd(
        repo_dir: Annotated[
            Path, typer.Argument(help="Target repository directory to inspect")
        ],
        all_systems: Annotated[
            bool, typer.Option("--all", help="Return all detected build systems")
        ] = False,
    ) -> None:
        """Detect build systems in a target repository without executing code."""
        if not repo_dir.is_dir():
            raise typer.BadParameter(
                "Repository directory does not exist or is not a directory",
                param_hint="repo_dir",
            )
        if all_systems:
            payload = [spec.to_dict() for spec in detect_all_build_systems(repo_dir)]
        else:
            payload = detect_build_system(repo_dir).to_dict()
        typer.echo(json.dumps(payload, indent=2))

    @app.command("cluster-corpus")
    def cluster_corpus_cmd(
        corpus_dir: Annotated[
            Path,
            typer.Argument(help="Corpus directory to deduplicate via SimHash"),
        ],
        max_hamming: Annotated[
            int,
            typer.Option(
                "--max-hamming",
                help="Max 64-bit Hamming distance for clustering",
            ),
        ] = 6,
    ) -> None:
        """Cluster corpus files offline using SimHash fingerprints."""
        if not corpus_dir.is_dir():
            raise typer.BadParameter(
                "Corpus directory does not exist or is not a directory",
                param_hint="corpus_dir",
            )
        report = cluster_corpus_dir(corpus_dir, max_hamming=max_hamming)
        typer.echo(json.dumps(report.to_dict(), indent=2))