"""Wave M M587: Offline Typer CLI Commands for Wave M.

Pure Typer + stdlib, 100% offline, zero execution of untrusted code.
"""

from __future__ import annotations

import json
from dataclasses import asdict, is_dataclass
from pathlib import Path
from typing import Annotated, Any

import typer

from fuzzer_llm.harness_synthesis.boundary_seed_gen import (
    extract_constraints,
    synthesize_boundary_seeds,
)
from fuzzer_llm.target_ingestion.protocol_sniffer import sniff_corpus_dir
from fuzzer_llm.verification.oss_fuzz_build_linter import lint_oss_fuzz_bundle


def _dump(obj: Any) -> None:
    typer.echo(json.dumps(obj, indent=2, default=str))


def _finding_data(finding: Any) -> Any:
    if isinstance(finding, dict):
        return finding
    if hasattr(finding, "to_dict") and callable(finding.to_dict):
        return finding.to_dict()
    if is_dataclass(finding) and not isinstance(finding, type):
        return asdict(finding)
    if hasattr(finding, "__dict__"):
        return dict(finding.__dict__)
    return str(finding)


def _severity(finding: Any) -> str:
    value = (
        finding.get("severity", "")
        if isinstance(finding, dict)
        else getattr(finding, "severity", "")
    )
    value = getattr(value, "value", value)
    return str(value).strip().lower()


def _seed_bytes(seed: Any) -> bytes:
    if isinstance(seed, bytes):
        return seed
    if isinstance(seed, (bytearray, memoryview)):
        return bytes(seed)
    for attr in ("data", "payload", "content"):
        value = getattr(seed, attr, None)
        if isinstance(value, (bytes, bytearray, memoryview)):
            return bytes(value)
    return bytes(seed)


def register_wave_m_cmds(app: typer.Typer) -> None:
    """Register three offline CLI commands on *app*."""

    @app.command("lint-oss-fuzz")
    def lint_oss_fuzz_cmd(
        project_dir: Annotated[Path, typer.Argument(help="OSS-Fuzz project bundle directory")],
        strict: Annotated[
            bool, typer.Option("--strict", help="Exit 1 when error findings exist")
        ] = False,
    ) -> None:
        """Lint an OSS-Fuzz project bundle without executing build scripts."""
        findings = list(lint_oss_fuzz_bundle(project_dir))
        error_count = sum(1 for finding in findings if _severity(finding) == "error")
        _dump(
            {
                "findings": [_finding_data(finding) for finding in findings],
                "error_count": error_count,
                "total": len(findings),
            }
        )
        if strict and error_count > 0:
            raise typer.Exit(code=1)

    @app.command("sniff-corpus")
    def sniff_corpus_cmd(
        corpus_dir: Annotated[Path, typer.Argument(help="Corpus directory to profile")],
        max_files: Annotated[
            int, typer.Option("--max-files", help="Max corpus files to inspect")
        ] = 256,
    ) -> None:
        """Profile corpus file formats offline by content sniffing."""
        counts = sniff_corpus_dir(corpus_dir, max_files=max_files)
        _dump({"protocols": counts, "total_files": sum(counts.values())})

    @app.command("gen-boundary-seeds")
    def gen_boundary_seeds_cmd(
        source_file: Annotated[
            Path,
            typer.Argument(help="Target source file to extract boundary constraints from"),
        ],
        language: Annotated[
            str, typer.Option("--language", help="Language: c, cpp, rust, python, go")
        ] = "c",
        max_seeds: Annotated[
            int, typer.Option("--max-seeds", help="Maximum seeds to synthesize")
        ] = 64,
        out_dir: Annotated[
            Path | None,
            typer.Option("--out-dir", help="Optional directory to write seed_*.bin files"),
        ] = None,
    ) -> None:
        """Extract boundary constraints and synthesize deterministic seeds."""
        resolved = source_file.resolve()
        if not resolved.is_file():
            raise typer.BadParameter(f"Source file not found: {resolved}")
        source = resolved.read_text(encoding="utf-8", errors="replace")
        constraints = extract_constraints(source, language=language)
        seeds = synthesize_boundary_seeds(constraints, max_seeds=max_seeds)
        if out_dir is not None:
            out_dir.mkdir(parents=True, exist_ok=True)
            for index, seed in enumerate(seeds):
                (out_dir / f"seed_{index:03d}.bin").write_bytes(_seed_bytes(seed))
        _dump(
            {
                "constraints_count": len(constraints),
                "seeds_count": len(seeds),
                "written_dir": str(out_dir) if out_dir else None,
            }
        )