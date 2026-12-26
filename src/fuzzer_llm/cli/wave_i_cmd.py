"""Wave I M549: First-Class Typer CLI Commands for Wave F/G/H SOTA Engines.

Pure Typer + stdlib, 100% offline, zero execution of untrusted code.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated, Any

import typer

from fuzzer_llm.ingestion.roi_fusion import rank_repository_fused
from fuzzer_llm.oracles.codec_oracle_templates import render_oracle_template
from fuzzer_llm.oracles.exploitability_scorer import score_crash_exploitability
from fuzzer_llm.remediation.plateau_orchestrator import PlateauSignal, plan_plateau_remediation
from fuzzer_llm.verification.dict_bundle_hook import emit_auto_dict_artifact

_VALID_KINDS = frozenset({"round_trip", "idempotent", "differential"})


def _dump(obj: Any) -> None:
    typer.echo(json.dumps(obj, indent=2, default=str))


def register_wave_i_cmds(app: typer.Typer) -> None:
    """Register five offline CLI commands on *app*."""

    @app.command("roi-fusion")
    def roi_fusion_cmd(
        source_dir: Annotated[Path, typer.Argument(help="Repository root to scan.")],
        max_files: Annotated[
            int, typer.Option("--max-files", help="Maximum files to analyse.")
        ] = 200,
        top: Annotated[
            int, typer.Option("--top", help="Number of top results to return.")
        ] = 20,
        json_out: Annotated[
            Path | None, typer.Option("--json-out", help="Write JSON summary here.")
        ] = None,
    ) -> None:
        """Run ROI fusion scoring and rank repository targets."""
        root = source_dir.resolve()
        if not root.is_dir():
            raise typer.BadParameter(f"Not a directory: {root}")

        class _Target:
            def __init__(self, fp: str, lang: str) -> None:
                self.file_path = fp
                self.language = lang
                self.roi_score = 0.0

        class _Report:
            def __init__(self, targets: list[_Target]) -> None:
                self.targets = targets

        suffixes = {".py", ".c", ".h", ".cc", ".cpp", ".hpp", ".rs", ".go"}
        targets: list[_Target] = []
        for p in sorted(root.rglob("*")):
            if len(targets) >= max_files:
                break
            if p.is_file() and p.suffix.lower() in suffixes:
                lang = {"py": "python", "rs": "rust", "go": "go"}.get(
                    p.suffix.lstrip("."), "c"
                )
                targets.append(_Target(str(p), lang))

        ranked = rank_repository_fused(_Report(targets))[:top]
        summary = {
            "source_dir": str(root),
            "files_scanned": len(targets),
            "rankings": [b.to_dict() for b in ranked],
        }
        if json_out is not None:
            json_out.parent.mkdir(parents=True, exist_ok=True)
            json_out.write_text(
                json.dumps(summary, indent=2, default=str), encoding="utf-8"
            )
            typer.echo(f"Wrote {json_out}")
        else:
            _dump(summary)

    @app.command("advisor")
    def advisor_cmd(
        target_id: Annotated[str, typer.Argument(help="Target identifier.")],
        stalled: Annotated[
            int, typer.Option("--stalled", help="Stalled interval count.")
        ] = 4,
        corpus_count: Annotated[
            int, typer.Option("--corpus-count", help="Current corpus size.")
        ] = 0,
        blockers: Annotated[
            str, typer.Option("--blockers", help="Comma-separated blocker kinds.")
        ] = "",
        schedule: Annotated[
            str, typer.Option("--schedule", help="Current power schedule.")
        ] = "explore",
        rss_leaking: Annotated[
            bool, typer.Option("--rss-leaking", help="RSS leak detected.")
        ] = False,
    ) -> None:
        """Run plateau remediation planner and print JSON action plan."""
        sig = PlateauSignal(
            target_id=target_id,
            stalled_intervals=stalled,
            corpus_count=corpus_count,
            blocker_kinds=[b.strip() for b in blockers.split(",") if b.strip()],
            current_schedule=schedule,
            rss_leaking=rss_leaking,
        )
        actions = plan_plateau_remediation(sig)
        _dump({"target_id": target_id, "actions": [a.to_dict() for a in actions]})

    @app.command("score-crash")
    def score_crash_cmd(
        signature: Annotated[str, typer.Argument(help="Crash signature string.")],
        stack_trace: Annotated[
            str, typer.Option("--stack-trace", help="Optional stack trace text.")
        ] = "",
        language: Annotated[
            str, typer.Option("--language", help="Optional language hint.")
        ] = "",
        sarif: Annotated[
            bool, typer.Option("--sarif", help="Emit SARIF properties JSON.")
        ] = False,
    ) -> None:
        """Score crash exploitability and print assessment."""
        assessment = score_crash_exploitability(signature, stack_trace, language)
        if sarif:
            _dump(assessment.to_sarif_properties())
        else:
            _dump(assessment.to_dict())

    @app.command("dict-bundle")
    def dict_bundle_cmd(
        out_dir: Annotated[
            Path, typer.Argument(help="Output directory for .dict file.")
        ],
        source_paths: Annotated[
            list[Path], typer.Argument(help="Source files to scan.")
        ],
        target_name: Annotated[
            str, typer.Option("--target-name", help="Target name for the dict.")
        ] = "target",
        max_tokens: Annotated[
            int, typer.Option("--max-tokens", help="Maximum dictionary tokens.")
        ] = 128,
    ) -> None:
        """Extract dictionary tokens and emit a libFuzzer .dict artifact."""
        result = emit_auto_dict_artifact(
            source_paths, out_dir, target_name, max_tokens=max_tokens
        )
        _dump(result.to_dict())

    @app.command("codec-oracle")
    def codec_oracle_cmd(
        target_symbol: Annotated[
            str, typer.Argument(help="Primary codec/parser symbol.")
        ],
        kind: Annotated[str, typer.Option("--kind", help="Oracle kind.")] = "round_trip",
        language: Annotated[
            str, typer.Option("--language", help="Target language.")
        ] = "python",
        secondary: Annotated[
            str, typer.Option("--secondary", help="Secondary symbol for differential.")
        ] = "",
        out: Annotated[
            Path | None, typer.Option("--out", help="Write code to file.")
        ] = None,
    ) -> None:
        """Render a property-based codec oracle template."""
        if kind not in _VALID_KINDS:
            raise typer.BadParameter(
                f"Invalid --kind {kind!r}. Must be one of: "
                + ", ".join(sorted(_VALID_KINDS))
            )
        result = render_oracle_template(
            kind,  # type: ignore[arg-type]
            target_symbol,
            language,
            secondary_symbol=secondary,
        )
        if out is not None:
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(result.code, encoding="utf-8")
            typer.echo(f"Wrote {out}")
        else:
            typer.echo(result.code)