"""Wave L M578: First-Class Offline Typer CLI Commands for Wave L.

Pure Typer + stdlib, 100% offline, zero execution of untrusted code.
"""

from __future__ import annotations

import json
import math
from dataclasses import asdict, is_dataclass
from pathlib import Path
from typing import Annotated, Any

import typer

from fuzzer_llm.export.audit_report import (
    AuditFinding,
    evaluate_ci_gate,
    export_junit,
    export_markdown_summary,
    export_sarif,
)
from fuzzer_llm.harness_synthesis.structured_driver_linter import (
    lint_structured_harness,
    suggest_fixes,
)
from fuzzer_llm.target_ingestion.harmonic_distance import (
    compute_sink_distances,
    export_distance_map,
    rank_functions_directed,
)


def _dump(obj: Any) -> None:
    typer.echo(json.dumps(obj, indent=2, default=str))


def _load_json(path: Path) -> Any:
    resolved = path.resolve()
    if not resolved.is_file():
        raise typer.BadParameter(f"File not found: {resolved}")
    try:
        return json.loads(resolved.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise typer.BadParameter(f"Invalid JSON in {resolved}: {exc}") from exc


def _issue_data(issue: Any) -> Any:
    if isinstance(issue, dict):
        return issue
    if hasattr(issue, "to_dict") and callable(issue.to_dict):
        return issue.to_dict()
    if is_dataclass(issue) and not isinstance(issue, type):
        return asdict(issue)
    if hasattr(issue, "__dict__"):
        return dict(issue.__dict__)
    return str(issue)


def _severity(issue: Any) -> str:
    if isinstance(issue, dict):
        value = issue.get("severity", "")
    else:
        value = getattr(issue, "severity", "")
    value = getattr(value, "value", value)
    return str(value).strip().lower()


def register_wave_l_cmds(app: typer.Typer) -> None:
    """Register three offline CLI commands on *app*."""

    @app.command("directed-rank")
    def directed_rank_cmd(
        call_graph_path: Annotated[Path, typer.Argument(help="JSON call graph {caller: [callees]}")],
        targets: Annotated[str, typer.Option("--targets", help="Comma-separated target sink names")],
        out: Annotated[
            Path | None, typer.Option("--out", help="Optional path to export distance map JSON")
        ] = None,
        alpha: Annotated[float, typer.Option("--alpha", help="Proximity weight 0..1")] = 0.7,
    ) -> None:
        """Rank call graph functions by proximity to target sinks."""
        call_graph = _load_json(call_graph_path)
        if not isinstance(call_graph, dict):
            raise typer.BadParameter("Call graph JSON must be an object.")

        target_list = [item.strip() for item in targets.split(",") if item.strip()]
        distances = compute_sink_distances(call_graph, target_list)
        ranked = rank_functions_directed(distances, alpha=alpha)
        reachable = sum(1 for distance in distances.values() if math.isfinite(distance))

        if out is not None:
            export_distance_map(distances, out)

        _dump(
            {
                "ranked": ranked,
                "reachable_count": reachable,
                "unreachable_count": len(distances) - reachable,
            }
        )

    @app.command("lint-harness")
    def lint_harness_cmd(
        harness_path: Annotated[Path, typer.Argument(help="Path to fuzz harness source file")],
        language: Annotated[
            str, typer.Option("--language", help="Language: cpp, c, rust, python, go")
        ] = "cpp",
        strict: Annotated[
            bool, typer.Option("--strict", help="Exit 1 when error-severity issues exist")
        ] = False,
    ) -> None:
        """Statically lint a harness and print structured issues and fix hints."""
        resolved = harness_path.resolve()
        if not resolved.is_file():
            raise typer.BadParameter(f"Harness file not found: {resolved}")
        source = resolved.read_text(encoding="utf-8", errors="replace")

        issues = lint_structured_harness(source, language=language)
        hints = suggest_fixes(issues)
        error_count = sum(1 for issue in issues if _severity(issue) == "error")
        _dump(
            {
                "issues": [_issue_data(issue) for issue in issues],
                "hints": hints,
                "error_count": error_count,
            }
        )
        if strict and error_count > 0:
            raise typer.Exit(code=1)

    @app.command("audit-export")
    def audit_export_cmd(
        findings_path: Annotated[Path, typer.Argument(help="JSON list of audit findings")],
        sarif: Annotated[Path | None, typer.Option("--sarif", help="SARIF v2.1.0 output path")] = None,
        junit: Annotated[Path | None, typer.Option("--junit", help="JUnit XML output path")] = None,
        markdown: Annotated[
            Path | None, typer.Option("--md", help="Markdown summary output path")
        ] = None,
        fail_on: Annotated[str, typer.Option("--fail-on", help="CI gate severity threshold")] = "high",
    ) -> None:
        """Export audit findings and evaluate the offline CI severity gate."""
        raw_findings = _load_json(findings_path)
        if not isinstance(raw_findings, list) or not all(
            isinstance(item, dict) for item in raw_findings
        ):
            raise typer.BadParameter("Findings JSON must be an array of objects.")

        findings = [AuditFinding.from_dict(item) for item in raw_findings]
        if sarif is not None:
            export_sarif(findings, sarif)
        if junit is not None:
            export_junit(findings, junit)
        if markdown is not None:
            summary = export_markdown_summary(findings, fail_on)
            markdown.parent.mkdir(parents=True, exist_ok=True)
            markdown.write_text(summary, encoding="utf-8")

        gate = evaluate_ci_gate(findings, fail_on)
        _dump(gate)
        if gate["verdict"] == "FAIL":
            raise typer.Exit(code=1)