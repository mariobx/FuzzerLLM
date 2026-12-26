"""M703: Executive Multi-Campaign Security Audit Bundle Generator."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path

from fuzzer_llm.verification.ci_gate_report import (
    CiPolicyThresholds,
    evaluate_campaign_db_gate,
)
from fuzzer_llm.verification.crash_cluster_export import export_db_crash_clusters
from fuzzer_llm.verification.fuzzbench_export import (
    load_fuzzbench_bundle,
    render_fuzzbench_markdown,
)


@dataclass(frozen=True)
class ExecutiveAuditBundle:
    """Immutable executive audit bundle for a single security campaign."""

    campaign_id: str
    campaign_name: str
    ci_verdict: str
    peak_edges: int
    peak_execs_per_sec: float
    line_coverage_pct: float
    raw_crashes: int
    unique_crash_clusters: int
    fuzzbench_summary: dict[str, object]
    ci_gate: dict[str, object]
    crash_clusters: dict[str, object]
    markdown: str

    def to_dict(self) -> dict[str, object]:
        """Return a plain dict suitable for JSON serialization."""
        return asdict(self)


def _build_markdown(
    campaign_id: str,
    campaign_name: str,
    ci_gate: dict[str, object],
    crash_clusters: dict[str, object],
    fuzzbench_section: str,
) -> str:
    """Assemble the unified executive Markdown report (zero em/en dashes)."""
    verdict = ci_gate.get("verdict", "unknown")
    exit_code = ci_gate.get("exit_code", 1)
    line_coverage_pct = ci_gate.get("line_coverage_pct", 0.0)
    raw_crashes = crash_clusters.get("raw_crash_rows", 0)
    unique_clusters = crash_clusters.get("unique_clusters", 0)

    lines: list[str] = []
    lines.append(f"# Executive Security Audit: {campaign_name}")
    lines.append("")
    lines.append(f"**Campaign ID:** {campaign_id}")
    lines.append("")

    lines.append("## Executive Summary")
    lines.append("")
    lines.append(f"- **CI Verdict:** {verdict}")
    lines.append(f"- **Line Coverage:** {line_coverage_pct}%")
    lines.append(f"- **Raw Crashes:** {raw_crashes}")
    lines.append(f"- **Unique Crash Clusters:** {unique_clusters}")
    lines.append("")

    lines.append("## CI Policy Gate")
    lines.append("")
    lines.append(f"**Exit Code:** {exit_code}")
    lines.append("")
    checks = ci_gate.get("checks", [])
    if isinstance(checks, list):
        for check in checks:
            if isinstance(check, dict):
                rule = check.get("rule", "unnamed")
                passed = check.get("passed", False)
                severity = str(check.get("severity", "")).upper()
                detail = check.get("detail", "")
                status = "PASS" if passed else severity
                lines.append(f"- {rule}: {status} ({detail})")
    lines.append("")

    lines.append("## Deduplicated Crash Clusters")
    lines.append("")
    clusters = crash_clusters.get("clusters", [])
    if isinstance(clusters, list) and clusters:
        lines.append("| Signature | Tier | CWE | Error Kind | Occurrences |")
        lines.append("| --- | --- | --- | --- | --- |")
        for cluster in clusters:
            if isinstance(cluster, dict):
                sig = str(cluster.get("canonical_signature", ""))[:60]
                tier = cluster.get("exploitability_tier", "")
                cwe = cluster.get("cwe_id", "")
                kind = cluster.get("error_kind", "")
                occ = cluster.get("total_occurrences", 0)
                lines.append(f"| {sig} | {tier} | {cwe} | {kind} | {occ} |")
    else:
        lines.append("No crash clusters recorded.")
    lines.append("")

    lines.append("## FuzzBench Benchmark Summary")
    lines.append("")
    lines.append(fuzzbench_section)
    lines.append("")

    return "\n".join(lines)


def generate_executive_audit_bundle(
    db_path: Path,
    *,
    campaign_id: str | None = None,
    thresholds: CiPolicyThresholds | None = None,
) -> ExecutiveAuditBundle:
    """Generate a complete executive audit bundle from *db_path*.

    All three internal evaluators are called with strict read-only
    SQLite URI mode.  Zero code execution takes place.
    """
    # Load fuzzbench data (read-only)
    fb = load_fuzzbench_bundle(db_path, campaign_id=campaign_id)
    fuzzbench_section = render_fuzzbench_markdown(fb)

    # Evaluate CI policy gate (read-only)
    gate = evaluate_campaign_db_gate(
        db_path, campaign_id=campaign_id, thresholds=thresholds
    )

    # Export crash clusters (read-only)
    clusters = export_db_crash_clusters(db_path, campaign_id=campaign_id)

    campaign_name = fb.campaign_name or gate.campaign_name or campaign_id or fb.campaign_id
    resolved_cid = fb.campaign_id or gate.campaign_id or campaign_id or db_path.stem
    verdict = gate.verdict
    peak_edges = int(fb.peak_edges)
    peak_execs_per_sec = float(fb.peak_execs_per_sec)
    line_coverage_pct = float(gate.line_coverage_pct)
    raw_crashes = int(clusters.raw_crash_rows)
    unique_crash_clusters = int(clusters.unique_clusters)

    fuzzbench_summary = fb.to_dict()
    ci_gate_dict = gate.to_dict()
    crash_clusters_dict = clusters.to_dict()

    markdown = _build_markdown(
        campaign_id=resolved_cid,
        campaign_name=str(campaign_name),
        ci_gate=ci_gate_dict,
        crash_clusters=crash_clusters_dict,
        fuzzbench_section=fuzzbench_section,
    )

    # Sanitize: remove any accidental em/en dashes
    markdown = markdown.replace("\u2014", "-").replace("\u2013", "-")

    return ExecutiveAuditBundle(
        campaign_id=resolved_cid,
        campaign_name=str(campaign_name),
        ci_verdict=verdict,
        peak_edges=peak_edges,
        peak_execs_per_sec=peak_execs_per_sec,
        line_coverage_pct=line_coverage_pct,
        raw_crashes=raw_crashes,
        unique_crash_clusters=unique_crash_clusters,
        fuzzbench_summary=fuzzbench_summary,
        ci_gate=ci_gate_dict,
        crash_clusters=crash_clusters_dict,
        markdown=markdown,
    )


def write_executive_audit_bundle(
    bundle: ExecutiveAuditBundle, out_dir: Path
) -> tuple[Path, Path]:
    """Persist the bundle as JSON and Markdown files.

    Returns ``(json_path, md_path)``.
    """
    out_dir.mkdir(parents=True, exist_ok=True)

    json_path = out_dir / "executive_audit.json"
    md_path = out_dir / "executive_audit.md"

    payload = bundle.to_dict()
    json_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    md_path.write_text(bundle.markdown, encoding="utf-8")

    return json_path, md_path