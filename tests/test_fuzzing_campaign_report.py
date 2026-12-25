"""Tests for fuzzer_llm.export.fuzzing_campaign_report."""

from __future__ import annotations

import json
from pathlib import Path

from fuzzer_llm.export.fuzzing_campaign_report import (
    CampaignFindingSummary,
    CampaignReportInput,
    generate_campaign_report,
)


def test_generates_offline_xss_safe_html_and_markdown_report(tmp_path: Path) -> None:
    """HTML/Markdown/JSON report is XSS-safe, offline, and ordered by CVSS."""
    inp = CampaignReportInput(
        campaign_name='demo"<script>alert(1)</script>',
        sla_verdict="BLOCK_RELEASE",
        total_execs=1000,
        peak_edges=500,
        corpus_size=200,
        duration_secs=12.5,
        findings=(
            CampaignFindingSummary(
                crash_id="crash-001",
                target="target_a",
                cwe_id="CWE-79",
                cvss_score=9.3,
                exploitability="high",
                summary="<img src=x onerror=alert(1)>",
            ),
            CampaignFindingSummary(
                crash_id="crash-002",
                target="target_b",
                cwe_id="CWE-125",
                cvss_score=5.0,
                exploitability="medium",
                summary="out-of-bounds read",
            ),
        ),
        coverage_delta_pct=4.5,
        statistical_winner="fuzzerllm",
        statistical_p_value=0.002,
    )

    rep = generate_campaign_report(inp)
    paths = rep.write(tmp_path)

    # 100% offline & XSS-safe HTML
    assert "<script>" not in rep.html
    assert "<img " not in rep.html
    assert "http://" not in rep.html
    assert "https://" not in rep.html
    # Escaped script tag present
    assert "&lt;script&gt;" in rep.html

    # SLA verdict appears in both outputs
    assert "BLOCK_RELEASE" in rep.markdown
    assert "BLOCK_RELEASE" in rep.html

    # CVSS 9.3 finding appears before CVSS 5.0 finding
    idx_93 = rep.markdown.find("9.3")
    idx_50 = rep.markdown.find("5.0")
    assert idx_93 != -1 and idx_50 != -1
    assert idx_93 < idx_50

    # All three files exist and JSON parses cleanly
    md_path = paths["markdown"]
    html_path = paths["html"]
    json_path = paths["json"]
    assert md_path.exists()
    assert html_path.exists()
    assert json_path.exists()
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert isinstance(data, dict)

    # write() returns a dict mapping filenames to Paths
    assert {p.name for p in paths.values()} == {"campaign_report.md", "campaign_report.html", "campaign_report.json"}
    for p in paths.values():
        assert p.exists()


def test_empty_findings_pass_report() -> None:
    """PASS verdict with no findings yields valid HTML and Markdown."""
    inp = CampaignReportInput(
        campaign_name="clean-run",
        sla_verdict="PASS",
        total_execs=500,
        peak_edges=250,
        corpus_size=100,
        duration_secs=5.0,
        findings=(),
    )

    rep = generate_campaign_report(inp)

    # Valid HTML: contains doctype or html tag, no raw script
    assert "<html" in rep.html.lower() or "<!doctype" in rep.html.lower()
    assert "<script>" not in rep.html

    # Markdown mentions no findings
    assert "no findings" in rep.markdown.lower() or "0 findings" in rep.markdown.lower()

    # SLA verdict present
    assert "PASS" in rep.markdown
    assert "PASS" in rep.html
