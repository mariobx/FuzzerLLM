from __future__ import annotations

import json
import math
import xml.etree.ElementTree as ET

import pytest

from fuzzer_llm.export.audit_report import (
    AuditFinding,
    _sarif_level,
    export_junit,
    export_markdown_summary,
    export_sarif,
)


def _make(severity: str = "high", **kwargs) -> AuditFinding:
    params = {
        "id": "FZ-001",
        "target": "module.func",
        "severity": severity,
        "title": "Bad thing happened",
        "message": "details here",
    }
    params.update(kwargs)
    return AuditFinding(**params)


# ---------------------------------------------------------------------------
# SARIF export & severity mapping
# ---------------------------------------------------------------------------
def test_sarif_structure_and_version():
    sarif = export_sarif([_make("critical"), _make("info")])
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"].endswith("sarif-2.1.0.json")
    assert len(sarif["runs"]) == 1
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "FuzzerLLM"
    assert run["tool"]["driver"]["version"] == "1.0.0"
    assert len(run["results"]) == 2


def test_sarif_severity_level_mapping():
    assert _sarif_level("critical") == "error"
    assert _sarif_level("high") == "error"
    assert _sarif_level("medium") == "warning"
    assert _sarif_level("info") == "note"


def test_sarif_severity_level_mapping_via_export():
    sarif = export_sarif([_make("critical"), _make("medium"), _make("info")])
    levels = {r["level"] for r in sarif["runs"][0]["results"]}
    assert levels == {"error", "warning", "note"}


def test_sarif_export_to_disk(tmp_path):
    out = tmp_path / "nested" / "report.sarif"
    export_sarif([_make("high")], out_path=out)
    assert out.exists()
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["version"] == "2.1.0"
    assert len(data["runs"][0]["results"]) == 1


# ---------------------------------------------------------------------------
# JUnit XML export & hostile payloads
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "payload",
    [
        "<script>alert(1)</script>",
        "valid ]]> data",
        "null\x00byte",
        "lone\ud800surrogate",
        "surrogate\ud800end",
    ],
)
def test_junit_handles_hostile_payloads(payload: str):
    xml = export_junit([_make("high", target=payload, title=payload, message=payload)])
    # Must be parseable as XML without raising.
    root = ET.fromstring(xml)
    assert root.tag == "testsuite"
    assert int(root.attrib["tests"]) == 1
    # No null bytes or lone surrogates should survive into the output.
    assert "\x00" not in xml
    assert "\ud800" not in xml
    # No raw CD terminators should leak.
    assert "]]>" not in xml


def test_junit_export_to_disk(tmp_path):
    out = tmp_path / "report.xml"
    xml = export_junit([_make("critical"), _make("info")], out_path=out)
    assert out.exists()
    assert xml == out.read_text(encoding="utf-8")
    root = ET.fromstring(out.read_text(encoding="utf-8"))
    assert int(root.attrib["tests"]) == 2


def test_junit_counts_failures_by_threshold():
    xml = export_junit([_make("critical"), _make("info")])
    root = ET.fromstring(xml)
    assert int(root.attrib["failures"]) == 1


# ---------------------------------------------------------------------------
# Markdown summary
# ---------------------------------------------------------------------------
def test_markdown_verdict_pass_and_fail():
    findings = [_make("low"), _make("info")]
    assert "PASS" in export_markdown_summary(findings)
    assert "FAIL" not in export_markdown_summary(findings)

    findings_fail = [_make("high")]
    assert "FAIL" in export_markdown_summary(findings_fail)


def test_markdown_threshold_change_verdict():
    findings = [_make("high"), _make("low")]
    # With a critical threshold, critical is non-blocking -> PASS.
    assert "PASS" in export_markdown_summary(findings, gate_threshold="critical")
    # With a high threshold, critical is blocking -> FAIL.
    assert "FAIL" in export_markdown_summary(findings, gate_threshold="high")


def test_markdown_has_no_em_dashes():
    findings = [_make("critical", title="Value \u2014 should be escaped")]
    md = export_markdown_summary(findings)
    assert "\u2014" not in md


def test_markdown_contains_summary_table():
    md = export_markdown_summary([_make("high")])
    assert "| Severity | Count |" in md
    assert "| high | 1 |" in md


# ---------------------------------------------------------------------------
# AuditFinding.from_dict sanitization
# ---------------------------------------------------------------------------
def test_from_dict_sanitizes_unknown_severity():
    finding = AuditFinding.from_dict({"severity": "bogus"})
    assert finding.severity == "medium"


def test_from_dict_sanitizes_nonfinite_exploitability():
    finding = AuditFinding.from_dict({"exploitability": float("nan")})
    assert finding.exploitability == 0.0
    assert math.isfinite(finding.exploitability)

    finding_inf = AuditFinding.from_dict({"exploitability": float("inf")})
    assert finding_inf.exploitability == 0.0 and math.isfinite(finding_inf.exploitability)


def test_from_dict_sanitizes_missing_keys():
    finding = AuditFinding.from_dict({})
    assert finding.id == ""
    assert finding.severity == "medium"
    assert finding.line == 1
    assert finding.exploitability == 0.0


def test_from_dict_handles_bad_line_and_exploitability():
    finding = AuditFinding.from_dict({"line": "notanint", "exploitability": "oops"})
    assert finding.line == 1
    assert finding.exploitability == 0.0


def test_from_dict_clamps_exploitability():
    finding = AuditFinding.from_dict({"exploitability": 5.0})
    assert finding.exploitability == 1.0
    finding_neg = AuditFinding.from_dict({"exploitability": -3.0})
    assert finding_neg.exploitability == 0.0


def test_from_dict_none_input():
    finding = AuditFinding.from_dict(None)
    assert finding.id == ""
    assert finding.severity == "medium"