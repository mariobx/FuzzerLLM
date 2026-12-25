"""Tests for fuzzer_llm.export.sarif_to_pr_comment."""

from __future__ import annotations

import json

from fuzzer_llm.export.sarif_to_pr_comment import format_sarif_pr_comment


def _make_sarif(findings: list[dict]) -> dict:
    """Build a minimal SARIF 2.1.0 dict from a list of finding dicts."""
    results = []
    for f in findings:
        results.append(
            {
                "ruleId": f["rule_id"],
                "level": f["level"],
                "message": {"text": f["message"]},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f["file"]},
                            "region": {"startLine": f["line"]},
                        }
                    }
                ],
                "properties": {
                    "cvss": f["cvss"],
                    "cwe": f["cwe"],
                    "exploitability": f.get("exploitability", "UNKNOWN"),
                },
            }
        )
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "fuzzerllm"}},
                "results": results,
            }
        ],
    }


def test_formats_enriched_sarif_block_release_and_escapes_xss() -> None:
    sarif = _make_sarif(
        [
            {
                "rule_id": "SEC-001",
                "level": "error",
                "message": "<script>alert(1)</script>|pipe\nnewline",
                "file": "src/app.py",
                "line": 42,
                "cvss": 9.1,
                "cwe": "CWE-787",
                "exploitability": "EXPLOITABLE",
            },
            {
                "rule_id": "SEC-002",
                "level": "warning",
                "message": "Unvalidated input",
                "file": "src/input.py",
                "line": 7,
                "cvss": 4.0,
                "cwe": "CWE-20",
            },
        ]
    )
    rep = format_sarif_pr_comment(
        sarif,
        coverage_delta_pct=-3.5,
        repro_command="fuzzerllm replay-matrix --help",
    )
    assert rep.verdict == "BLOCK_RELEASE"
    assert rep.total_findings == 2
    assert rep.critical_high_count == 1
    assert "<script>" not in rep.markdown
    assert "CWE-787" in rep.markdown
    assert "-3.5" in rep.markdown
    assert "BLOCK_RELEASE" in rep.markdown
    json.dumps(rep.to_dict())


def test_empty_sarif_passes_cleanly() -> None:
    sarif = {"version": "2.1.0", "runs": []}
    rep = format_sarif_pr_comment(sarif)
    assert rep.verdict == "PASS"
    assert rep.total_findings == 0
    assert rep.critical_high_count == 0
    assert "PASS" in rep.markdown


def test_truncation_respects_max_findings() -> None:
    findings = [
        {
            "rule_id": f"R-{i}",
            "level": "warning",
            "message": f"finding {i}",
            "file": f"f{i}.py",
            "line": i + 1,
            "cvss": 3.0,
            "cwe": "CWE-1",
        }
        for i in range(10)
    ]
    sarif = _make_sarif(findings)
    rep = format_sarif_pr_comment(sarif, max_findings=3)
    assert rep.total_findings == 10
    assert len(rep.findings) <= 3
