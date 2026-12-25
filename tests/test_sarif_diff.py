import json

from fuzzer_llm.verification.sarif_diff import (
    SarifDiffReport,
    SarifFinding,
    diff_sarif_files,
    diff_sarif_reports,
    extract_sarif_findings,
)


def _make_sarif(findings: list[dict]) -> dict:
    results = []
    for f in findings:
        results.append(
            {
                "ruleId": f["rule_id"],
                "level": f.get("level", "error"),
                "message": {"text": f.get("message", "boom")},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.get("file_uri", "main.py")},
                            "region": {"startLine": f.get("start_line", 10)},
                        }
                    }
                ],
                "fingerprints": {"second-generation": {"id": f["fingerprint"]}},
            }
        )
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{"tool": {"driver": {"name": "test"}}, "results": results}],
    }


def _finding(fingerprint: str, rule_id: str, level: str, message: str, file_uri: str, start_line: int) -> SarifFinding:
    return SarifFinding(
        fingerprint=fingerprint,
        rule_id=rule_id,
        level=level,
        message=message,
        file_uri=file_uri,
        start_line=start_line,
    )


def test_diff_sarif_new_fixed_and_unchanged(tmp_path) -> None:
    base = _make_sarif(
        [
            {"rule_id": "RULE_UNCHANGED", "fingerprint": "fp-unchanged", "level": "warning", "message": "still here", "file_uri": "a.py", "start_line": 5},
            {"rule_id": "RULE_FIXED", "fingerprint": "fp-fixed", "level": "error", "message": "gone now", "file_uri": "b.py", "start_line": 12},
        ]
    )
    pr = _make_sarif(
        [
            {"rule_id": "RULE_UNCHANGED", "fingerprint": "fp-unchanged", "level": "warning", "message": "still here", "file_uri": "a.py", "start_line": 5},
            {"rule_id": "RULE_NEW", "fingerprint": "fp-new", "level": "error", "message": "brand new", "file_uri": "c.py", "start_line": 20},
        ]
    )

    base_path = tmp_path / "base.sarif"
    pr_path = tmp_path / "pr.sarif"
    base_path.write_text(json.dumps(base))
    pr_path.write_text(json.dumps(pr))

    rep = diff_sarif_files(base_path, pr_path)

    assert isinstance(rep, SarifDiffReport)
    assert len(rep.new_findings) == 1
    assert len(rep.fixed_findings) == 1
    assert len(rep.unchanged_findings) == 1
    assert rep.verdict == "FAIL_NEW_FINDINGS"

    new_rule_id = rep.new_findings[0].rule_id
    assert new_rule_id == "RULE_NEW"

    dumped = json.dumps(rep.to_dict())
    assert isinstance(dumped, str)
    assert "RULE_NEW" in dumped
    assert "FAIL_NEW_FINDINGS" in dumped

    markdown = rep.to_pr_markdown()
    assert "New security findings introduced" in markdown
    assert new_rule_id in markdown


def test_diff_sarif_improved_and_clean_and_malformed() -> None:
    # Fixed-only -> IMPROVED
    base = _make_sarif([{"rule_id": "RULE_GONE", "fingerprint": "fp-gone", "level": "error", "message": "was bad", "file_uri": "a.py", "start_line": 1}])
    pr = _make_sarif([])
    rep = diff_sarif_reports(base, pr)
    assert rep.verdict == "IMPROVED"
    assert len(rep.fixed_findings) == 1
    assert rep.new_findings == []

    # Identical -> CLEAN
    same = _make_sarif([{"rule_id": "RULE_A", "fingerprint": "fp-a", "level": "warning", "message": "m", "file_uri": "a.py", "start_line": 2}])
    rep = diff_sarif_reports(same, same)
    assert rep.verdict == "CLEAN"
    assert len(rep.unchanged_findings) == 1
    assert rep.new_findings == []
    assert rep.fixed_findings == []

    # Empty candidate -> CLEAN
    empty = {"version": "2.1.0", "runs": []}
    assert diff_sarif_reports(empty, empty).verdict == "CLEAN"
    assert diff_sarif_reports(same, empty).verdict == "IMPROVED"

    # Both empty -> CLEAN
    rep = diff_sarif_reports({"version": "2.1.0", "runs": []}, {"version": "2.1.0", "runs": []})
    assert rep.verdict == "CLEAN"
    assert rep.baseline_count == 0
    assert rep.candidate_count == 0

    # Malformed inputs -> 0 findings without raising
    assert extract_sarif_findings({}) == []
    assert extract_sarif_findings({"runs": [{}]}) == []
    assert diff_sarif_reports({}, {"runs": [{}]}).candidate_count == 0
    assert diff_sarif_reports({"runs": [{}]}, {}).baseline_count == 0
    assert extract_sarif_findings(None) == []
    assert extract_sarif_findings("not a dict") == []
