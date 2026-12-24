"""Unit tests for SARIF loader, blocker analyzer, sink scanner, and exporter."""
from __future__ import annotations

import json
from pathlib import Path

from fuzzer_llm.export.sarif_exporter import (
    build_sarif_document,
    collect_audit_sarif_items,
    write_sarif_report,
)
from fuzzer_llm.ingestion.blocker_analyzer import (
    analyze_fuzz_blockers,
)
from fuzzer_llm.ingestion.sarif_loader import (
    SarifFinding,
    compute_sarif_boost,
    load_sarif_findings,
)
from fuzzer_llm.ingestion.sink_scanner import (
    scan_dangerous_sinks,
    summarize_sinks,
)


class MockSymbol:
    def __init__(self, file_path: str, start_line: int, end_line: int, source_code: str = ""):
        self.file_path = file_path
        self.start_line = start_line
        self.end_line = end_line
        self.source_code = source_code


def test_sarif_loader_logic(tmp_path: Path):
    sarif_content = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"informationUri": "file://./src/a.c"}},
                "results": [
                    {"ruleId": "R1", "level": "error", "message": {"text": "err"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "./src/a.c"}, "region": {"startLine": 10}}}]},
                    {"ruleId": "R2", "level": "warning", "message": "warn", "locations": [{"physicalLocation": {"artifactLocation": {"uri": "./src/b.c"}, "region": {"startLine": 20}}}]},
                    {"ruleId": "R3", "level": "note", "message": "note", "locations": [{"physicalLocation": {"artifactLocation": {"uri": "./src/a.c"}, "region": {"startLine": 15}}}]},
                ],
            }
        ],
    }
    p = tmp_path / "a.sarif"
    p.write_text(json.dumps(sarif_content))
    findings = load_sarif_findings(p)
    assert len(findings) == 3
    assert findings[0].rule_id == "R1"
    assert findings[0].boost == 20.0
    assert findings[1].file_path == "src/b.c"
    assert findings[2].boost == 4.0

    assert load_sarif_findings(tmp_path / "missing.json") == []
    (tmp_path / "bad.json").write_text("not json")
    assert load_sarif_findings(tmp_path / "bad.json") == []

    symbol = MockSymbol("src/a.c", 5, 15)
    boost, matched = compute_sarif_boost(symbol, findings)
    assert boost == 24.0  # error(20) + note(4)
    assert len(matched) == 2

    symbol_capped = MockSymbol("src/a.c", 1, 100)
    boost_capped, _ = compute_sarif_boost(symbol_capped, [
        SarifFinding(rule_id="1", level="error", file_path="src/a.c", start_line=1, boost=20.0),
        SarifFinding(rule_id="2", level="error", file_path="src/a.c", start_line=2, boost=20.0),
        SarifFinding(rule_id="3", level="error", file_path="src/a.c", start_line=3, boost=20.0),
    ])
    assert boost_capped == 40.0


def test_blocker_analyzer():
    code = "if (val == 0xDEADBEEF) return; if (len(data) < 16) return; if (ctx == NULL) return; pthread_create();"
    symbol = MockSymbol("", 0, 0, code)
    report = analyze_fuzz_blockers(symbol)
    assert report.difficulty == "high"
    assert any(b.category == "magic_check" for b in report.blockers)
    assert any(b.category == "length_gate" for b in report.blockers)
    assert any(b.category == "state_precondition" for b in report.blockers)
    assert any(b.category == "callback_or_thread" for b in report.blockers)
    assert report.format_prompt_block() != ""

    empty_report = analyze_fuzz_blockers(MockSymbol("", 0, 0, ""))
    assert empty_report.format_prompt_block() == ""


def test_sink_scanner():
    c_code = "memcpy(a, b, 10); system(\"ls\");"
    rust_code = "unsafe { let x = 5; } let y = None.unwrap();"
    py_code = "pickle.loads(data); eval(cmd);"
    go_code = "unsafe.Pointer(p); exec.Command(\"sh\");"
    js_code = "new RegExp(\"a\"); eval(\"1\");"

    assert summarize_sinks(scan_dangerous_sinks("c", c_code)) == {"memory_copy": 1, "exec": 1}
    assert summarize_sinks(scan_dangerous_sinks("rust", rust_code)) == {"unsafe_block": 1, "unwrap": 1}
    assert summarize_sinks(scan_dangerous_sinks("python", py_code)) == {"deserialization": 1, "code_exec": 1}
    assert summarize_sinks(scan_dangerous_sinks("go", go_code)) == {"unsafe_pkg": 1, "exec": 1}
    assert summarize_sinks(scan_dangerous_sinks("js", js_code)) == {"regex": 1, "code_exec": 1}


def test_sarif_exporter(tmp_path: Path):
    items = [
        {"rule_id": "RULE1", "level": "error", "message": "msg1", "file_path": "f1.c", "line": 10},
        {"rule_id": "RULE1", "level": "error", "message": "msg2", "file_path": "f1.c", "line": 20},
        {"rule_id": "RULE2", "level": "warning", "message": "msg3", "file_path": "f2.c", "line": 5},
    ]
    doc = build_sarif_document("TestTool", "1.0", items)
    assert doc["version"] == "2.1.0"
    assert len(doc["runs"][0]["tool"]["driver"]["rules"]) == 2
    assert len(doc["runs"][0]["results"]) == 3

    out = tmp_path / "out.sarif"
    write_sarif_report(out, items)
    assert out.exists()
    with out.open() as f:
        data = json.load(f)
        assert data["runs"][0]["results"][0]["ruleId"] == "RULE1"

    # Test collection
    run_dir = tmp_path / "run1"
    reports_dir = run_dir / "reports"
    reports_dir.mkdir(parents=True)
    (reports_dir / "static_checks.json").write_text(json.dumps({
        "issues": [{"rule_id": "S1", "severity": "error", "message": "m", "file_path": "a.c", "line": 1}]
    }))
    (run_dir / "quality_score.json").write_text(json.dumps({
        "findings": [{"rule_id": "Q1", "type": "warning", "message": "m", "file_path": "b.c", "line": 2}]
    }))
    
    collected = collect_audit_sarif_items(tmp_path)
    assert len(collected) == 2
    assert collected[0]["rule_id"] == "S1"
    assert collected[1]["rule_id"] == "Q1"
