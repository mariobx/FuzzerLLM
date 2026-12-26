"""Wave L M579: Adversarial Self-Fuzzing Suite v3.

Tests all three Wave L Python engines under hostile inputs with a strict
< 2.0s total wall-clock budget, deterministic seeded randomness, and zero
ruff warnings.
"""

from __future__ import annotations

import json
import math
import random
import time
import xml.etree.ElementTree as ET

from fuzzer_llm.export.audit_report import (
    AuditFinding,
    export_junit,
    export_markdown_summary,
    export_sarif,
)
from fuzzer_llm.harness_synthesis.structured_driver_linter import (
    HarnessIssue,
    lint_structured_harness,
    suggest_fixes,
)
from fuzzer_llm.target_ingestion.harmonic_distance import (
    compute_sink_distances,
    rank_functions_directed,
)

_BUDGET = 2.0


def _finite_unit(x: float) -> bool:
    return math.isfinite(x) and 0.0 <= x <= 1.0


def test_harmonic_hostile_inputs() -> None:
    """Engine 1: hostile graphs, complexity values, and alpha."""
    t0 = time.monotonic()

    # Empty graph
    assert compute_sink_distances({}, set()) == {}
    assert rank_functions_directed({}) == []

    # Self-loops
    loops = {"a": ["a"], "b": ["b", "c"], "c": ["c"]}
    loops_d = compute_sink_distances(loops, {"a", "b"})
    for _n, s in rank_functions_directed(loops_d):
        assert _finite_unit(s)

    # 50-node dense cycle
    n = 50
    cycle = {f"n{i}": [f"n{(i + 1) % n}", f"n{(i + 7) % n}"] for i in range(n)}
    cycle_d = compute_sink_distances(cycle, {"n0", f"n{n - 1}"})
    ranked = rank_functions_directed(cycle_d)
    assert len(ranked) == n
    for _n, s in ranked:
        assert _finite_unit(s)

    # Disconnected nodes
    disc = {"a": ["b"], "c": ["d"], "e": []}
    disc_d = compute_sink_distances(disc, {"a", "c"})
    for _n, s in rank_functions_directed(disc_d):
        assert _finite_unit(s)

    # NaN / Inf / -Inf complexity
    cx = {"a": float("nan"), "b": float("inf"), "c": float("-inf"), "d": -5.0}
    for _n, s in rank_functions_directed(disc_d, cx):
        assert _finite_unit(s)

    # Non-finite alpha
    for bad in (float("nan"), float("inf"), float("-inf"), -1.0, 2.0):
        for _n, s in rank_functions_directed(disc_d, cx, alpha=bad):
            assert _finite_unit(s)

    # Determinism
    r1 = rank_functions_directed(compute_sink_distances(cycle, {"n0"}), cx)
    r2 = rank_functions_directed(compute_sink_distances(cycle, {"n0"}), cx)
    assert r1 == r2

    assert time.monotonic() - t0 < _BUDGET


def test_linter_hostile_inputs() -> None:
    """Engine 2: hostile sources across languages and random Unicode."""
    t0 = time.monotonic()

    for hostile in ("", "A" * 200_000, "{" * 50_000, "\x00" * 4096, "\ud800\udfff"):
        issues = lint_structured_harness(hostile, "cpp")
        assert isinstance(issues, list)
        assert all(isinstance(i, HarnessIssue) for i in issues)
        fixes = suggest_fixes(issues)
        assert isinstance(fixes, list)
        assert len(fixes) == len(set(fixes))

    rng = random.Random(20240579)
    langs = ("cpp", "rust", "python", "go", "unknown")
    for _ in range(40):
        src = "".join(chr(rng.randint(32, 0xFFFF)) for _ in range(300))
        lang = rng.choice(langs)
        issues = lint_structured_harness(src, lang)
        suggest_fixes(issues)

    assert time.monotonic() - t0 < _BUDGET


def test_audit_exports_hostile_inputs() -> None:
    """Engine 3: hostile strings, NaN/Inf exploitability, unknown severities."""
    t0 = time.monotonic()

    payloads = [
        {"id": "<![CDATA[boom]]>", "target": "t", "severity": "high",
         "title": "<script>", "message": "A" * 5000, "file_path": "a>b.c",
         "line": 1, "signature": "\x00\x01\x0b", "cwe": "CWE-20",
         "exploitability": 0.5},
        {"id": "\x00\x01\x0b", "target": "\ud800", "severity": "unknown_sev",
         "title": "foo \u2014 bar", "message": "m", "file_path": "",
         "line": -3, "signature": "", "cwe": "", "exploitability": float("nan")},
        {"id": "x", "target": "y", "severity": "critical",
         "title": "A" * 5000, "message": "\ud800\udfff", "file_path": "",
         "line": 1, "signature": "", "cwe": "", "exploitability": float("inf")},
    ]
    findings: list[AuditFinding] = []
    for p in payloads:
        f = AuditFinding.from_dict(p)
        d = f.to_dict()
        assert _finite_unit(d["exploitability"])
        assert json.loads(json.dumps(d, ensure_ascii=False)) == d
        findings.append(f)

    sarif = export_sarif(findings)
    assert json.loads(json.dumps(sarif, ensure_ascii=False))
    assert sarif["runs"][0]["results"]

    xml_str = export_junit(findings)
    root = ET.fromstring(xml_str)
    assert root.tag == "testsuite"
    assert root.attrib["tests"] == str(len(findings))

    md = export_markdown_summary(findings)
    assert "\u2014" not in md
    assert "Audit Summary" in md

    assert time.monotonic() - t0 < _BUDGET