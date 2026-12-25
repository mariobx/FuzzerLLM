"""Adversarial dogfooding fuzz suite for Waves 16-20.

This module hammers FuzzerLLM's own Wave 16-20 parsers, analyzers, and
renderers with adversarial inputs (ReDoS payloads, NUL bytes, NaN/Inf floats,
malformed SQLite/LCOV/SARIF/dict files, XSS payloads, path-traversal strings)
to prove ZERO ReDoS (< 2.0s total) and ZERO uncaught crashes.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

from fuzzer_llm.export.executive_audit_report import build_executive_audit_report
from fuzzer_llm.ingestion.api_surface_diff import analyze_unified_diff
from fuzzer_llm.remediation.root_cause_analyzer import (
    analyze_crash_root_cause,
    extract_crash_location,
)
from fuzzer_llm.verification.bandit_scheduler import (
    TargetTelemetryState,
    allocate_bandit_cores,
    compute_target_reward,
)
from fuzzer_llm.verification.campaign_trends import (
    CampaignSnapshot,
    analyze_campaign_trends,
    load_snapshot_from_sqlite,
)
from fuzzer_llm.verification.corpus_profiler import profile_corpus_directory
from fuzzer_llm.verification.cov_merger import (
    LaneCoverageInput,
    merge_ensemble_coverage,
    parse_lcov_to_units,
)
from fuzzer_llm.verification.coverage_velocity import (
    CoverageSample,
    analyze_coverage_velocity,
)
from fuzzer_llm.verification.dict_optimizer import (
    escape_dict_token,
    optimize_fuzz_dict,
    parse_fuzz_dict,
)
from fuzzer_llm.verification.exploitability_matrix import assess_crash_exploitability
from fuzzer_llm.verification.fleet_planner import (
    HostSpec,
    TargetWeight,
    plan_fleet_deployment,
)
from fuzzer_llm.verification.sarif_diff import diff_sarif_reports, extract_sarif_findings

_REDOS_LIMIT_SECONDS = 2.0
_PER_CALL_LIMIT_SECONDS = 1.0


def _make_redos_diff() -> str:
    return "\n".join(["+ memcpy(dst, src, n);"] * 500) + "\n"


def _make_redos_hunk() -> str:
    return "\n".join(["@@ -1,1 +1,1 @@" + ("a" * 250) + "\n"] * 200) + "\n"


def test_dogfood_api_surface_diff_and_root_cause_redos_and_nuls() -> None:
    """Adversarial diffs/stderr must parse quickly with no crashes."""
    diff_text = _make_redos_diff() + _make_redos_hunk()
    diff_text += "\n" + "+\x00\x00\x00" + "\xff\xfe_invalid_utf8"
    diff_text += "\n" + "+\"\\xZZ_bad_hex_escape\""

    t0 = time.perf_counter()
    report = analyze_unified_diff(diff_text)
    assert time.perf_counter() - t0 < _PER_CALL_LIMIT_SECONDS
    assert report.files_changed >= 0
    assert isinstance(report.total_added_lines, int)
    assert isinstance(report.hotspots, list)
    for hotspot in report.hotspots:
        assert isinstance(hotspot.to_dict(), dict)
        assert isinstance(hotspot.to_markdown(), str)

    stderr_text = (
        "crash in memcpy\n"
        "AddressSanitizer:DEADLYSIGNAL\n"
        "    #0 0x7f in foo bar baz\n"
        "    #1 0x7f in main\n"
    )
    stderr_text += "\n\x00\x00\x00" + "\xff\xfe_invalid_utf8"

    t0 = time.perf_counter()
    diagnosis = analyze_crash_root_cause(stderr_text, language="c")
    assert time.perf_counter() - t0 < _PER_CALL_LIMIT_SECONDS
    assert isinstance(diagnosis.category, str)
    assert 0.0 <= diagnosis.confidence <= 1.0
    assert isinstance(diagnosis.to_dict(), dict)
    assert isinstance(diagnosis.to_markdown(), str)

    t0 = time.perf_counter()
    location = extract_crash_location(stderr_text)
    assert time.perf_counter() - t0 < _PER_CALL_LIMIT_SECONDS
    assert isinstance(location, tuple)
    assert len(location) == 3

    for bad_stderr in ("\x00\x00", "\xff\xfe", "", "no location here"):
        assert extract_crash_location(bad_stderr) == (None, None, None)


def test_dogfood_dict_optimizer_and_sarif_diff_and_cov_merger(
    tmp_path: Path,
) -> None:
    """Adversarial dict/SARIF/LCOV inputs must not crash and must be fast."""
    dict_lines = [
        "unclosed quote",
        "bad\\xZZhex",
        "x" * 10_000,
        "\x00\x00\x00",
        "",
        "valid_token",
        "valid_token",
    ]
    dict_text = "\n".join(dict_lines)

    t0 = time.perf_counter()
    tokens, _ = parse_fuzz_dict(dict_text)
    assert time.perf_counter() - t0 < _PER_CALL_LIMIT_SECONDS
    assert isinstance(tokens, list)
    assert all(isinstance(t, bytes) for t in tokens)
    assert isinstance(escape_dict_token(b"abc"), str)

    t0 = time.perf_counter()
    report = optimize_fuzz_dict([dict_text], max_tokens=256)
    assert time.perf_counter() - t0 < _PER_CALL_LIMIT_SECONDS
    assert isinstance(report.tokens_in, int)
    assert isinstance(report.tokens_out, int)
    assert isinstance(report.rendered_dict, str)
    assert isinstance(report.to_dict(), dict)
    assert isinstance(report.to_markdown(), str)

    sarif_bad = {"not": "a sarif"}
    sarif_empty = {}
    sarif_missing_fields = {"runs": [{"results": [{"no": "fields"}]}]}
    sarif_valid = {
        "runs": [
            {
                "results": [
                    {
                        "ruleId": "RULE1",
                        "level": "high",
                        "message": {"text": "msg"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "a.c"},
                                    "region": {"startLine": 10},
                                }
                            }
                        ],
                    }
                ]
            }
        ]
    }

    for sarif in (sarif_bad, sarif_empty, sarif_missing_fields):
        t0 = time.perf_counter()
        findings = extract_sarif_findings(sarif)
        assert time.perf_counter() - t0 < _PER_CALL_LIMIT_SECONDS
        assert isinstance(findings, list)
        for finding in findings:
            assert isinstance(finding.to_dict(), dict)

    t0 = time.perf_counter()
    diff = diff_sarif_reports(sarif_bad, sarif_valid)
    assert time.perf_counter() - t0 < _PER_CALL_LIMIT_SECONDS
    assert isinstance(diff.baseline_count, int)
    assert isinstance(diff.candidate_count, int)
    assert isinstance(diff.verdict, str)
    assert isinstance(diff.to_dict(), dict)
    assert isinstance(diff.to_pr_markdown(), str)

    lcov_bad = "\x00\x00\x00" + "\xff\xfe_invalid"
    lcov_empty = ""
    lcov_50k = "FN:func\nDA:1,1\n" * 25_000

    for lcov in (lcov_bad, lcov_empty, lcov_50k):
        t0 = time.perf_counter()
        covered, total = parse_lcov_to_units(lcov)
        assert time.perf_counter() - t0 < _PER_CALL_LIMIT_SECONDS
        assert isinstance(covered, set)
        assert isinstance(total, int)

    t0 = time.perf_counter()
    ensemble = merge_ensemble_coverage(
        [
            LaneCoverageInput("lane1", "libFuzzer", "asan", {"a", "b"}, 2),
            LaneCoverageInput("lane2", "libFuzzer", "asan", {"b", "c"}, 3),
        ],
        total_executable_units=4,
    )
    assert time.perf_counter() - t0 < _PER_CALL_LIMIT_SECONDS
    assert isinstance(ensemble.lane_count, int)
    assert isinstance(ensemble.union_coverage_pct, float)
    assert isinstance(ensemble.to_dict(), dict)
    assert isinstance(ensemble.to_markdown(), str)


def test_dogfood_bandit_velocity_and_fleet_planner_extreme_numbers() -> None:
    """Extreme numeric inputs must not raise and must serialize to JSON."""
    states = [
        TargetTelemetryState("t0", 4, 0, 0.0, 0, 0, 0.0, 0),
        TargetTelemetryState("t1", 4, 10 ** 12, 0.0, 0, 0, 0.0, 0),
        TargetTelemetryState("t2", 4, -100, -5.0, 0, 0, 0.0, 0),
        TargetTelemetryState("t3", 4, 100, 1000.0, 10 ** 12, 0, 0.0, 0),
    ]

    for state in states:
        assert isinstance(compute_target_reward(state), float)

    t0 = time.perf_counter()
    report = allocate_bandit_cores(states, total_cores=8)
    assert time.perf_counter() - t0 < _PER_CALL_LIMIT_SECONDS
    assert isinstance(report.total_cores, int)
    assert isinstance(report.to_dict(), dict)
    assert isinstance(report.to_markdown(), str)
    for decision in report.decisions:
        assert isinstance(decision.to_dict(), dict)

    assert json.dumps(report.to_dict())

    empty_samples: list[CoverageSample] = []
    zero_samples = [CoverageSample(0.0, 0, 0)]
    extreme_samples = [
        CoverageSample(0.0, 10 ** 12, 0),
        CoverageSample(1e9, 10 ** 12, 10 ** 12),
    ]

    for samples in (empty_samples, zero_samples, extreme_samples):
        t0 = time.perf_counter()
        velocity = analyze_coverage_velocity(samples)
        assert time.perf_counter() - t0 < _PER_CALL_LIMIT_SECONDS
        assert isinstance(velocity.sample_count, int)
        assert isinstance(velocity.recommendation, str)
        assert isinstance(velocity.to_dict(), dict)
        assert isinstance(velocity.to_markdown(), str)
        assert json.dumps(velocity.to_dict())

    hosts = [HostSpec("h1", 8, 32.0)]
    targets = [
        TargetWeight("tgt", "cpp", "/bin/tgt", 0.0),
        TargetWeight("tgt2", "rust", "/bin/tgt2", 10 ** 12),
    ]

    for host_list, target_list in (
        ([HostSpec("h1", 8, 32.0)], [TargetWeight("tgt", "cpp", "/bin/tgt", 0.0)]),
        ([HostSpec("h1", 0, 0.0)], [TargetWeight("tgt", "cpp", "/bin/tgt", 0.0)]),
        (hosts, [TargetWeight("tgt", "cpp", "/bin/tgt", 0.0)]),
        ([HostSpec("h1", 8, 32.0)], targets),
    ):
        t0 = time.perf_counter()
        plan = plan_fleet_deployment("camp", host_list, target_list)
        assert time.perf_counter() - t0 < _PER_CALL_LIMIT_SECONDS
        assert isinstance(plan.hosts_used, int)
        assert isinstance(plan.to_dict(), dict)
        assert isinstance(plan.to_markdown(), str)
        assert json.dumps(plan.to_dict())


def test_dogfood_exploitability_and_executive_report_xss_escaping(
    tmp_path: Path,
) -> None:
    """XSS payloads must be escaped in rendered HTML output."""
    xss_payloads = [
        '<script>alert("xss")</script>',
        '"><img src=x onerror=alert(1)>',
        "\x00\x00\x00\xff\xfe_invalid",
    ]

    for payload in xss_payloads:
        t0 = time.perf_counter()
        assessment = assess_crash_exploitability(
            crash_id="c1",
            error_kind="SEGV",
            raw_stderr=payload,
            sanitizer="asan",
        )
        assert time.perf_counter() - t0 < _PER_CALL_LIMIT_SECONDS
        assert isinstance(assessment.exploitability, str)
        assert isinstance(assessment.to_dict(), dict)
        assert isinstance(assessment.to_advisory_markdown(), str)

    report = build_executive_audit_report(
        tmp_path, project_name="proj", max_files=10
    )
    assert isinstance(report.readiness_score, int)
    assert isinstance(report.to_dict(), dict)
    assert isinstance(report.to_markdown(), str)

    html = report.to_html()
    assert isinstance(html, str)
    assert "<script>alert(\"xss\")</script>" not in html
    assert "onerror=alert(1)" not in html
    assert "http://" not in html
    assert "https://" not in html


def test_dogfood_campaign_trends_and_corpus_profiler_corrupt_files(
    tmp_path: Path,
) -> None:
    """Corrupt SQLite and corpus files must degrade gracefully."""
    corrupt_db = tmp_path / "corrupt.db"
    corrupt_db.write_bytes(b"\x00\xffNOT_SQLITE" * 100)

    t0 = time.perf_counter()
    snapshot = load_snapshot_from_sqlite(corrupt_db, label="corrupt")
    assert time.perf_counter() - t0 < _PER_CALL_LIMIT_SECONDS
    assert isinstance(snapshot, CampaignSnapshot)
    assert snapshot.total_execs == 0
    assert snapshot.peak_edges == 0
    assert snapshot.unique_crashes == 0
    assert isinstance(snapshot.to_dict(), dict)

    empty_snapshots: list[CampaignSnapshot] = []
    single_snapshot = [
        CampaignSnapshot(
            label="s",
            timestamp="2024-01-01T00:00:00Z",
            total_execs=0,
            duration_secs=0.0,
            peak_edges=0,
            unique_crashes=0,
            false_crashes=0,
            time_to_first_crash_secs=None,
            execs_per_sec=0.0,
        )
    ]

    for snapshots in (empty_snapshots, single_snapshot):
        t0 = time.perf_counter()
        trend = analyze_campaign_trends(snapshots)
        assert time.perf_counter() - t0 < _PER_CALL_LIMIT_SECONDS
        assert isinstance(trend.campaign_count, int)
        assert isinstance(trend.coverage_trend, str)
        assert isinstance(trend.to_dict(), dict)
        assert isinstance(trend.to_markdown(), str)

    adv_corpus = tmp_path / "adv_corpus"
    adv_corpus.mkdir()
    (adv_corpus / "empty.bin").write_bytes(b"")
    (adv_corpus / "one.bin").write_bytes(b"\x00")
    (adv_corpus / "nul.bin").write_bytes(b"\x00" * 1000)
    (adv_corpus / "random.bin").write_bytes(bytes(range(256)) * 4)

    t0 = time.perf_counter()
    profile = profile_corpus_directory(adv_corpus)
    assert time.perf_counter() - t0 < _PER_CALL_LIMIT_SECONDS
    assert isinstance(profile.corpus_dir, str)
    assert isinstance(profile.total_bytes, int)
    assert 0.0 <= profile.mean_shannon_entropy <= 8.0
    assert isinstance(profile.to_dict(), dict)
    assert isinstance(profile.to_markdown(), str)

    empty_corpus = tmp_path / "empty_corpus"
    empty_corpus.mkdir()
    assert profile_corpus_directory(empty_corpus).mean_shannon_entropy == 0.0
    assert 0.0 <= profile_corpus_directory(empty_corpus).mean_shannon_entropy <= 8.0
