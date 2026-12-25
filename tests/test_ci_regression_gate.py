import json
import sqlite3
from pathlib import Path

from fuzzer_llm.verification.ci_regression_gate import (
    CampaignMetrics,
    evaluate_ci_gate,
    load_metrics_from_sqlite,
)


def test_ci_gate_pass_when_coverage_improves_no_new_bugs() -> None:
    baseline = CampaignMetrics(
        campaign_id="test", cov_edges=100, total_execs=1000, execs_per_sec=500.0, crashes=[]
    )
    candidate = CampaignMetrics(
        campaign_id="test", cov_edges=115, total_execs=1100, execs_per_sec=520.0, crashes=[]
    )

    decision = evaluate_ci_gate(baseline, candidate)

    assert decision.status == "PASS"
    assert decision.exit_code == 0
    assert decision.cov_delta == 15
    assert "PASS" in decision.to_markdown()
    assert json.dumps(decision.to_dict()) is not None


def test_ci_gate_fail_on_coverage_drop() -> None:
    baseline = CampaignMetrics(
        campaign_id="test", cov_edges=100, total_execs=1000, execs_per_sec=500.0, crashes=[]
    )
    # 20% drop > 5% threshold
    candidate = CampaignMetrics(
        campaign_id="test", cov_edges=80, total_execs=1000, execs_per_sec=500.0, crashes=[]
    )

    decision = evaluate_ci_gate(baseline, candidate)

    assert decision.status == "FAIL"
    assert decision.exit_code == 1


def test_ci_gate_fail_on_new_true_bug_but_filters_false_crash() -> None:
    baseline = CampaignMetrics(
        campaign_id="test", cov_edges=100, total_execs=1000, execs_per_sec=500.0, crashes=[]
    )

    # Case 1: Only a false crash
    false_crash = {
        "signature": "segh",
        "stack_trace": "#0 0x555 in LLVMFuzzerTestOneInput fuzz.c:10",
        "false_crash_risk": "likely_false_crash",
    }
    candidate_false = CampaignMetrics(
        campaign_id="test",
        cov_edges=100,
        total_execs=1000,
        execs_per_sec=500.0,
        crashes=[false_crash],
    )

    decision_false = evaluate_ci_gate(baseline, candidate_false)
    assert len(decision_false.new_true_bugs) == 0
    assert len(decision_false.filtered_false_crashes) == 1
    assert decision_false.exit_code == 0

    # Case 2: Add a real bug
    real_bug = {
        "signature": "real99",
        "error_kind": "heap-buffer-overflow",
        "stack_trace": "#0 0x555 in parse_hdr parser.c:22",
        "false_crash_risk": "unknown",
    }
    candidate_real = CampaignMetrics(
        campaign_id="test",
        cov_edges=100,
        total_execs=1000,
        execs_per_sec=500.0,
        crashes=[false_crash, real_bug],
    )

    decision_real = evaluate_ci_gate(baseline, candidate_real)
    assert decision_real.status == "FAIL"
    assert decision_real.exit_code == 1
    assert len(decision_real.new_true_bugs) == 1


def test_ci_gate_warn_on_speed_regression() -> None:
    baseline = CampaignMetrics(
        campaign_id="test", cov_edges=100, total_execs=1000, execs_per_sec=1000.0, crashes=[]
    )
    # 50% drop > 35% threshold
    candidate = CampaignMetrics(
        campaign_id="test", cov_edges=100, total_execs=1000, execs_per_sec=500.0, crashes=[]
    )

    decision = evaluate_ci_gate(baseline, candidate)

    assert decision.status == "WARN"
    assert decision.exit_code == 0


def test_load_metrics_from_sqlite(tmp_path: Path) -> None:
    db_path = tmp_path / "test_arena.db"

    # Setup schema and data
    with sqlite3.connect(db_path) as conn:
        conn.execute("CREATE TABLE campaigns (id TEXT PRIMARY KEY)")
        conn.execute(
            "CREATE TABLE telemetry_snapshots (campaign_id TEXT, cov_edges INTEGER, total_execs INTEGER, execs_per_sec REAL)"
        )
        conn.execute(
            "CREATE TABLE crashes (campaign_id TEXT, signature TEXT, error_kind TEXT, stack_trace TEXT, false_crash_risk TEXT)"
        )

        conn.execute("INSERT INTO campaigns VALUES ('camp_123')")
        # Ensure we insert the snapshot for the specific campaign
        conn.execute(
            "INSERT INTO telemetry_snapshots VALUES ('camp_123', 500, 10000, 250.0)"
        )
        conn.execute(
            "INSERT INTO crashes VALUES ('camp_123', 'sig1', 'SEGV', 'trace1', 'unknown')"
        )
        conn.commit()

    # Test loading
    metrics = load_metrics_from_sqlite(db_path, campaign_id="camp_123")

    assert metrics.campaign_id == "camp_123"
    assert metrics.cov_edges == 500
    assert metrics.total_execs == 10000
    assert metrics.execs_per_sec == 250.0
    assert len(metrics.crashes) == 1
    assert metrics.crashes[0]["signature"] == "sig1"

    # Test empty DB (should not crash, return zeroed metrics)
    empty_db = tmp_path / "empty.db"
    with sqlite3.connect(empty_db) as conn:
        conn.execute("CREATE TABLE campaigns (id TEXT PRIMARY KEY)")
        conn.execute(
            "CREATE TABLE telemetry_snapshots (campaign_id TEXT, cov_edges INTEGER, total_execs INTEGER, execs_per_sec REAL)"
        )
        conn.execute(
            "CREATE TABLE crashes (campaign_id TEXT, signature TEXT, error_kind TEXT, stack_trace TEXT, false_crash_risk TEXT)"
        )
        conn.commit()

    metrics_empty = load_metrics_from_sqlite(empty_db, campaign_id="non_existent")
    assert metrics_empty.cov_edges == 0
    assert metrics_empty.total_execs == 0
    assert metrics_empty.crashes == []
