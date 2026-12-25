"""Tests for fuzzer_llm.verification.campaign_controller."""

import json

from fuzzer_llm.verification.campaign_controller import (
    CampaignControlPlan,
    TargetCampaignInput,
    compute_campaign_control_plan,
)
from fuzzer_llm.verification.coverage_velocity import CoverageSample


def _make_http_parser() -> TargetCampaignInput:
    return TargetCampaignInput(
        target_id="http_parser",
        current_cores=4,
        execs_total=1_200_000,
        execs_per_sec=1500.0,
        cov_edges=8200,
        recent_edge_gain=45,
        plateau_secs=0.0,
        crashes_found=2,
        corpus_size=120,
        corpus_duplicate_ratio=0.05,
        samples=[
            CoverageSample(elapsed_secs=0.0, total_execs=0, cov_edges=0),
            CoverageSample(elapsed_secs=60.0, total_execs=90_000, cov_edges=1200),
            CoverageSample(elapsed_secs=120.0, total_execs=180_000, cov_edges=2400),
            CoverageSample(elapsed_secs=180.0, total_execs=270_000, cov_edges=3600),
            CoverageSample(elapsed_secs=240.0, total_execs=360_000, cov_edges=4800),
            CoverageSample(elapsed_secs=300.0, total_execs=450_000, cov_edges=6000),
            CoverageSample(elapsed_secs=360.0, total_execs=540_000, cov_edges=7200),
            CoverageSample(elapsed_secs=420.0, total_execs=630_000, cov_edges=8200),
        ],
        static_roi_score=0.95,
        pulls=2,
    )


def _make_dns_parser() -> TargetCampaignInput:
    return TargetCampaignInput(
        target_id="dns_parser",
        current_cores=3,
        execs_total=800_000,
        execs_per_sec=900.0,
        cov_edges=3100,
        recent_edge_gain=0,
        plateau_secs=240.0,
        crashes_found=0,
        corpus_size=50,
        corpus_duplicate_ratio=0.45,
        samples=[
            CoverageSample(elapsed_secs=0.0, total_execs=0, cov_edges=0),
            CoverageSample(elapsed_secs=60.0, total_execs=54_000, cov_edges=800),
            CoverageSample(elapsed_secs=120.0, total_execs=108_000, cov_edges=1600),
            CoverageSample(elapsed_secs=180.0, total_execs=162_000, cov_edges=2400),
            CoverageSample(elapsed_secs=240.0, total_execs=216_000, cov_edges=3100),
            CoverageSample(elapsed_secs=300.0, total_execs=270_000, cov_edges=3100),
            CoverageSample(elapsed_secs=360.0, total_execs=324_000, cov_edges=3100),
            CoverageSample(elapsed_secs=420.0, total_execs=378_000, cov_edges=3100),
        ],
        static_roi_score=0.6,
        pulls=1,
    )


def _make_tiny_util() -> TargetCampaignInput:
    return TargetCampaignInput(
        target_id="tiny_util",
        current_cores=2,
        execs_total=2_000_000,
        execs_per_sec=2000.0,
        cov_edges=1500,
        recent_edge_gain=0,
        plateau_secs=600.0,
        crashes_found=0,
        corpus_size=30,
        corpus_duplicate_ratio=0.8,
        samples=[
            CoverageSample(elapsed_secs=0.0, total_execs=0, cov_edges=0),
            CoverageSample(elapsed_secs=60.0, total_execs=120_000, cov_edges=1500),
            CoverageSample(elapsed_secs=120.0, total_execs=240_000, cov_edges=1500),
            CoverageSample(elapsed_secs=180.0, total_execs=360_000, cov_edges=1500),
            CoverageSample(elapsed_secs=240.0, total_execs=480_000, cov_edges=1500),
            CoverageSample(elapsed_secs=300.0, total_execs=600_000, cov_edges=1500),
            CoverageSample(elapsed_secs=360.0, total_execs=720_000, cov_edges=1500),
            CoverageSample(elapsed_secs=420.0, total_execs=840_000, cov_edges=1500),
        ],
        static_roi_score=0.3,
        pulls=1,
    )


def test_closed_loop_control_plan_multi_target() -> None:
    targets = [
        _make_http_parser(),
        _make_dns_parser(),
        _make_tiny_util(),
    ]

    plan = compute_campaign_control_plan(targets, total_cores=12, round_number=5)

    assert isinstance(plan, CampaignControlPlan)
    assert plan.round_number == 5
    assert plan.total_cores == 12

    # Core allocations must sum to total_cores.
    assert sum(plan.core_allocations.values()) == 12

    # http_parser: booming -> SYNTH_REGRESSION with CRITICAL priority.
    http_actions = [a for a in plan.actions if a.target_id == "http_parser"]
    synth_actions = [a for a in http_actions if a.action == "SYNTH_REGRESSION"]
    assert synth_actions, "expected SYNTH_REGRESSION for http_parser"
    assert synth_actions[0].priority == "CRITICAL"

    # dns_parser: stalled -> TRIGGER_G2FUZZ_BOOST and MINIMIZE_CORPUS.
    dns_actions = [a for a in plan.actions if a.target_id == "dns_parser"]
    dns_action_kinds = {a.action for a in dns_actions}
    assert "TRIGGER_G2FUZZ_BOOST" in dns_action_kinds
    assert "MINIMIZE_CORPUS" in dns_action_kinds

    # SYNC_CORPUS must be emitted somewhere.
    all_action_kinds = {a.action for a in plan.actions}
    assert "SYNC_CORPUS" in all_action_kinds

    # to_dict must be JSON-serializable.
    plan_dict = plan.to_dict()
    json.dumps(plan_dict)

    # to_markdown must render cleanly (non-empty, contains target ids).
    md = plan.to_markdown()
    assert isinstance(md, str)
    assert len(md) > 0
    assert "http_parser" in md
    assert "dns_parser" in md
    assert "tiny_util" in md


def test_empty_targets_and_single_healthy_target() -> None:
    # Empty list -> clean empty plan, zero exceptions.
    empty_plan = compute_campaign_control_plan([], total_cores=8, round_number=1)
    assert isinstance(empty_plan, CampaignControlPlan)
    assert sum(empty_plan.core_allocations.values()) == 0
    assert empty_plan.actions == []
    assert empty_plan.saturated_targets == []
    assert empty_plan.boost_candidates == []
    json.dumps(empty_plan.to_dict())
    assert isinstance(empty_plan.to_markdown(), str)

    # Single healthy target with no crashes/plateau -> clean plan with exact core count.
    healthy = TargetCampaignInput(
        target_id="healthy_target",
        current_cores=4,
        execs_total=500_000,
        execs_per_sec=1000.0,
        cov_edges=4000,
        recent_edge_gain=10,
        plateau_secs=0.0,
        crashes_found=0,
        corpus_size=80,
        corpus_duplicate_ratio=0.02,
        samples=[
            CoverageSample(elapsed_secs=0.0, total_execs=0, cov_edges=0),
            CoverageSample(elapsed_secs=60.0, total_execs=60_000, cov_edges=800),
            CoverageSample(elapsed_secs=120.0, total_execs=120_000, cov_edges=1600),
            CoverageSample(elapsed_secs=180.0, total_execs=180_000, cov_edges=2400),
            CoverageSample(elapsed_secs=240.0, total_execs=240_000, cov_edges=3200),
            CoverageSample(elapsed_secs=300.0, total_execs=300_000, cov_edges=4000),
        ],
        static_roi_score=0.8,
        pulls=1,
    )

    healthy_plan = compute_campaign_control_plan([healthy], total_cores=6, round_number=3)
    assert isinstance(healthy_plan, CampaignControlPlan)
    assert sum(healthy_plan.core_allocations.values()) == 6
    assert "healthy_target" in healthy_plan.core_allocations
    json.dumps(healthy_plan.to_dict())
    assert isinstance(healthy_plan.to_markdown(), str)
