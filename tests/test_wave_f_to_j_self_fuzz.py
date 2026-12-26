"""Wave K M571: Self-Fuzz Adversarial Torture Suite v2 (Wave F-K parsers/analyzers).

Deterministic seeded random. Zero crashes. Wall-clock < 2.0s (ReDoS regression guard).
"""

from __future__ import annotations

import contextlib
import random
import time

import pytest

from fuzzer_llm.benchmarks.stat_sig import mann_whitney_u, vargha_delaney_a12
from fuzzer_llm.ingestion.beacon_pruner import compute_beacon_pruning
from fuzzer_llm.ingestion.concurrency_ranker import score_concurrency_hazards
from fuzzer_llm.ingestion.parser_boundary import boundary_roi_bonus, detect_parser_boundaries
from fuzzer_llm.ingestion.roi_explainability import score_taint_reachability
from fuzzer_llm.ingestion.roi_fusion import fuse_wave_g_signals
from fuzzer_llm.oracles.exploitability_scorer import score_crash_exploitability
from fuzzer_llm.remediation.plateau_orchestrator import plan_plateau_remediation
from fuzzer_llm.verification.adaptive_grammar import update_template_weights
from fuzzer_llm.verification.auto_dict_extractor import extract_dict_tokens, render_libfuzzer_dict
from fuzzer_llm.verification.coverage_delta_tracker import compute_coverage_delta
from fuzzer_llm.verification.harness_grader_v2 import grade_harness_v2
from fuzzer_llm.verification.i2s_mutator import apply_i2s_mutations, parse_cmp_trace
from fuzzer_llm.verification.semantic_crash_clusterer import cluster_crashes_semantic

_TOLERABLE = (TypeError, ValueError, KeyError, IndexError, AttributeError, RuntimeError, OverflowError)


def _build_hostile_payloads() -> list[str]:
    rng = random.Random(0x571_FACE)
    payloads: list[str] = [
        "",
        " ",
        "\x00" * 4096,
        "A" * 200_000,
        "[" * 50_000,
        "{" * 20_000,
        "\ud800",
        "\udfff",
        "\ud800\udfff",
        "not json {{{",
        "<expr> ::= <expr> <expr> | <expr>",
        "PUSH R1\nPOP R1\nCMP\nJMP invalid",
        "\r\n\t " * 100,
        "🍕" * 500,
        "\u200b" * 1000,
        "\x7f\x01\x02\x03\x04\x05",
    ]
    for _ in range(100):
        n = rng.randint(0, 512)
        payloads.append("".join(chr(rng.randint(0, 0x10FFFF)) for _ in range(n)))
    return payloads


HOSTILE: list[str] = _build_hostile_payloads()
ADVERSARIAL_FLOATS: list[float] = [
    float("nan"),
    float("inf"),
    float("-inf"),
    -1e308,
    1e308,
    -0.0,
    0.0,
    5e-324,
    -5e-324,
]


@pytest.fixture(scope="module")
def hostile() -> list[str]:
    return HOSTILE


@pytest.fixture(scope="module")
def adv_floats() -> list[float]:
    return ADVERSARIAL_FLOATS


def _safe(fn, *args, **kwargs):
    with contextlib.suppress(*_TOLERABLE):
        return fn(*args, **kwargs)
    return None


def test_wave_f_k_hostile_payloads_no_crash(hostile: list[str]) -> None:
    t0 = time.perf_counter()
    for p in hostile:
        _safe(score_taint_reachability, {"source": p, "sink": p}, {p: [p]})
        _safe(detect_parser_boundaries, p)
        _safe(boundary_roi_bonus, {"sum": 1.0, "count": 1}, p)
        _safe(score_concurrency_hazards, {"target": p, "calls": [p]})
        _safe(fuse_wave_g_signals, {"a": 0.5, "b": 0.5, "scores": {p: 0.5}})
        _safe(extract_dict_tokens, p)
        _safe(render_libfuzzer_dict, {p: 1} if p else {})
        _safe(parse_cmp_trace, p)
        _safe(apply_i2s_mutations, bytearray(p.encode("utf-8", "ignore")), p)
        _safe(grade_harness_v2, p, {"iterations": 1})
        _safe(score_crash_exploitability, {"stack": p, "signal": p})
        _safe(plan_plateau_remediation, {"history": [p], "iterations": 1})
        _safe(cluster_crashes_semantic, [{"stack": p, "hash": p}, {"stack": p, "hash": p}])
        _safe(compute_beacon_pruning, p)
        _safe(compute_coverage_delta, {p: 1.0}, {p: 2.0})
        _safe(update_template_weights, {p: 1.0}, {p: 1.0})
    elapsed = time.perf_counter() - t0
    assert elapsed < 2.0, f"Wave F-K hostile payload torture took {elapsed:.3f}s (ReDoS guard)"


def test_wave_f_k_adversarial_floats_no_crash(adv_floats: list[float]) -> None:
    t0 = time.perf_counter()
    samples = list(adv_floats)
    for _ in range(20):
        samples.extend(adv_floats)
    for f in samples:
        _safe(score_taint_reachability, {"score": f, "weight": f})
        _safe(boundary_roi_bonus, {"sum": f, "count": 1})
        _safe(score_concurrency_hazards, {"score": f, "target": "x"})
        _safe(fuse_wave_g_signals, {"a": f, "b": f, "scores": f})
        _safe(mann_whitney_u, [f, f, f], [f, f])
        _safe(vargha_delaney_a12, [f, f], [f])
        _safe(score_crash_exploitability, {"score": f, "severity": f})
        _safe(plan_plateau_remediation, {"history": [f, f], "iterations": 1})
        _safe(compute_beacon_pruning, f)
        _safe(compute_coverage_delta, {"score": f}, {"score": f})
        _safe(update_template_weights, {"w": f}, {"w": f})
    elapsed = time.perf_counter() - t0
    assert elapsed < 2.0, f"adversarial float torture took {elapsed:.3f}s"


def test_wave_f_k_total_torture_under_budget(hostile: list[str], adv_floats: list[float]) -> None:
    t0 = time.perf_counter()
    for p in hostile[:25]:
        _safe(score_taint_reachability, {"source": p, "sink": p})
        _safe(detect_parser_boundaries, p)
        _safe(parse_cmp_trace, p)
        _safe(grade_harness_v2, p, {"iterations": 1})
        _safe(compute_beacon_pruning, p)
        _safe(compute_coverage_delta, {p: 1}, {p: 2})
    for f in adv_floats:
        _safe(mann_whitney_u, [f], [f])
        _safe(vargha_delaney_a12, [f], [f])
    elapsed = time.perf_counter() - t0
    assert elapsed < 3.0, f"total torture elapsed {elapsed:.3f}s"