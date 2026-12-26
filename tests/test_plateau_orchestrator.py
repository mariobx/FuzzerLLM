"""Offline deterministic unit tests for Wave H M544 plateau orchestrator."""


from fuzzer_llm.remediation.plateau_orchestrator import (
    PlateauSignal,
    RemediationAction,
    plan_plateau_remediation,
)


def _kinds(actions):
    return [a.kind for a in actions]


def _priorities(actions):
    return [a.priority for a in actions]


def test_healthy_non_stalled_returns_empty():
    sig = PlateauSignal(target_id="t1", stalled_intervals=1, rss_leaking=False)
    assert plan_plateau_remediation(sig) == []


def test_magic_byte_stall_recommends_z3_then_auto_dict():
    sig = PlateauSignal(
        target_id="t2",
        stalled_intervals=5,
        blocker_kinds=["magic_bytes"],
        has_dict=False,
    )
    actions = plan_plateau_remediation(sig)
    kinds = _kinds(actions)
    assert "z3_smt_solve" in kinds
    assert "auto_dict_extract" in kinds
    assert kinds.index("z3_smt_solve") < kinds.index("auto_dict_extract")
    assert _priorities(actions) == list(range(1, len(actions) + 1))


def test_corpus_bloat_adds_cmin():
    sig = PlateauSignal(target_id="t3", stalled_intervals=5, corpus_count=5000)
    kinds = _kinds(plan_plateau_remediation(sig))
    assert "corpus_distill_cmin" in kinds


def test_rss_leak_is_priority_one():
    sig = PlateauSignal(
        target_id="t4",
        stalled_intervals=5,
        blocker_kinds=["magic_bytes"],
        corpus_count=5000,
        rss_leaking=True,
    )
    actions = plan_plateau_remediation(sig)
    assert actions[0].kind == "rss_leak_isolate"
    assert actions[0].priority == 1


def test_power_schedule_cycles_explore_fast_coe_rare():
    expected = {"explore": "fast", "fast": "coe", "coe": "rare"}
    for current, nxt in expected.items():
        sig = PlateauSignal(
            target_id="t5",
            stalled_intervals=3,
            current_schedule=current,
        )
        actions = plan_plateau_remediation(sig)
        sw = [a for a in actions if a.kind == "switch_power_schedule"]
        assert len(sw) == 1
        assert sw[0].params["from"] == current
        assert sw[0].params["to"] == nxt


def test_nan_inf_negative_values_never_raise():
    bad_vals = [float("nan"), float("inf"), float("-inf"), -1, -5.5, "oops", None]
    for bad in bad_vals:
        sig = PlateauSignal(
            target_id="t6",
            stalled_intervals=bad,
            edge_gain_last_window=bad,
            corpus_count=bad,
            execs_per_sec=bad,
            blocker_kinds=["magic_bytes"],
        )
        actions = plan_plateau_remediation(sig)
        assert all(isinstance(a, RemediationAction) for a in actions)
        assert _priorities(actions) == list(range(1, len(actions) + 1))