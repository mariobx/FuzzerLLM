"""Offline deterministic tests for Wave F M531 semantic clustering and diff."""

from __future__ import annotations

from fuzzer_llm.verification.cross_version_diff import (
    ReplayOutcome,
    diff_replay_outcomes,
)
from fuzzer_llm.verification.semantic_crash_clusterer import (
    CrashRecord,
    cluster_crashes_semantic,
)


def test_semantic_clustering_merges_same_root_cause_and_separates_distinct_cwes():
    crashes = [
        CrashRecord(
            crash_id="c1",
            signal="SIGSEGV",
            cwe="CWE-787",
            root_cause="heap_oob_write",
            frames=["parse_header+0x10", "main"],
        ),
        CrashRecord(
            crash_id="c2",
            signal="SIGSEGV",
            cwe="CWE-787",
            root_cause="heap_oob_write",
            frames=["parse_header+0x44", "main"],
        ),
        CrashRecord(
            crash_id="c3",
            signal="SIGSEGV",
            cwe="CWE-476",
            root_cause="null_deref",
            frames=["decode_frame", "main"],
        ),
        CrashRecord(
            crash_id="c4",
            signal="SIGSEGV",
            frames=["parse_header+0x99", "main"],
        ),
    ]
    diagnoses = {"c4": {"cwe": "CWE-787", "root_cause": "heap_oob_write"}}

    clusters = cluster_crashes_semantic(crashes, diagnoses=diagnoses)

    assert len(clusters) == 2
    by_members = {tuple(c.member_ids): c for c in clusters}
    assert set(by_members) == {("c1", "c2", "c4"), ("c3",)}

    oob = by_members[("c1", "c2", "c4")]
    assert oob.size == 3
    assert oob.representative_crash_id == "c1"
    assert oob.cwe == "CWE-787"
    assert oob.root_cause == "heap_oob_write"
    # canonical frames are frequency-ordered with deterministic title tiebreak
    assert oob.canonical_frames == ["main", "parse_header"]
    assert oob.cluster_id.startswith("sem-")

    null = by_members[("c3",)]
    assert null.size == 1
    assert null.cwe == "CWE-476"
    assert null.root_cause == "null_deref"
    assert null.canonical_frames == ["decode_frame", "main"]

    # deterministic cluster_id across repeated runs
    clusters_again = cluster_crashes_semantic(
        list(reversed(crashes)), diagnoses=diagnoses
    )
    assert [c.cluster_id for c in clusters] == [c.cluster_id for c in clusters_again]

    # to_dict structure
    oob_dict = oob.to_dict()
    assert oob_dict == {
        "cluster_id": oob.cluster_id,
        "representative_crash_id": "c1",
        "root_cause": "heap_oob_write",
        "cwe": "CWE-787",
        "canonical_frames": ["main", "parse_header"],
        "member_ids": ["c1", "c2", "c4"],
        "size": 3,
        "confidence": oob.confidence,
    }
    assert isinstance(oob_dict["confidence"], float)
    assert [c.to_dict() for c in clusters] == [c.to_dict() for c in clusters_again]


def test_cross_version_diff_detects_new_fixed_divergence_and_perf_regression():
    v1 = [
        ReplayOutcome(seed_id="s_new", exit_code=0),
        ReplayOutcome(
            seed_id="s_fixed", crashed=True, crash_signature="SIGSEGV@a"
        ),
        ReplayOutcome(
            seed_id="s_sig", crashed=True, crash_signature="SIGSEGV@a"
        ),
        ReplayOutcome(seed_id="s_exit", exit_code=0),
        ReplayOutcome(
            seed_id="s_out", exit_code=0, stdout_hash="aaa"
        ),
        ReplayOutcome(seed_id="s_perf", duration_ms=5.0),
        ReplayOutcome(seed_id="s_nan", duration_ms=float("nan")),
        ReplayOutcome(seed_id="s_neg", duration_ms=-50.0),
    ]
    v2 = [
        ReplayOutcome(
            seed_id="s_new", crashed=True, crash_signature="SIGSEGV@b"
        ),
        ReplayOutcome(seed_id="s_fixed", exit_code=0),
        ReplayOutcome(
            seed_id="s_sig", crashed=True, crash_signature="SIGSEGV@b"
        ),
        ReplayOutcome(seed_id="s_exit", exit_code=1),
        ReplayOutcome(
            seed_id="s_out", exit_code=0, stdout_hash="bbb"
        ),
        ReplayOutcome(seed_id="s_perf", duration_ms=200.0),
        ReplayOutcome(seed_id="s_nan", duration_ms=float("nan")),
        ReplayOutcome(seed_id="s_neg", duration_ms=-100.0),
    ]

    summary = diff_replay_outcomes(v1, v2)

    assert summary.seeds_compared == 8
    assert summary.new_crashes == 1
    assert summary.fixed_crashes == 1
    assert summary.divergences == 3
    assert summary.perf_regressions == 1

    kinds = {f.kind for f in summary.findings}
    assert kinds == {
        "new_crash",
        "fixed_crash",
        "crash_signature_changed",
        "exit_code_divergence",
        "output_divergence",
        "perf_regression",
    }

    # NaN/negative durations must not trigger perf regressions
    perf_seeds = {f.seed_id for f in summary.findings if f.kind == "perf_regression"}
    assert perf_seeds == {"s_perf"}

    data = summary.to_dict()
    assert data["seeds_compared"] == 8
    assert data["new_crashes"] == 1
    assert data["fixed_crashes"] == 1
    assert data["divergences"] == 3
    assert data["perf_regressions"] == 1
    assert len(data["findings"]) == len(summary.findings)
    assert data["findings"] == [f.to_dict() for f in summary.findings]

    md = summary.to_markdown()
    assert md.startswith("# Cross-Version Diff Summary")
    assert "- Seeds compared: 8" in md
    assert "- New crashes: 1" in md
    assert "- Fixed crashes: 1" in md
    assert "- Divergences: 3" in md
    assert "- Perf regressions: 1" in md
    assert "| s_perf | perf_regression | low |" in md
    for f in summary.findings:
        assert f"| {f.seed_id} | {f.kind} | {f.severity} |" in md