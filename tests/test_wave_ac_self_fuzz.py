"""M715: self-fuzzing & E2E verification tests for Wave AC (M710/M711/M714)."""

from __future__ import annotations

import contextlib
import json
from pathlib import Path
from typing import Any

import typer
from typer.testing import CliRunner

from fuzzer_llm.benchmarks.fuzzbench_rank_sbom import (
    build_corpus_sbom,
    rank_engines_friedman,
)
from fuzzer_llm.cli.wave_ac_cmd import register_wave_ac_cmds
from fuzzer_llm.ingestion.introspector_blocker import (
    load_introspector_summary,
    score_introspector_blockers,
)


def _finite(value: Any) -> bool:
    return isinstance(value, (int, float)) and value == value and abs(value) != float("inf")


def test_introspector_blockers_ranking_and_adversarial() -> None:
    summary = {
        "functions": [
            {"function": "reached_low", "cyclomatic_complexity": 3, "reachable": True, "branch_count": 2, "sanitizer_distance": 0},
            {"function": "unreached_high", "cyclomatic_complexity": 120, "reachable": False, "branch_count": 200, "sanitizer_distance": 0},
        ]
    }
    r1 = score_introspector_blockers(summary)
    r2 = score_introspector_blockers(summary)
    assert r1 == r2
    findings = r1["findings"]
    assert findings[0]["function"] == "unreached_high"
    assert findings[0]["blocker_score"] > findings[1]["blocker_score"]
    assert all(_finite(f["blocker_score"]) for f in findings)

    # Adversarial score inputs: must never raise
    for bad in (
        {},
        {"functions": "not-a-list"},
        {"functions": ["not-a-dict"]},
        {"functions": [{"function": "x", "cyclomatic_complexity": float("nan"), "branch_count": float("inf")}]},
        {"functions": [{"function": "y", "cyclomatic_complexity": -5, "reachable": "yes"}]},
        None,
    ):
        try:
            out = score_introspector_blockers(bad)
        except Exception as exc:  # noqa: BLE001
            raise AssertionError(f"score_introspector_blockers raised on {bad!r}: {exc}") from exc
        assert isinstance(out, dict) and "findings" in out

    # Adversarial loader: malformed JSON / missing file
    tmp = Path(__file__).parent / "_tmp_bad.json"
    tmp.write_text("{not valid json", encoding="utf-8")
    try:
        assert load_introspector_summary(tmp) == {}
    finally:
        tmp.unlink()
    assert load_introspector_summary(Path("/nonexistent/path/xyz.json")) == {}


def test_fuzzbench_rank_friedman_determinism_and_adversarial() -> None:
    scores = {
        "libfuzzer": [10.0, 12.0, 14.0, 11.0],
        "afl": [8.0, 9.0, 9.5, 8.5],
        "honggfuzz": [6.0, 7.0, 6.5, 5.0],
    }
    r1 = rank_engines_friedman(scores)
    r2 = rank_engines_friedman(scores)
    assert r1 == r2
    assert r1["engines"][0] == "libfuzzer"
    best = r1["engine_details"][0]
    assert best["mean_rank"] == 1.0
    assert r1["friedman_chi2"] > 0
    pw = r1["pairwise"]
    assert pw["libfuzzer"]["afl"]["wins"] + pw["libfuzzer"]["afl"]["ties"] + pw["libfuzzer"]["afl"]["losses"] == r1["trials_used"]
    assert pw["libfuzzer"]["afl"]["wins"] == pw["afl"]["libfuzzer"]["losses"]

    for bad in (
        {},
        {"a": []},
        {"a": [1.0, float("nan"), float("inf")]},
        {"a": [1.0, 2.0, 3.0]},
        {"a": "not-a-list", "b": [1.0]},
        {"a": [float("-inf"), 1.0], "b": [float("nan"), 2.0]},
    ):
        try:
            out = rank_engines_friedman(bad)
        except Exception as exc:  # noqa: BLE001
            raise AssertionError(f"rank_engines_friedman raised on {bad!r}: {exc}") from exc
        assert isinstance(out, dict)


def test_corpus_sbom_digest_and_symlink_escape(tmp_path: Path) -> None:
    corpus = tmp_path / "corpus"
    (corpus / "nested" / "deep").mkdir(parents=True)
    (corpus / "seed1").write_text("alpha", encoding="utf-8")
    (corpus / "nested" / "seed2").write_text("beta", encoding="utf-8")
    (corpus / "nested" / "deep" / "seed3").write_text("gamma", encoding="utf-8")
    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")
    escape = corpus / "escape_link"
    with contextlib.suppress(OSError, NotImplementedError):
        escape.symlink_to(outside)

    sbom1 = build_corpus_sbom(corpus, campaign_id="fuzz")
    sbom2 = build_corpus_sbom(corpus, campaign_id="fuzz")
    assert sbom1 == sbom2
    assert sbom1["corpus_digest"] == sbom2["corpus_digest"]
    rel_paths = [e["rel_path"] for e in sbom1["entries"]]
    assert "escape_link" not in rel_paths
    assert rel_paths == sorted(rel_paths)
    assert sbom1["total_files"] == 3


def test_wave_ac_cli_commands(tmp_path: Path) -> None:
    summary_file = tmp_path / "summary.json"
    summary_file.write_text(
        json.dumps(
            {
                "functions": [
                    {"function": "hot", "cyclomatic_complexity": 80, "reachable": False, "branch_count": 150, "sanitizer_distance": 0}
                ]
            }
        ),
        encoding="utf-8",
    )
    scores_file = tmp_path / "scores.json"
    scores_file.write_text(
        json.dumps({"libfuzzer": [10.0, 11.0], "afl": [5.0, 6.0]}),
        encoding="utf-8",
    )
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "seed").write_text("data", encoding="utf-8")

    app = typer.Typer()
    register_wave_ac_cmds(app)
    runner = CliRunner()

    res1 = runner.invoke(app, ["introspector-blockers", str(summary_file), "--json"])
    assert res1.exit_code == 0, res1.output
    payload1 = json.loads(res1.stdout)
    assert "findings" in payload1 and payload1["findings"][0]["function"] == "hot"

    res2 = runner.invoke(
        app,
        ["fuzzbench-sbom", "--scores-json", str(scores_file), "--corpus-dir", str(corpus), "--json"],
    )
    assert res2.exit_code == 0, res2.output
    payload2 = json.loads(res2.stdout)
    assert "ranking" in payload2 and "sbom" in payload2 and "engines" in payload2["ranking"]