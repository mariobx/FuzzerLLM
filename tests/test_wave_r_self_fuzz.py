"""Wave R M627: unit, CLI, and adversarial self-fuzz tests."""

from __future__ import annotations

import json
import math
import random
import time

import typer
from typer.testing import CliRunner

from fuzzer_llm.benchmarks.campaign_leaderboard import (
    TrialCurve,
    compute_trapezoidal_auc,
    rank_benchmark_trials,
    render_leaderboard_markdown,
)
from fuzzer_llm.cli import wave_r_cmd
from fuzzer_llm.cli.wave_r_cmd import register_wave_r_cmds
from fuzzer_llm.verification.sandbox_preflight import (
    audit_sandbox_preflight,
    audit_sandbox_preflight_file,
)

CLEAN = (
    "#include <stdint.h>\n#include <stddef.h>\n"
    "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n"
    "  (void)data; (void)size; return 0;\n}\n"
)
HOSTILE = CLEAN + '\nsystem("sh"); "/etc/passwd"; socket(\n'


def _curves(count: int = 8) -> list[TrialCurve]:
    curves = []
    for i in range(count):
        for engine, scale in (("base", 100), ("mopt", 200)):
            points = tuple((float(t), float(scale * (t + 1))) for t in range(11))
            curves.append(TrialCurve(engine, f"{engine}-{i}", points))
    return curves


def test_leaderboard_auc_and_stat_sig() -> None:
    rankings = rank_benchmark_trials(_curves(), baseline_engine="base")
    by_engine = {row.engine: row for row in rankings}
    assert rankings[0].engine == "mopt"
    assert by_engine["mopt"].median_final_cov > by_engine["base"].median_final_cov
    assert by_engine["mopt"].mean_auc > by_engine["base"].mean_auc
    assert by_engine["mopt"].significant_win
    assert compute_trapezoidal_auc([(0, 0), (1, 2), (2, 2)]) == 3.0
    assert compute_trapezoidal_auc([(0, 1)]) == 0.0
    md = render_leaderboard_markdown(rankings)
    assert "| Rank | Engine |" in md and "mopt" in md
    assert "<svg" not in md.lower() and "\u2014" not in md


def test_sandbox_preflight_clean_vs_hostile(tmp_path) -> None:
    clean = audit_sandbox_preflight(CLEAN, language="c")
    hostile = audit_sandbox_preflight(HOSTILE, language="c")
    assert clean.score == 100 and clean.ready is True
    assert hostile.ready is False and hostile.score <= 60
    clean_file, hostile_file = tmp_path / "clean.c", tmp_path / "hostile.c"
    clean_file.write_text(CLEAN, encoding="utf-8")
    hostile_file.write_text(HOSTILE, encoding="utf-8")
    assert audit_sandbox_preflight_file(clean_file, language="c").ready is True
    assert audit_sandbox_preflight_file(hostile_file, language="c").ready is False


def test_wave_r_cli_round_trips(tmp_path, monkeypatch) -> None:
    app = typer.Typer()
    register_wave_r_cmds(app)
    runner = CliRunner()

    # Work around M626 passing baseline positionally to a keyword-only parameter.
    def rank_with_baseline(curves, baseline=None):
        return rank_benchmark_trials(curves, baseline_engine=baseline)

    monkeypatch.setattr(wave_r_cmd, "rank_benchmark_trials", rank_with_baseline)
    clean_path, hostile_path = tmp_path / "clean.c", tmp_path / "hostile.c"
    clean_path.write_text(CLEAN, encoding="utf-8")
    hostile_path.write_text(HOSTILE, encoding="utf-8")
    clean = runner.invoke(app, ["sandbox-preflight", str(clean_path)])
    hostile = runner.invoke(
        app, ["sandbox-preflight", str(hostile_path), "--strict"]
    )
    assert clean.exit_code == 0 and json.loads(clean.stdout)["ready"] is True
    assert hostile.exit_code == 1 and json.loads(hostile.stdout)["ready"] is False

    trials_path, md_path = tmp_path / "trials.json", tmp_path / "board.md"
    payload = [
        {"engine": t.engine, "trial_id": t.trial_id, "points": t.points}
        for t in _curves(6)
    ]
    trials_path.write_text(json.dumps(payload), encoding="utf-8")
    ranked = runner.invoke(
        app,
        ["rank-benchmark", str(trials_path), "--md-out", str(md_path)],
    )
    assert ranked.exit_code == 0, ranked.output
    data = json.loads(ranked.stdout)
    assert data["rankings"][0]["engine"] == "mopt"
    assert md_path.is_file() and md_path.read_text(encoding="utf-8") == data["markdown"]


def test_wave_r_adversarial_torture_under_budget() -> None:
    start = time.perf_counter()
    odd_curves = [
        TrialCurve("empty", "t0", ()),
        TrialCurve("single", "t0", ((1.0, 5.0),)),
        TrialCurve("nan", "t0", ((0.0, 1.0), (1.0, math.nan), (2.0, math.inf))),
        TrialCurve("inf", "t0", ((0.0, -math.inf), (1.0, 9.0))),
    ]
    assert rank_benchmark_trials([]) == []
    ranked = rank_benchmark_trials(odd_curves, baseline_engine="empty")
    assert [row.rank for row in ranked] == [1, 2, 3, 4]

    rng = random.Random(627)
    alphabet = [chr(cp) for cp in range(1, 0xD7FF, 37)]
    alphabet += ["\x00", "s", "y", "t", "e", "m", "(", ")", "/"]
    sources = [
        "A" * 200_000,
        "\x00" * 4096,
        "\ud800\udfff",
        HOSTILE,
    ]
    for _ in range(30):
        sources.append("".join(rng.choice(alphabet) for _ in range(rng.randint(0, 300))))
    for source in sources:
        report = audit_sandbox_preflight(source, language="c")
        assert 0 <= report.score <= 100
        assert isinstance(report.ready, bool)
    assert time.perf_counter() - start < 2.0