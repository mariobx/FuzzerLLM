"""Wave F unit and real bwrap integration tests (M148-M153)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from fuzzer_llm.cli.app import app
from fuzzer_llm.verification.fake_def_guard import check_fake_definitions
from fuzzer_llm.verification.js_rust_smoke import (
    run_js_smoke_in_bwrap,
    run_rust_smoke_in_bwrap,
)
from fuzzer_llm.verification.run_compare import (
    compare_runs,
    format_comparison_markdown,
    load_run_metrics,
)
from fuzzer_llm.verification.sandbox import select_sandbox


def test_fake_def_guard_python_clean_shadow_mock() -> None:
    report = check_fake_definitions("python", "p.parse(b'x')\n", "p.parse")
    assert report.clean is True
    assert report.language == "python"
    assert report.target_name == "parse"

    shadow = check_fake_definitions("python", "def parse(x):\n    return x\n", "parse")
    assert shadow.clean is False
    assert any(f.rule == "shadowed_target_def" for f in shadow.findings)

    mocked = check_fake_definitions(
        "python",
        "from unittest.mock import patch\npatch('p.parse')\n",
        "p.parse",
    )
    assert mocked.clean is False
    assert any(f.rule == "mocked_target" for f in mocked.findings)

    unref = check_fake_definitions("python", "print('hello')\n", "parse")
    assert unref.clean is True
    assert any(f.rule == "target_not_referenced" for f in unref.findings)


def test_fake_def_guard_c_and_js() -> None:
    c_redef = check_fake_definitions("c", "int parse(int x) { return x; }\n", "parse")
    assert c_redef.clean is False
    assert any(f.rule == "shadowed_target_def" for f in c_redef.findings)

    c_macro = check_fake_definitions("c", "#define parse(x) ((x) + 1)\n", "parse")
    assert c_macro.clean is False
    assert any(f.rule == "macro_shadow_target" for f in c_macro.findings)

    js_redef = check_fake_definitions("js", "function parse(x) { return x; }\n", "parse")
    assert js_redef.clean is False
    assert any(f.rule == "shadowed_target_def" for f in js_redef.findings)

    js_mock = check_fake_definitions("js", 'jest.mock("parse")\n', "parse")
    assert js_mock.clean is False
    assert any(f.rule == "mocked_target" for f in js_mock.findings)


def test_run_compare_metrics_and_markdown(tmp_path: Path) -> None:
    run_a = tmp_path / "run_a"
    run_b = tmp_path / "run_b"
    (run_a / "t1" / "reports").mkdir(parents=True)
    (run_b / "t1" / "reports").mkdir(parents=True)

    (run_a / "run_summary.json").write_text(
        json.dumps({"model": "m-a", "total_targets": 1, "tiers": {"GOLD": 0}, "total_cost_usd": 0.01}),
        encoding="utf-8",
    )
    (run_b / "run_summary.json").write_text(
        json.dumps({"model": "m-b", "total_targets": 1, "tiers": {"GOLD": 1}, "total_cost_usd": 0.02}),
        encoding="utf-8",
    )
    (run_a / "t1" / "reports" / "smoke_verify.json").write_text(
        json.dumps({"status": "passed_blind", "cov_edges": 0, "execs": 100}),
        encoding="utf-8",
    )
    (run_b / "t1" / "reports" / "smoke_verify.json").write_text(
        json.dumps({"status": "passed_with_cov", "cov_edges": 25, "execs": 500}),
        encoding="utf-8",
    )
    (run_b / "t1" / "reports" / "crash_validation.json").write_text(
        json.dumps({"confidence": "high", "is_likely_false_positive": False}),
        encoding="utf-8",
    )

    ma = load_run_metrics(run_a)
    mb = load_run_metrics(run_b)
    assert ma.blind == 1 and mb.cov_pass == 1 and mb.high_conf_bugs == 1

    cmp = compare_runs(run_a, run_b)
    assert cmp.cov_pass_delta == 1
    assert cmp.blind_delta == -1
    assert cmp.high_conf_bug_delta == 1
    assert len(cmp.improved_targets) == 1
    assert cmp.improved_targets[0].cov_delta == 25

    md = format_comparison_markdown(cmp)
    assert "Run Comparison Scoreboard" in md
    assert "+25" in md
    assert "m-a" in md and "m-b" in md


def test_compare_cli_missing_dir_exits_2(tmp_path: Path) -> None:
    runner = CliRunner()
    res = runner.invoke(app, ["compare", str(tmp_path / "a"), str(tmp_path / "b")])
    assert res.exit_code == 2


@pytest.mark.skipif(
    shutil.which("bwrap") is None or shutil.which("node") is None,
    reason="bwrap or node not available",
)
def test_js_smoke_in_bwrap_pass_and_crash(tmp_path: Path) -> None:
    bundle = tmp_path / "js_bundle"
    seeds = bundle / "seeds"
    seeds.mkdir(parents=True)
    (seeds / "s1").write_bytes(b"ok")
    (seeds / "s2").write_bytes(b"world")

    (bundle / "fuzz_target.js").write_text(
        "module.exports.fuzz = function(data) { if (data.length > 1000) throw new Error('big'); };\n",
        encoding="utf-8",
    )
    ok_res = run_js_smoke_in_bwrap(bundle, max_seeds=8, timeout_seconds=8)
    assert ok_res.status == "passed_with_cov"
    assert ok_res.execs == 2

    (bundle / "fuzz_target.js").write_text(
        "module.exports.fuzz = function(data) { if (data.toString() === 'ok') throw new Error('boom'); };\n",
        encoding="utf-8",
    )
    crash_res = run_js_smoke_in_bwrap(bundle, max_seeds=8, timeout_seconds=8)
    assert crash_res.status == "crash_candidate"


@pytest.mark.skipif(
    shutil.which("bwrap") is None or shutil.which("rustc") is None,
    reason="bwrap or rustc not available",
)
def test_rust_smoke_in_bwrap_syntax_error(tmp_path: Path) -> None:
    bundle = tmp_path / "rs_bundle"
    bundle.mkdir()

    (bundle / "fuzz_target.rs").write_text("pub fn f() { let x = }\n", encoding="utf-8")
    bad_res = run_rust_smoke_in_bwrap(bundle, timeout_seconds=20)
    assert bad_res.status == "compile_error"

    (bundle / "fuzz_target.rs").write_text("pub fn f(data: &[u8]) -> usize { data.len() }\n", encoding="utf-8")
    ok_res = run_rust_smoke_in_bwrap(bundle, timeout_seconds=20)
    assert ok_res.status == "passed_with_cov"


def test_select_sandbox_auto_prefers_usable_backend(monkeypatch: pytest.MonkeyPatch) -> None:
    import fuzzer_llm.verification.sandbox as sandbox_mod

    monkeypatch.setattr(shutil, "which", lambda cmd: f"/usr/bin/{cmd}")
    monkeypatch.setattr(sandbox_mod, "_is_backend_usable", lambda name: name == "bwrap")
    assert select_sandbox("auto").tier == "bwrap"
