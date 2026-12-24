"""Wave A tests (M121-M128): sandbox, smoke runner, feedback, coverage, CLI, cost, and soundness."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from fuzzer_llm.backends.c_cpp.validator import validate_c_cpp_code
from fuzzer_llm.backends.go.validator import validate_go_code
from fuzzer_llm.backends.js_ts.validator import validate_js_ts_code
from fuzzer_llm.backends.kotlin.validator import validate_kotlin_code
from fuzzer_llm.backends.rust.validator import validate_rust_code
from fuzzer_llm.backends.swift.validator import validate_swift_code
from fuzzer_llm.cli.app import app
from fuzzer_llm.cost_tracker import PipelineCostTracker, estimate_model_cost
from fuzzer_llm.ir import HarnessSpec
from fuzzer_llm.verification.coverage_feedback import (
    build_coverage_mutation_plan,
    compute_coverage_efficiency,
    extract_recommended_dict_tokens,
)
from fuzzer_llm.verification.runtime_feedback import (
    diagnose_smoke_result,
    format_runtime_feedback_for_repair,
    summarize_smoke_batch,
)
from fuzzer_llm.verification.sandbox import (
    SANDBOX_PRIORITY,
    SandboxPolicy,
    SandboxUnavailableError,
    build_bwrap_cmd,
    build_container_cmd,
    build_scrubbed_env,
    detect_sandboxes,
    format_install_guide,
    select_sandbox,
)
from fuzzer_llm.verification.smoke_runner import (
    SmokeResult,
    classify_python_smoke_result,
    parse_libfuzzer_output,
)


def _smoke(status: str, **kwargs: object) -> SmokeResult:
    defaults: dict[str, object] = {
        "status": status,
        "language": "python",
        "bundle_dir": "/tmp/bundle",
        "sandbox_tier": "bwrap",
    }
    defaults.update(kwargs)
    return SmokeResult(**defaults)  # type: ignore[arg-type]


def test_sandbox_detection_policy_and_install_guide(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert SANDBOX_PRIORITY == ("incus", "docker", "podman", "bwrap")
    infos = detect_sandboxes()
    assert {i.tier for i in infos} == {"incus", "docker", "podman", "bwrap", "rlimit-unsandboxed"}

    with pytest.raises(SandboxUnavailableError):
        select_sandbox("unsandboxed", allow_unsandboxed=False)

    with pytest.raises(ValueError):
        select_sandbox("bogus-tier")

    monkeypatch.setattr("fuzzer_llm.verification.sandbox.shutil.which", lambda _name: None)
    with pytest.raises(SandboxUnavailableError) as exc_info:
        select_sandbox("auto", allow_unsandboxed=False)
    assert "bubblewrap" in exc_info.value.install_guide.lower()

    assert select_sandbox("auto", allow_unsandboxed=True).tier == "rlimit-unsandboxed"

    guide = format_install_guide(os_hint="arch")
    assert "pacman -S bubblewrap" in guide
    assert "macos" in guide.lower()

    env = build_scrubbed_env({"OPENAI_API_KEY": "x", "AWS_SECRET_KEY": "y", "SAFE_VAR": "1"})
    assert "OPENAI_API_KEY" not in env
    assert "AWS_SECRET_KEY" not in env
    assert env["SAFE_VAR"] == "1"

    cmd = build_bwrap_cmd(["python3", "-c", "print(1)"], work_dir=tmp_path, env={"A": "B"})
    assert cmd[0] == "bwrap"
    for flag in ("--unshare-all", "--cap-drop", "ALL", "--die-with-parent", "--new-session", "--clearenv"):
        assert flag in cmd
    assert "--share-net" not in cmd
    idx = cmd.index("--setenv")
    assert cmd[idx : idx + 3] == ["--setenv", "A", "B"] or "--setenv" in cmd[idx + 1 :]

    dcmd = build_container_cmd("docker", ["python3"], work_dir=tmp_path, policy=SandboxPolicy(allow_network=False))
    assert "--network" in dcmd and "none" in dcmd and "--cap-drop" in dcmd
    icmd = build_container_cmd("incus", ["python3"], work_dir=tmp_path)
    assert icmd[:3] == ["incus", "exec", "fuzzerllm-sandbox"]


def test_real_bwrap_isolation_hides_home_and_blocks_net(tmp_path: Path) -> None:
    if shutil.which("bwrap") is None:
        pytest.fail("bwrap is expected on this host for integration verification")
    work = tmp_path / "work"
    work.mkdir()
    secret = Path.home() / ".ssh"
    snippet = (
        "import os, socket, sys\n"
        f"assert not os.path.exists({str(secret)!r}), 'home secret leaked'\n"
        "assert 'SUPER_SECRET_TOKEN' not in os.environ, 'env secret leaked'\n"
        "try:\n"
        "    socket.create_connection(('1.1.1.1', 53), timeout=1)\n"
        "    raise AssertionError('network should be blocked')\n"
        "except OSError:\n"
        "    pass\n"
        "print('BWRAP_ISOLATED_OK')\n"
    )
    cmd = build_bwrap_cmd(
        ["/usr/bin/python3", "-c", snippet],
        work_dir=work,
        env=build_scrubbed_env({"SUPER_SECRET_TOKEN": "nope"}),
        policy=SandboxPolicy(allow_network=False),
    )
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False)
    assert proc.returncode == 0, proc.stderr
    assert "BWRAP_ISOLATED_OK" in proc.stdout


def test_parse_and_classify_libfuzzer_output() -> None:
    sample = (
        "WARNING: no interesting inputs were found so far.\n"
        "#1000 NEW cov: 42 ft: 199 corp: 9/100b lim: 45 exec/s: 500 rss: 44Mb\n"
        "stat::number_of_executed_units: 1200\n"
        "stat::average_exec_per_sec: 600\n"
        "stat::new_units_added: 12\n"
        "stat::slowest_unit_time_sec: 1.5\n"
        "stat::peak_rss_mb: 64\n"
        "Test unit written to /work/crash-abc\n"
    )
    parsed = parse_libfuzzer_output(sample)
    assert parsed["execs"] == 1200
    assert parsed["exec_per_sec"] == 600.0
    assert parsed["cov_edges"] == 42
    assert parsed["features"] == 199
    assert parsed["new_units"] == 12
    assert parsed["peak_rss_mb"] == 64
    assert parsed["crash_artifact"] == "/work/crash-abc"

    assert classify_python_smoke_result(1, "ParseDictionaryFile: error in line 9")[0] == "dict_error"
    assert classify_python_smoke_result(None, "", timed_out=True)[0] == "timeout"
    assert classify_python_smoke_result(1, "out-of-memory")[0] == "oom"
    assert classify_python_smoke_result(1, "SyntaxError: bad")[0] == "compile_error"
    assert classify_python_smoke_result(1, "NameError: name 'x' is not defined")[0] == "runtime_error"
    assert classify_python_smoke_result(77, "AssertionError: boom")[0] == "oracle_failure"
    assert classify_python_smoke_result(77, "=== Uncaught Python exception: ===\nZeroDivisionError: float modulo") == (
        "crash_candidate",
        "ZeroDivisionError",
        "ZeroDivisionError: float modulo",
    )
    blind_log = "WARNING: no interesting inputs were found so far.\nstat::new_units_added: 0\n"
    assert classify_python_smoke_result(0, blind_log)[0] == "passed_blind"
    assert classify_python_smoke_result(0, "stat::new_units_added: 5\ncov: 20")[0] == "passed_with_cov"


def test_runtime_feedback_and_batch_summary() -> None:
    d_ok = diagnose_smoke_result(_smoke("passed_with_cov", execs=500, cov_edges=30))
    assert d_ok.bucket == "ok" and not d_ok.needs_repair

    d_blind = diagnose_smoke_result(_smoke("passed_blind", blind_warning=True, execs=1000))
    assert d_blind.bucket == "instrumentation_blind" and d_blind.needs_repair

    d_dict = diagnose_smoke_result(_smoke("dict_error", error_kind="ParseDictionaryFile", error_summary="line 9"))
    assert d_dict.bucket == "harness_defect" and d_dict.needs_repair

    d_name = diagnose_smoke_result(_smoke("runtime_error", error_kind="NameError", error_summary="missing foo"))
    assert d_name.bucket == "harness_defect" and d_name.needs_repair

    d_orc_early = diagnose_smoke_result(
        _smoke("oracle_failure", error_kind="AssertionError", error_summary="lossless mismatch", execs=12)
    )
    assert d_orc_early.bucket == "oracle_too_strict" and d_orc_early.needs_repair

    d_crash = diagnose_smoke_result(_smoke("crash_candidate", error_kind="IndexError", execs=130))
    assert d_crash.bucket == "target_bug_candidate" and not d_crash.needs_repair

    d_domain = diagnose_smoke_result(
        _smoke("crash_candidate", error_kind="ExprEvalError", error_summary="empty expression", execs=1)
    )
    assert d_domain.bucket == "harness_defect" and d_domain.needs_repair

    block = format_runtime_feedback_for_repair(_smoke("dict_error", error_kind="ParseDictionaryFile"), d_dict)
    assert len(block) <= 1500 and "dict_error" in block

    batch = summarize_smoke_batch([_smoke("passed_with_cov", cov_edges=10, execs=50), _smoke("crash_candidate", execs=90)])
    assert batch["total_execs"] == 140
    assert len(batch["target_bug_candidates"]) == 1  # type: ignore[arg-type]


def test_coverage_feedback_and_dict_harvester() -> None:
    log = (
        "###### Recommended dictionary. ######\n"
        '"\\000\\000\\000"\n'
        '"\\377\\377"\n'
        '"SELECT"\n'
        '"SELECT"\n'
        '"END IF"\n'
        "###### End of recommended dictionary. ######\n"
    )
    toks = extract_recommended_dict_tokens(log)
    assert "SELECT" in toks and "END IF" in toks
    assert toks.count("SELECT") == 1
    assert not any("000" in t or "377" in t for t in toks)

    assert build_coverage_mutation_plan(_smoke("passed_blind", blind_warning=True)).strategy == "fix_instrumentation"
    assert build_coverage_mutation_plan(_smoke("passed_with_cov", cov_edges=5, execs=500)).strategy == "add_structural_seeds"
    assert build_coverage_mutation_plan(_smoke("passed_with_cov", cov_edges=40, execs=2000), raw_log="lim: 32").strategy == "widen_input_len"
    assert build_coverage_mutation_plan(_smoke("passed_with_cov", cov_edges=40, execs=500), target_is_stateful=True).strategy == "deepen_api_sequence"
    assert build_coverage_mutation_plan(_smoke("passed_with_cov", cov_edges=200, execs=500), raw_log=log).strategy == "harvest_dict"
    assert build_coverage_mutation_plan(_smoke("passed_with_cov", cov_edges=200, execs=500)).strategy == "hold"
    assert compute_coverage_efficiency(_smoke("passed_with_cov", cov_edges=100, duration_seconds=4.0)) == 25.0


def test_verify_cli_guards_and_show_sandboxes(tmp_path: Path) -> None:
    runner = CliRunner()
    res_show = runner.invoke(app, ["verify", "--show-sandboxes"])
    assert res_show.exit_code == 0
    assert "bubblewrap" in res_show.stdout.lower()

    res_refuse = runner.invoke(app, ["verify", str(tmp_path)])
    assert res_refuse.exit_code == 2
    assert "--dangerously-execute-created-code" in res_refuse.output


def test_cost_tracker_pricing_and_unpriced_calls() -> None:
    c_haiku, m1 = estimate_model_cost("nous/anthropic/claude-haiku-5.5", 1_000_000, 1_000_000)
    assert m1 and abs(c_haiku - 0.60) < 1e-9
    c_ds, m2 = estimate_model_cost("nous/deepseek/deepseek-v4.1-flash-1214:tee", 1_000_000, 1_000_000)
    assert m2 and abs(c_ds - 0.38) < 1e-9
    c_kimi, m3 = estimate_model_cost("kimi-k2.5", 1_000_000, 1_000_000)
    assert m3 and abs(c_kimi - 3.10) < 1e-9

    tracker = PipelineCostTracker()
    local_e = tracker.record_llm_call({}, model_name="local/cascade", prompt_tokens=500, completion_tokens=500)
    assert local_e["cost_usd"] == 0.0 and local_e["is_unpriced_cloud"] is False
    unk_e = tracker.record_llm_call({}, model_name="mystery/cloud-99", prompt_tokens=200, completion_tokens=100)
    assert unk_e["cost_usd"] == 0.0 and unk_e["is_unpriced_cloud"] is True
    assert tracker.get_target_summary()["unpriced_calls"] == 1


def test_cross_lang_soundness_catches_stubs_and_unbalanced_delims() -> None:
    c_spec = HarnessSpec(
        target_id="c:a.c:foo:1",
        language="c",
        engine="libfuzzer",
        target_import_or_header="a.h",
        target_callable="foo",
        harness_body="foo(data, size); return 0;",
    )
    c_rep = validate_c_cpp_code(c_spec, "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s) { foo(d, s);")
    assert any(i.code == "unbalanced_delimiters" for s in c_rep.steps for i in s.issues)

    rs_spec = HarnessSpec(
        target_id="rust:lib.rs:parse:1",
        language="rust",
        engine="cargo-fuzz",
        target_import_or_header="crate",
        target_callable="parse",
        harness_body="todo!()",
    )
    rs_rep = validate_rust_code(rs_spec, "fuzz_target!(|data: &[u8]| { todo!(); });")
    assert any(i.code == "stub_harness_body" for s in rs_rep.steps for i in s.issues)

    go_spec = HarnessSpec(
        target_id="go:p.go:Parse:1",
        language="go",
        engine="testing-f",
        target_import_or_header="pkg",
        target_callable="Parse",
        harness_body='panic("TODO")',
    )
    go_rep = validate_go_code(go_spec, 'func FuzzParse(f *testing.F) { f.Fuzz(func(t *testing.T, b []byte) { panic("TODO") }) }')
    assert any(i.code == "stub_harness_body" for s in go_rep.steps for i in s.issues)

    js_spec = HarnessSpec(
        target_id="js:a.js:parse:1",
        language="js",
        engine="jazzer-js",
        target_import_or_header="./a.js",
        target_callable="parse",
        harness_body='throw new Error("TODO");',
    )
    js_rep = validate_js_ts_code(js_spec, 'module.exports.fuzz = function(data) { throw new Error("TODO"); };')
    assert any(i.code == "stub_harness_body" for s in js_rep.steps for i in s.issues)

    kt_spec = HarnessSpec(
        target_id="kotlin:A.kt:parse:1",
        language="kotlin",
        engine="jazzer-jvm",
        target_import_or_header="pkg",
        target_callable="parse",
        harness_body="TODO()",
    )
    kt_rep = validate_kotlin_code(kt_spec, "object FuzzTarget { @JvmStatic fun fuzzerTestOneInput(d: FuzzedDataProvider) { TODO() } }")
    assert any(i.code == "stub_harness_body" for s in kt_rep.steps for i in s.issues)

    sw_spec = HarnessSpec(
        target_id="swift:A.swift:parse:1",
        language="swift",
        engine="libfuzzer",
        target_import_or_header="Pkg",
        target_callable="parse",
        harness_body='fatalError("TODO")',
    )
    sw_rep = validate_swift_code(sw_spec, 'func LLVMFuzzerTestOneInput() { fatalError("TODO") }')
    assert any(i.code == "stub_harness_body" for s in sw_rep.steps for i in s.issues)
