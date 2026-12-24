"""Comprehensive regression tests covering security, CLI, backend, and KB audit fixes."""

from __future__ import annotations

import json
import threading
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from typer.testing import CliRunner

from fuzzer_llm.backends import get_backend
from fuzzer_llm.backends.c_cpp.backend import CFuzzBackend
from fuzzer_llm.backends.c_cpp.validator import validate_c_cpp_code, validate_c_cpp_spec
from fuzzer_llm.backends.go.emitter import _pascal, emit_go_files
from fuzzer_llm.backends.go.validator import _split_top_level_args, validate_go_code
from fuzzer_llm.backends.js_ts.emitter import _import_redeclares_target
from fuzzer_llm.backends.kotlin.emitter import emit_kotlin_files, render_kotlin_source
from fuzzer_llm.backends.kotlin.validator import validate_kotlin_code
from fuzzer_llm.backends.python.validator import validate_python_spec
from fuzzer_llm.backends.rust.validator import validate_rust_code
from fuzzer_llm.backends.swift.validator import validate_swift_code, validate_swift_spec
from fuzzer_llm.cli.app import app
from fuzzer_llm.cli.diff_cmd import diff_runs, format_diff_markdown
from fuzzer_llm.cli.doctor_cmd import _check_endpoint, _resolve_api_base_root
from fuzzer_llm.cli.resume import redact_cli_args
from fuzzer_llm.cli.view_cmd import view_command
from fuzzer_llm.cost_tracker import PipelineCostTracker
from fuzzer_llm.export.libafl_scaffold import render_afl_cmplog_sh
from fuzzer_llm.export.oss_fuzz_pack import (
    render_dockerfile,
    render_oss_fuzz_build_sh,
    render_project_yaml,
)
from fuzzer_llm.export.repro_packager import verify_bundle_checksums
from fuzzer_llm.ingestion.constraints import analyze_target_constraints
from fuzzer_llm.ingestion.sarif_loader import load_sarif_findings
from fuzzer_llm.ingestion.seed_generator import generate_format_seeds
from fuzzer_llm.ingestion.sink_scanner import scan_dangerous_sinks
from fuzzer_llm.ir.harness_spec import HarnessSpec, SeedInputSpec
from fuzzer_llm.ir.static_checks import StaticAuditReport, StaticCheckStep, ValidationIssue
from fuzzer_llm.kb.kb_loader import KnowledgeBase
from fuzzer_llm.logging_config import RunMetricsCSVLogger
from fuzzer_llm.main_pipeline_orchestrator import _load_spec_checkpoint, _load_triage_checkpoint
from fuzzer_llm.pipeline_events import PipelineEventBus
from fuzzer_llm.prompt_loader import load_prompt, render_prompt
from fuzzer_llm.system_config import _is_local_url
from fuzzer_llm.target_ingestion.target_discovery import resolve_source_repo
from fuzzer_llm.verification.build_sh_linter import lint_build_sh
from fuzzer_llm.verification.false_crash_guard import check_false_crash_risks
from fuzzer_llm.verification.oracle_auditor import audit_harness_oracles
from fuzzer_llm.verification.oss_fuzz_compliance import validate_oss_fuzz_bundle
from fuzzer_llm.verification.quality_scorer import score_harness_quality
from fuzzer_llm.verification.static_engine import verify_spec_statically

# ============================================================================
# 1. Security regressions
# ============================================================================


def test_oss_fuzz_pack_rejects_name_injection() -> None:
    for bad in ("../evil", "a/b", "foo;id", ""):
        with pytest.raises(ValueError):
            render_dockerfile("c", bad)
        with pytest.raises(ValueError):
            render_oss_fuzz_build_sh("c", "fuzz.c", bad)
    for bad in ("../evil", "a/b", "foo;id"):
        with pytest.raises(ValueError):
            render_oss_fuzz_build_sh("c", "fuzz.c", "safe_target", project_name=bad)


def test_redact_cli_args_masks_api_key() -> None:
    args = ["--model", "gpt-4", "--api-key", "sk-secret", "--api-key=sk-inline", "run"]
    assert redact_cli_args(args) == [
        "--model",
        "gpt-4",
        "--api-key",
        "<redacted>",
        "--api-key=<redacted>",
        "run",
    ]


def test_target_discovery_rejects_bad_scheme_and_traversal(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="scheme"):
        resolve_source_repo(tmp_path, url="file:///etc/passwd")
    with pytest.raises(ValueError, match="scheme"):
        resolve_source_repo(tmp_path, url="ext::sh -c id")
    with pytest.raises(ValueError):
        resolve_source_repo(tmp_path, url="https://example.com/..")
    with pytest.raises(ValueError):
        resolve_source_repo(tmp_path, url="https://example.com/bad%20name.git")
    with pytest.raises(ValueError):
        resolve_source_repo(tmp_path, url="https://example.com/bad$name.git")


def test_repro_packager_blocks_manifest_traversal(tmp_path: Path) -> None:
    (tmp_path / "checksums.json").write_text(
        json.dumps({"sha256": {"../escape.txt": "0" * 64, "/etc/passwd": "0" * 64}})
    )
    ok, errors = verify_bundle_checksums(tmp_path)
    assert ok is False
    assert any("traversal" in e for e in errors)
    assert any("outside bundle" in e for e in errors)


def test_prompt_loader_traversal_and_single_pass_substitution(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="escapes"):
        load_prompt("../pyproject.toml")

    (tmp_path / "t.md").write_text("A={a} B={b}")
    rendered = render_prompt("t.md", {"a": "{b}", "b": "SECOND"}, prompts_dir=tmp_path)
    assert rendered == "A={b} B=SECOND"


def test_doctor_cmd_scheme_rejection_and_v1_strip() -> None:
    assert _resolve_api_base_root("http://127.0.0.1:8000/v1/") == "http://127.0.0.1:8000"
    res = _check_endpoint(True, "file:///etc/passwd")
    assert res["ok"] is False
    assert "scheme" in res["detail"]


def test_c_cpp_include_traversal_guard(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    bundle_dir = tmp_path / "bundle"
    bundle_dir.mkdir()
    (bundle_dir / "fuzz_target.c").write_text(
        '#include "foo.h"\nint LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) { foo(data, size); return 0; }\n'
    )
    spec = HarnessSpec(
        target_id="c:foo",
        language="c",
        engine="libfuzzer",
        target_import_or_header="../../etc/passwd",
        target_callable="foo",
        harness_body="foo(data, size);",
    )
    captured: list[list[str]] = []

    def _fake_run(cmd: list[str], **_kwargs: object) -> SimpleNamespace:
        captured.append(cmd)
        return SimpleNamespace(returncode=0, stderr="")

    with (
        patch("shutil.which", return_value="/usr/bin/clang"),
        patch("subprocess.run", side_effect=_fake_run),
    ):
        CFuzzBackend().run_static_checks(spec, [], bundle_dir, src_dir)

    assert captured
    inc_args = [captured[0][i + 1] for i, tok in enumerate(captured[0]) if tok == "-I"]
    assert all(Path(p).resolve().is_relative_to(src_dir.resolve()) for p in inc_args)


# ============================================================================
# 2. CLI, cost tracker, logging, and system_config regressions
# ============================================================================


def test_audit_cmd_risk_message_multilang_and_metadata(tmp_path: Path) -> None:
    kt_dir = tmp_path / "kt_target"
    (kt_dir / "reports").mkdir(parents=True)
    (kt_dir / "FuzzTarget.kt").write_text("val x = y!!")
    (kt_dir / "reports" / "static_checks.json").write_text(json.dumps({"error_count": 0}))
    (kt_dir / "reports" / "quality_score.json").write_text(json.dumps({"total": 80.0}))
    (tmp_path / "metadata_index.json").write_text(
        json.dumps({"runs": [{"slug": "kt_target", "language": "kotlin", "quality_tier": "SILVER"}]})
    )

    result = CliRunner().invoke(app, ["audit", str(tmp_path)])
    assert result.exit_code == 0, result.output
    assert "tier=SILVER" in result.output
    assert "non-null assertion" in result.output
    assert "FalseCrashRisk(" not in result.output


def test_diff_cmd_equal_score_tier_change_and_pipe_escape(tmp_path: Path) -> None:
    run_a = tmp_path / "a"
    run_b = tmp_path / "b"
    run_a.mkdir()
    run_b.mkdir()
    (run_a / "metadata_index.json").write_text(
        json.dumps({"runs": [{"target_id": "t|1", "quality_tier": "SILVER", "quality_score": 80.0}]})
    )
    (run_b / "metadata_index.json").write_text(
        json.dumps({"runs": [{"target_id": "t|1", "quality_tier": "GOLD", "quality_score": 80.0}]})
    )
    data = diff_runs(run_a, run_b)
    assert data["summary"]["improved"] == 1
    assert data["targets"][0]["status"] == "improved"
    md = format_diff_markdown(data)
    assert r"t\|1" in md


def test_rank_cmd_accepts_kotlin_swift_and_rejects_limit_zero(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    out = tmp_path / "out"
    (src / "Parser.kt").write_text("object Parser { fun parse(s: String): String = s }\n")
    (src / "Ini.swift").write_text("public func parseIni(data: Data) -> Int { return data.count }\n")

    res_bad = CliRunner().invoke(app, ["rank", "-s", str(src), "-o", str(out), "--limit", "0"])
    assert res_bad.exit_code != 0

    res_ok = CliRunner().invoke(
        app,
        ["rank", "-s", str(src), "-o", str(out), "--lang", "kotlin,swift", "--limit", "5"],
    )
    assert res_ok.exit_code == 0, res_ok.output
    assert (out / "target_ranking.json").is_file()


def test_triage_cmd_nested_rglob_and_threshold_bounds(tmp_path: Path) -> None:
    crashes = tmp_path / "crashes"
    nested = crashes / "sub" / "deep"
    nested.mkdir(parents=True)
    (nested / "c.log").write_text("Traceback (most recent call last):\n  File \"a.py\", line 1, in f\nValueError: boom\n")
    out = tmp_path / "out"

    bad = CliRunner().invoke(app, ["triage", str(crashes), "--threshold", "1.5"])
    assert bad.exit_code != 0

    ok = CliRunner().invoke(app, ["triage", str(crashes), "--out-dir", str(out)])
    assert ok.exit_code == 0, ok.output
    buckets = json.loads((out / "crash_buckets.json").read_text())
    assert buckets[0]["crash_files"] == ["sub/deep/c.log"]


def test_view_cmd_rewrites_zero_addr_for_browser(tmp_path: Path) -> None:
    timer_mock = MagicMock()
    opened: list[str] = []

    def _fake_timer(_delay: float, fn: object) -> MagicMock:
        fn()  # type: ignore[operator]
        return timer_mock

    with (
        patch("fuzzer_llm.cli.view_cmd.threading.Timer", side_effect=_fake_timer),
        patch("fuzzer_llm.cli.view_cmd.webbrowser.open", side_effect=opened.append),
        patch("fuzzer_llm.visualizer.server.run_visualizer_server"),
    ):
        view_command(tmp_path, host="0.0.0.0", port=9000, keep_alive=False, no_open=False)

    assert opened == ["http://127.0.0.1:9000"]


def test_cost_tracker_local_api_base_costs_zero() -> None:
    tracker = PipelineCostTracker()
    tracker.reset_target("t1")
    entry = tracker.record_llm_call(
        {"usage": {"prompt_tokens": 100, "completion_tokens": 50}},
        model_name="openai/custom-model",
        api_base="http://100.64.0.10:8000/v1",
        stage="synthesize",
    )
    assert entry["cost_usd"] == 0.0
    assert tracker.get_target_summary()["cost_usd"] == 0.0


def test_logging_config_preserves_all_8_new_columns(tmp_path: Path) -> None:
    csv_logger = RunMetricsCSVLogger(tmp_path / "runs.csv")
    expected_cols = {
        "preflight_classification",
        "repair_attempts",
        "static_status",
        "error_count",
        "warning_count",
        "first_pass_clean",
        "static_checks_passed",
        "static_checks_failed",
    }
    assert expected_cols.issubset(set(csv_logger.DEFAULT_COLUMNS))
    row = {"target_id": "t1", **{c: f"val_{c}" for c in expected_cols}}
    csv_logger.upsert_row(row)
    loaded = csv_logger.get_rows()[0]
    for col in expected_cols:
        assert loaded[col] == f"val_{col}"


def test_is_local_url_cgnat_and_private_ranges() -> None:
    assert _is_local_url("http://100.64.0.1:8000/v1") is True
    assert _is_local_url("http://100.127.255.254:8000/v1") is True
    assert _is_local_url("http://100.1.2.3:8000/v1") is False
    assert _is_local_url("http://172.16.0.1:8000/v1") is True
    assert _is_local_url("http://127.0.0.1:11434/v1") is True


# ============================================================================
# 3. 9-language OSS-Fuzz round-trip compliance
# ============================================================================


@pytest.mark.parametrize(
    "lang, engine, header, callable_name, body",
    [
        ("python", "atheris", "pkg.parser", "parse", "parse(data)"),
        ("c", "libfuzzer", "parser.h", "parse_buf", "parse_buf(data, size);"),
        ("cpp", "libfuzzer", "parser.hpp", "parse_buf", "parse_buf(data, size);"),
        ("rust", "cargo-fuzz", "my_crate", "parse", "let _ = parse(data);"),
        ("go", "go-native", "example.com/pkg", "Parse", "_ = Parse(data)"),
        ("js", "jazzer-js", "parser.js", "parse", "parse(data);"),
        ("ts", "jazzer-js", "parser.ts", "parse", "parse(data);"),
        ("kotlin", "jazzer-jvm", "Parser", "parse", "Parser.parse(data.consumeRemainingAsString())"),
        ("swift", "libfuzzer", "Parser", "parse", "let b = Data(bytes: data, count: size)\n_ = Parser().parse(b)"),
    ],
)
def test_all_9_languages_oss_fuzz_round_trip(
    tmp_path: Path, lang: str, engine: str, header: str, callable_name: str, body: str
) -> None:
    backend = get_backend(lang)
    spec = HarnessSpec(
        target_id=f"{lang}:target",
        language=lang,  # type: ignore[arg-type]
        engine=engine,
        target_import_or_header=header,
        target_callable=callable_name,
        harness_body=body,
    )
    emitted = backend.emit_files(spec, None, [])
    bundle = tmp_path / lang
    bundle.mkdir()
    for ef in emitted:
        out = bundle / ef.rel_path
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(ef.content, encoding="utf-8")

    primary = next(
        ef.rel_path for ef in emitted if not ef.rel_path.endswith((".sh", ".toml", ".mod", ".json"))
    )
    oss_dir = bundle / "oss_fuzz"
    oss_dir.mkdir()
    (oss_dir / "project.yaml").write_text(render_project_yaml(lang), encoding="utf-8")
    (oss_dir / "Dockerfile").write_text(render_dockerfile(lang, "demo"), encoding="utf-8")
    build_sh = render_oss_fuzz_build_sh(lang, primary, "fuzz_demo", project_name="demo")
    (oss_dir / "build.sh").write_text(build_sh, encoding="utf-8")

    report = validate_oss_fuzz_bundle(bundle, lang)
    assert report.compliant is True, f"{lang} failed compliance: {report.issues}"
    lint_issues = lint_build_sh(build_sh, language=lang)
    assert not any(i.severity == "error" for i in lint_issues), f"{lang} lint errors: {lint_issues}"


# ============================================================================
# 4. Specific backend regressions
# ============================================================================


def test_kotlin_backend_regressions(tmp_path: Path) -> None:
    spec = HarnessSpec(
        target_id="kt:bad",
        language="kotlin",
        engine="jazzer-jvm",
        target_import_or_header="import com.example.Parser",
        target_callable="parse",
        harness_body="val x = data.nextInt()\nval arr = ByteArray(data.consumeInt())\nval y = x!!\n",
        expected_errors=["Throwable"],
    )
    rendered = render_kotlin_source(spec)
    assert "import import " not in rendered
    assert "import com.example.Parser" in rendered

    backend = get_backend("kotlin")
    with patch("shutil.which", return_value=None):
        _, report = verify_spec_statically(backend, spec, None, [], tmp_path)
    codes = {i.code for step in report.steps for i in step.issues}
    assert "invalid_fdp_method" in codes
    assert "kotlin_unbounded_array_alloc" in codes
    assert "kotlin_force_unwrap" in codes
    assert "target_not_called" in codes
    assert "forbidden_expected_error" in codes

    emitted = emit_kotlin_files(spec, None, [])
    run_sh = next(f for f in emitted if f.rel_path == "run.sh")
    assert run_sh.content.startswith("#!/usr/bin/env bash")

    # createTempFile should NOT trigger unsandboxed write warning; plain "template" SHOULD
    temp_spec = HarnessSpec(
        target_id="kt:tmp",
        language="kotlin",
        engine="jazzer-jvm",
        target_import_or_header="Parser",
        target_callable="parse",
        harness_body='val f = kotlin.io.path.createTempFile()\nf.toFile().writeText("x")\nParser.parse(data.consumeRemainingAsString())',
    )
    tmpl_spec = HarnessSpec(
        target_id="kt:tmpl",
        language="kotlin",
        engine="jazzer-jvm",
        target_import_or_header="Parser",
        target_callable="parse",
        harness_body='File("template").writeText("x")\nParser.parse(data.consumeRemainingAsString())',
    )
    temp_codes = {i.code for s in validate_kotlin_code(temp_spec, render_kotlin_source(temp_spec)).steps for i in s.issues}
    tmpl_codes = {i.code for s in validate_kotlin_code(tmpl_spec, render_kotlin_source(tmpl_spec)).steps for i in s.issues}
    assert "kotlin_unsandboxed_file_write" not in temp_codes
    assert "kotlin_unsandboxed_file_write" in tmpl_codes


def test_swift_backend_regressions() -> None:
    clean_spec = HarnessSpec(
        target_id="sw:ok",
        language="swift",
        engine="libfuzzer",
        target_import_or_header="IniParser",
        target_callable="parseIni",
        harness_body='// awesome!\nlet b = Data(bytes: data, count: size)\nprecondition(b.count >= 0)\n_ = IniParser().parseIni(data: b)',
    )
    code = (
        '@_cdecl("LLVMFuzzerTestOneInput")\n'
        'public func LLVMFuzzerTestOneInput(_ data: UnsafePointer<UInt8>, _ size: Int) -> CInt {\n'
        f"{clean_spec.harness_body}\nreturn 0\n}}\n"
    )
    rep = validate_swift_code(clean_spec, code)
    codes = {i.code for s in rep.steps for i in s.issues}
    assert "swift_force_unwrap" not in codes
    assert rep.calls_target is True
    assert rep.has_assertions is True
    assert "Data" in rep.api_calls

    bad_helper = HarnessSpec(
        target_id="sw:helper",
        language="swift",
        engine="libfuzzer",
        target_import_or_header="IniParser",
        target_callable="parseIni",
        helper_code='func h() { fatalError("nope") }',
        harness_body="let b = Data(bytes: data, count: size)\n_ = IniParser().parseIni(data: b)",
    )
    assert any(i.code == "swift_forbidden_call" for s in validate_swift_spec(bad_helper).steps for i in s.issues)

    ignored_spec = HarnessSpec(
        target_id="sw:ign",
        language="swift",
        engine="libfuzzer",
        target_import_or_header="IniParser",
        target_callable="parseIni",
        harness_body="_ = IniParser().parseIni(Data())",
    )
    assert any(i.code == "swift_input_ignored" for s in validate_swift_spec(ignored_spec).steps for i in s.issues)


def test_go_backend_regressions() -> None:
    assert _split_top_level_args(r'"a\\", 1') == [r'"a\\"', "1"]
    assert _pascal("123foo").startswith("Target")

    spec = HarnessSpec(
        target_id="go:p",
        language="go",
        engine="go-native",
        target_import_or_header="example.com/pkg",
        target_callable="Parse",
        harness_body="_ = Parse(data)",
        seed_inputs=[
            SeedInputSpec(name="s1", content_utf8="line\r\n\tval"),
            SeedInputSpec(name="s2", content_hex="00ff"),
        ],
    )
    go_code = emit_go_files(spec, None, [])[0].content
    assert r"\r\n\tval" in go_code
    assert "0x00, 0xff" in go_code or "\\x00\\xff" in go_code

    valid_go = (
        'package fuzz\nimport "testing"\n'
        'func FuzzParse(f *testing.F) {\n'
        '  f.Add("a)b", 1)\n'
        '  f.Fuzz(func(t *testing.T, s string, n int) { _ = Parse([]byte(s)) })\n'
        '}\n'
    )
    assert validate_go_code(spec, valid_go).error_count == 0


def test_c_cpp_backend_regressions() -> None:
    spec = HarnessSpec(
        target_id="cpp:dtor",
        language="cpp",
        engine="libfuzzer",
        target_import_or_header="../evil.h",
        target_callable="Foo::~Foo",
        harness_body="if (size < 4) return 0;\nstd::remove(buf, buf + 1, 0);\nFuzzedDataProvider fdp(data, size);\nauto x = fdp.ConsumeIntegralInRange<int>(10, 5);\nreturn 0;",
    )
    spec_rep = validate_c_cpp_spec(spec)
    issues = [i for s in spec_rep.steps for i in s.issues]
    assert any(".." in i.message for i in issues)
    assert not any("remove" in i.message.lower() for i in issues)
    assert any("ConsumeIntegralInRange" in i.message for i in issues)

    early_ret_code = (
        'extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n'
        '  if (size < 1) return 0;\n'
        '  Foo f;\n'
        '  f.~Foo();\n'
        '  return 0;\n'
        '}\n'
    )
    code_rep = validate_c_cpp_code(spec, early_ret_code)
    assert code_rep.calls_target is True


def test_js_ts_python_rust_and_ir_regressions() -> None:
    assert _import_redeclares_target("import { parse } from './p'", "parse", "./p") is True
    assert _import_redeclares_target("import { parseOther } from './p'", "parse", "./p") is False

    ts_build = render_oss_fuzz_build_sh("ts", "fuzz_target.ts", "fuzz_ts", project_name="demo")
    assert ".fuzz_out" in ts_build

    py_spec = HarnessSpec(
        target_id="py:mod",
        language="python",
        engine="atheris",
        target_import_or_header="pkg.mod2",
        target_callable="parse",
        helper_code="def unused_helper(x):\n    parse(x)\n",
        harness_body=(
            "from unittest.mock import patch\n"
            "with patch('pkg.mod2.parse'):\n"
            "    fdp = atheris.FuzzedDataProvider(data)\n"
            "    fdp.ConsumeFake()\n"
        ),
    )
    py_rep = validate_python_spec(py_spec)
    py_codes = {i.code for s in py_rep.steps for i in s.issues}
    assert py_rep.calls_target is False
    assert "invalid_fdp_method" in py_codes
    assert "patched_target" in py_codes

    rust_spec = HarnessSpec(
        target_id="rs:parse",
        language="rust",
        engine="cargo-fuzz",
        target_import_or_header="my_crate",
        target_callable="parse",
        harness_body='fuzz_target!(|data: &[u8]| { let s = String::from_utf8_lossy(data); assert!(s == "{}:{}", "ok"); let _ = parse::<u32>(&s); });',
    )
    rust_rep = validate_rust_code(rust_spec, rust_spec.harness_body)
    assert rust_rep.calls_target is True

    diag_rep = StaticAuditReport(
        language="python",
        engine="atheris",
        overall_status="HARNESS_DEFECT",
        steps=[
            StaticCheckStep(
                name="s1",
                status="failed",
                issues=[ValidationIssue(code="E1", message="bad", line=3, column=2)],
            )
        ],
    )
    diag = diag_rep.format_diagnostic()
    assert "STATIC AUDIT (HARNESS_DEFECT):" in diag
    assert "issue[E1] bad line=3 column=2" in diag


# ============================================================================
# 5. Core / KB / Wave 4-7 regressions
# ============================================================================


def test_kb_loader_subdir_and_kt_swift_extensions(tmp_path: Path) -> None:
    (tmp_path / "kotlin").mkdir()
    (tmp_path / "kotlin" / "sample.kt").write_text("fun parseKt(data: String) = data")
    (tmp_path / "kotlin" / "sample.swift").write_text("func parseSwift() {}")
    (tmp_path / "c_cpp").mkdir()
    (tmp_path / "c_cpp" / "sample.c").write_text("int main(void) { return 0; }")

    with patch("fuzzer_llm.kb.kb_loader.resolve_kb_root", return_value=tmp_path):
        kb_kt = KnowledgeBase(kb_subdir="kotlin")
        assert len(kb_kt.documents) == 2
        kb_c = KnowledgeBase(kb_subdir="c_cpp")
        assert len(kb_c.documents) == 1


def test_libafl_scaffold_cmplog_var_expansion() -> None:
    script = render_afl_cmplog_sh("src/t.c", "mytarget")
    assert "${TARGET_NAME}_cmplog" in script
    assert "$TARGET_NAME_cmplog" not in script


def test_sarif_loader_rule_index_and_physical_priority(tmp_path: Path) -> None:
    sarif = tmp_path / "in.sarif"
    sarif.write_text(
        json.dumps(
            {
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {
                            "driver": {
                                "informationUri": "https://example.com/tool",
                                "rules": [{"id": "RULE_ZERO"}],
                            }
                        },
                        "results": [
                            {
                                "ruleIndex": 0,
                                "level": "error",
                                "message": {"text": "hit"},
                                "locations": [
                                    {
                                        "physicalLocation": {
                                            "artifactLocation": {"uri": "src/a.c"},
                                            "region": {"startLine": 12},
                                        },
                                        "logicalLocation": {
                                            "artifactLocation": {"uri": "wrong.c"},
                                            "region": {"startLine": 99},
                                        },
                                    }
                                ],
                            }
                        ],
                    }
                ],
            }
        )
    )
    findings = load_sarif_findings(sarif)
    assert len(findings) == 1
    assert findings[0].rule_id == "RULE_ZERO"
    assert findings[0].file_path == "src/a.c"
    assert findings[0].start_line == 12
    assert "example.com" not in findings[0].file_path


def test_sink_scanner_word_boundaries_and_kotlin_swift() -> None:
    benign_c = "fgets(buf, 10, stdin); // allocator filesystem snprintf"
    assert scan_dangerous_sinks("c", benign_c) == []
    kt_hits = scan_dangerous_sinks("kotlin", 'val s = x!!\nRuntime.getRuntime().exec("a")')
    assert {h.category for h in kt_hits} >= {"force_unwrap", "exec"}
    sw_hits = scan_dangerous_sinks("swift", 'try! parse()\nlet p = Process()')
    assert {h.category for h in sw_hits} >= {"force_try", "exec"}


def test_seed_generator_word_boundaries() -> None:
    for name, path in [("init", "src/init.c"), ("load_config", "environment.py"), ("sec", "security.py")]:
        seeds = generate_format_seeds(SimpleNamespace(name=name, file_path=path))
        assert all(s["name"].startswith("generic_") for s in seeds)


def test_constraints_const_char_ptr_no_free_suggestion(tmp_path: Path) -> None:
    sym = SimpleNamespace(
        target_id="c:get_name",
        name="get_name",
        qualname="get_name",
        language="c",
        file_path="a.c",
        signature="const char *get_name(void)",
        source_code='const char *get_name(void) { return "ok"; }',
    )
    constraints = analyze_target_constraints(sym, SimpleNamespace(symbols={}), tmp_path)
    assert not any("free" in p for p in constraints.cleanup_pairs)


def test_oracle_auditor_member_eq_and_tautology_downgrade() -> None:
    ok_res = audit_harness_oracles("python", "assert foo.x == x\n")
    assert ok_res.tautology_hits == []

    weak_res = audit_harness_oracles(
        "python",
        "assert True\nassert parse(d) == parse(d)\nassert len(d) >= 0\n",
        target_callable="parse",
    )
    assert weak_res.tautology_hits
    assert weak_res.oracle_strength == "weak"


def test_quality_scorer_does_not_credit_print_or_assert_true() -> None:
    spec = SimpleNamespace(language="python", invariants=[], seed_inputs=[], dict_tokens=[], strategy="basic")
    report = SimpleNamespace(calls_target=True, error_count=0, warning_count=0)
    sc_print = score_harness_quality(spec, "print(x)\n", report)
    assert sc_print.p1_oracle == 10.0  # calls_target only, print not credited
    assert "no_explicit_oracle" in sc_print.findings

    # assert(True) is stripped before oracle matching AND penalized (-10), clamped to 0.0
    sc_taut = score_harness_quality(spec, "print(x)\nassert(True)\n", report)
    assert sc_taut.p1_oracle == 0.0
    assert "no_explicit_oracle" in sc_taut.findings


def test_false_crash_guard_kotlin_and_swift() -> None:
    kt_risks = check_false_crash_risks("kotlin", "val a = x!!\ntry {} catch (e: Throwable) {}")
    assert {r.code for r in kt_risks} >= {"force_unwrap", "broad_catch"}
    sw_risks = check_false_crash_risks("swift", 'try! foo()\nfatalError("boom")')
    assert {r.code for r in sw_risks} >= {"force_try", "fatal_error"}


def test_orchestrator_corrupt_checkpoint_fallback(tmp_path: Path) -> None:
    bad_triage = tmp_path / "triage.json"
    bad_triage.write_text("{corrupt json")
    assert _load_triage_checkpoint(bad_triage) is None

    bad_spec = tmp_path / "spec.json"
    bad_spec.write_text("[1, 2, 3]")
    assert _load_spec_checkpoint(bad_spec) is None


def test_pipeline_events_locked_jsonl_concurrent(tmp_path: Path) -> None:
    bus = PipelineEventBus()
    jsonl = tmp_path / "events.jsonl"

    def _worker(idx: int) -> None:
        for i in range(25):
            bus.emit("tick", target_id=f"t{idx}", payload={"i": i}, events_jsonl_path=jsonl)

    threads = [threading.Thread(target=_worker, args=(n,)) for n in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    lines = jsonl.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 100
    parsed = [json.loads(ln) for ln in lines]
    assert all(p["event_type"] == "tick" for p in parsed)
