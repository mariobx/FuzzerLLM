from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from fuzzer_llm.backends import get_backend, load_all_backends
from fuzzer_llm.backends.kotlin import KotlinFuzzBackend
from fuzzer_llm.export.oss_fuzz_pack import (
    render_dockerfile,
    render_oss_fuzz_build_sh,
    render_project_yaml,
)
from fuzzer_llm.ingestion.ckg_builder import build_ckg
from fuzzer_llm.ingestion.scanner import discover_source_files
from fuzzer_llm.ir.harness_spec import HarnessSpec
from fuzzer_llm.kb.kb_loader import load_language_kb
from fuzzer_llm.verification.oss_fuzz_compliance import validate_oss_fuzz_bundle

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "multilang"


def test_kotlin_scanner_and_ckg(tmp_path: Path) -> None:
    files = discover_source_files(FIXTURES, languages=["kotlin"])
    ckg = build_ckg(FIXTURES, files)

    urls = [s for s in ckg.symbols.values() if s.file_path == "kotlin/UrlParser.kt" and s.is_test_file is False]
    assert urls, "UrlParser.kt not found in Kotlin scan"

    test_files = [s for s in ckg.symbols.values() if s.file_path == "kotlin/UrlParserTest.kt" and s.is_test_file]
    assert test_files, "UrlParserTest.kt should be flagged as a test file"

    parse_key_values = [
        s for s in ckg.symbols.values() if s.file_path == "kotlin/UrlParser.kt" and s.name == "parseKeyValues" and s.language == "kotlin"
    ]
    assert len(parse_key_values) == 1
    sym = parse_key_values[0]
    assert sym.qualname == "UrlParser.parseKeyValues"
    assert sym.parameters[0].type_annotation == "String"
    assert sym.is_exported is True
    assert sym.is_async is False
    assert "split" in sym.callee_names

    # Verify private + suspend + call edges on synthetic Kotlin source
    (tmp_path / "Mod.kt").write_text(
        "class Svc {\n"
        "    private fun helper(x: Int): Int = x + 1\n"
        "    suspend fun fetch(x: Int): Int {\n"
        "        return helper(x)\n"
        "    }\n"
        "}\n"
    )
    k_files = discover_source_files(tmp_path, languages=["kotlin"])
    k_ckg = build_ckg(tmp_path, k_files)
    by_name = {s.name: s for s in k_ckg.symbols.values()}
    assert by_name["helper"].is_exported is False
    assert by_name["fetch"].is_async is True
    assert by_name["fetch"].qualname == "Svc.fetch"
    assert "helper" in by_name["fetch"].callee_names
    assert any(
        caller.endswith("fetch") and callee.endswith("helper")
        for caller, callee in k_ckg.call_edges
    )


def test_kotlin_backend_and_kb() -> None:
    backends = load_all_backends()
    assert "kotlin" in backends

    backend = get_backend("kotlin")
    assert isinstance(backend, KotlinFuzzBackend)

    kb = load_language_kb("kotlin")
    assert len(kb.documents) >= 3


def test_kotlin_valid_spec_and_emit(tmp_path: Path) -> None:
    harness_body = (
        "val s = data.consumeString(64)\n"
        "UrlParser.parseKeyValues(s)\n"
    )
    spec = HarnessSpec(
        target_id="kt:url",
        language="kotlin",
        engine="jazzer-jvm",
        target_import_or_header="UrlParser",
        target_callable="parseKeyValues",
        harness_body=harness_body,
        invariants=["no crash"],
        seed_inputs=[],
    )

    backend = KotlinFuzzBackend()

    report = backend.validate_spec(spec)
    assert report.error_count == 0

    src_dir = FIXTURES
    symbols = build_ckg(src_dir, discover_source_files(src_dir, languages=["kotlin"])).symbols
    sym = next(iter(symbols.values()), None)
    emitted = backend.emit_files(spec, sym, [])

    with patch("shutil.which", return_value=None):
        report = backend.run_static_checks(spec, emitted, tmp_path, tmp_path)
    assert report.skipped_count >= 1


def test_kotlin_validator_rules() -> None:
    backend = KotlinFuzzBackend()
    forbidden = [
        "Runtime.getRuntime().exec(\"x\")",
        "ProcessBuilder(\"x\")",
        "System.exit(1)",
        "catch (e: Throwable) {}",
        "data.consumeFake()",
        "ByteArray(data.consumeInt())",
    ]
    for body in forbidden:
        spec = HarnessSpec(
            target_id="kt:bad",
            language="kotlin",
            engine="jazzer-jvm",
            target_import_or_header="UrlParser",
            target_callable="parseKeyValues",
            harness_body=body,
            invariants=["no crash"],
            seed_inputs=[],
        )
        report = backend.validate_spec(spec)
        assert report.error_count >= 1, f"should reject: {body}"

    bad_err_spec = HarnessSpec(
        target_id="kt:bad-err",
        language="kotlin",
        engine="jazzer-jvm",
        target_import_or_header="UrlParser",
        target_callable="parseKeyValues",
        harness_body="parseKeyValues(data.consumeRemainingAsString())",
        invariants=["no crash"],
        seed_inputs=[],
        expected_errors=["Throwable"],
    )
    assert backend.validate_spec(bad_err_spec).error_count >= 1

    warned = [
        "val x: String = y!!",
        "GlobalScope.launch {}",
    ]
    for body in warned:
        spec = HarnessSpec(
            target_id="kt:warn",
            language="kotlin",
            engine="jazzer-jvm",
            target_import_or_header="UrlParser",
            target_callable="parseKeyValues",
            harness_body=body,
            invariants=["no crash"],
            seed_inputs=[],
        )
        report = backend.validate_spec(spec)
        assert report.warning_count >= 1, f"should warn on: {body}"


def test_kotlin_oss_fuzz_compliance(tmp_path: Path) -> None:
    (tmp_path / "oss_fuzz").mkdir(parents=True, exist_ok=True)
    (tmp_path / "FuzzTarget.kt").write_text("import com.code_intelligence.jazzer.api.FuzzedDataProvider\nobject FuzzTarget { @JvmStatic fun fuzzerTestOneInput(data: FuzzedDataProvider) {} }\n")

    project_yaml = render_project_yaml("kotlin")
    (tmp_path / "oss_fuzz" / "project.yaml").write_text(project_yaml)

    dockerfile = render_dockerfile("kotlin", "url")
    (tmp_path / "oss_fuzz" / "Dockerfile").write_text(dockerfile)

    build_sh = render_oss_fuzz_build_sh("kotlin", "FuzzTarget.kt", "FuzzTarget")
    (tmp_path / "oss_fuzz" / "build.sh").write_text(build_sh)

    result = validate_oss_fuzz_bundle(tmp_path, "kotlin")
    assert result.compliant is True
