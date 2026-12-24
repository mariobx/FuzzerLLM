from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from fuzzer_llm.backends import get_backend, load_all_backends
from fuzzer_llm.backends.swift import SwiftFuzzBackend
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
backend = SwiftFuzzBackend()


def test_swift_scanner_and_ckg():
    files = discover_source_files(FIXTURES, languages=["swift"])
    names = {f.rel_path for f in files}

    assert "swift/IniParser.swift" in names
    assert "swift/IniParserTests.swift" in names

    ckg = build_ckg(FIXTURES, files)
    symbols = {s.name: s for s in ckg.symbols.values()}

    assert "parseIni" in symbols
    parse_ini = symbols["parseIni"]
    assert parse_ini.language == "swift"
    assert parse_ini.qualname == "IniParser.parseIni"
    assert parse_ini.parameters[0].type_annotation == "Data"
    assert parse_ini.is_exported is True
    assert parse_ini.is_async is False

    ini_test = next(f for f in files if f.rel_path == "swift/IniParserTests.swift")
    assert ini_test.is_test_file is True


def test_swift_backend_and_kb():
    backends = load_all_backends()
    assert "swift" in backends
    assert isinstance(get_backend("swift"), SwiftFuzzBackend)
    assert len(load_language_kb("swift").documents) >= 3


def test_swift_valid_spec_and_emit(tmp_path: Path):
    spec = HarnessSpec(
        target_id="sw:ini",
        language="swift",
        engine="libfuzzer",
        target_import_or_header="IniParser",
        target_callable="parseIni",
        harness_body="let buf = Data(bytes: data, count: size)\n_ = IniParser().parseIni(data: buf)\n",
        invariants=["no crash"],
        seed_inputs=[],
    )

    report = backend.validate_spec(spec)
    assert report.error_count == 0

    emitted = backend.emit_files(spec, None, [])

    with patch("shutil.which", return_value=None):
        result = backend.run_static_checks(spec, emitted, tmp_path, tmp_path)
    assert result.skipped_count >= 1


def test_swift_validator_rules():
    base = {
        "target_id": "sw:x",
        "language": "swift",
        "engine": "libfuzzer",
        "target_import_or_header": "Foo",
        "target_callable": "bar",
        "harness_body": "",
        "invariants": [],
        "seed_inputs": [],
    }

    bad_calls = [
        "Process()",
        "try! foo()",
        'fatalError("x")',
        "exit(1)",
        "catch {}",
    ]
    for call in bad_calls:
        data = dict(base)
        data["harness_body"] = call
        spec = HarnessSpec(**data)
        report = backend.validate_spec(spec)
        assert report.error_count >= 1, f"{call!r} should be rejected"

    bad_err_spec = HarnessSpec(
        **{
            **base,
            "harness_body": "_ = Foo().bar(data: buf)",
            "expected_errors": ["Error"],
        }
    )
    assert backend.validate_spec(bad_err_spec).error_count >= 1

    warnings = [
        "x!",
        "String(cString: ptr)",
        ".allocate(capacity: 1)",
        "try? foo()",
    ]
    for call in warnings:
        data = dict(base)
        data["harness_body"] = call
        spec = HarnessSpec(**data)
        report = backend.validate_spec(spec)
        assert report.warning_count >= 1, f"{call!r} should warn"


def test_swift_oss_fuzz_compliance(tmp_path: Path):
    project_yaml = render_project_yaml("swift")
    dockerfile = render_dockerfile("swift", "ini")
    build_sh = render_oss_fuzz_build_sh("swift", "FuzzTarget.swift", "FuzzTarget")

    oss_fuzz = tmp_path / "oss_fuzz"
    oss_fuzz.mkdir()
    (oss_fuzz / "project.yaml").write_text(project_yaml)
    (oss_fuzz / "Dockerfile").write_text(dockerfile)
    (oss_fuzz / "build.sh").write_text(build_sh)

    (tmp_path / "FuzzTarget.swift").write_text(
        '@_cdecl("LLVMFuzzerTestOneInput")\npublic func LLVMFuzzerTestOneInput(_ data: UnsafePointer<UInt8>, _ size: Int) -> CInt { return 0 }\n'
    )

    result = validate_oss_fuzz_bundle(tmp_path, "swift")
    assert result.compliant is True
