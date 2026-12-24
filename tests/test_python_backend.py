"""Tests for M15 Python static-only backend (11 rules, deduped imports, byte-identical emission)."""

from __future__ import annotations

from pathlib import Path

from fuzzer_llm.backends import get_backend
from fuzzer_llm.backends.base import register_backend
from fuzzer_llm.backends.python import PYTHON_VALID_FDP_METHODS, PythonAtherisBackend
from fuzzer_llm.ir import HarnessSpec, SeedInputSpec
from fuzzer_llm.verification import verify_spec_statically


def _py_spec(**overrides: object) -> HarnessSpec:
    data: dict[str, object] = {
        "target_id": "python:parser.py:parse_packet:1",
        "language": "python",
        "engine": "atheris",
        "target_import_or_header": "parser",
        "target_callable": "parse_packet",
        "harness_body": (
            "fdp = atheris.FuzzedDataProvider(data)\n"
            "raw = fdp.ConsumeBytes(64)\n"
            "try:\n"
            "    res = parser.parse_packet(raw)\n"
            "except ValueError:\n"
            "    return\n"
            "assert isinstance(res, dict)\n"
        ),
        "seed_inputs": [SeedInputSpec(name="s0", content_hex="0100")],
    }
    data.update(overrides)
    return HarnessSpec(**data)  # type: ignore[arg-type]


def test_python_backend_registered_and_clean(tmp_path: Path) -> None:
    register_backend(PythonAtherisBackend())
    backend = get_backend("python")
    assert isinstance(backend, PythonAtherisBackend)
    assert len(PYTHON_VALID_FDP_METHODS) == 21
    spec = _py_spec()
    emitted1, report1 = verify_spec_statically(backend, spec, None, [], tmp_path)
    emitted2, _ = verify_spec_statically(backend, spec, None, [], tmp_path)
    assert report1.overall_status == "CLEAN"
    assert report1.calls_target is True
    assert report1.has_assertions is True
    assert "fdp.ConsumeBytes" in report1.api_calls
    assert [e.content for e in emitted1] == [e.content for e in emitted2]
    assert emitted1[0].rel_path == "atheris_harness.py"


def test_python_emitter_dedupes_builtin_imports() -> None:
    backend = PythonAtherisBackend()
    spec = _py_spec(
        strategy="async_coroutine",
        extra_imports=["import os", "import sys", "import atheris", "import asyncio", "import json"],
    )
    files = {e.rel_path: e.content for e in backend.emit_files(spec, None, [])}
    src = files["atheris_harness.py"]
    assert src.count("import os\n") == 1
    assert src.count("import sys\n") == 1
    assert src.count("import atheris\n") == 1
    assert src.count("import asyncio\n") == 1
    assert src.count("import json\n") == 1


def test_python_validator_catches_all_anti_cheat_rules() -> None:
    backend = PythonAtherisBackend()
    assert any(i.code == "syntax_error" for i in backend.validate_spec(_py_spec(harness_body="def (:\n")).steps[0].issues)
    assert any(i.code == "forbidden_construct" for i in backend.validate_spec(_py_spec(harness_body="eval('1')\nparser.parse_packet(data)")).steps[0].issues)
    assert any(i.code == "forbidden_exception_swallow" for i in backend.validate_spec(_py_spec(harness_body="try:\n    parser.parse_packet(data)\nexcept Exception:\n    pass")).steps[0].issues)
    assert any(i.code == "forbidden_expected_exception" for i in backend.validate_spec(_py_spec(expected_errors=["BaseException"])).steps[0].issues)
    assert any(i.code == "invalid_fdp_method" for i in backend.validate_spec(_py_spec(harness_body="fdp = atheris.FuzzedDataProvider(data)\nparser.parse_packet(fdp.FakeMethod())")).steps[0].issues)
    assert any(i.code == "sys_maxsize_abuse" for i in backend.validate_spec(_py_spec(harness_body="fdp = atheris.FuzzedDataProvider(data)\nparser.parse_packet(fdp.ConsumeBytes(sys.maxsize))")).steps[0].issues)
    assert any(i.code == "target_not_called" for i in backend.validate_spec(_py_spec(harness_body="x = len(data)\nassert x >= 0")).steps[0].issues)
    assert any(i.code == "patched_target" for i in backend.validate_spec(_py_spec(harness_body="mock.patch('parser.parse_packet')\nparser.parse_packet(data)")).steps[0].issues)
    assert any(i.code == "invalid_extra_import" for i in backend.validate_spec(_py_spec(extra_imports=["print(1)"])).steps[0].issues)
    assert any(i.code == "missing_custom_mutator" for i in backend.validate_spec(_py_spec(strategy="custom_mutator")).steps[0].issues)
    ok_mut = backend.validate_spec(
        _py_spec(strategy="custom_mutator", helper_code="def CustomMutator(data, max_size, seed):\n    return data\n")
    )
    assert ok_mut.overall_status == "CLEAN"


def test_python_emitter_instruments_target_and_non_stdlib_imports() -> None:
    backend = PythonAtherisBackend()
    spec = _py_spec(
        target_import_or_header="sqlparse",
        target_callable="parse",
        extra_imports=[
            "import json",
            "import sqlparse",
            "from sqlparse.exceptions import SQLParseError",
            "from sqlparse import sql as sqlmod",
        ],
        harness_body=(
            "fdp = atheris.FuzzedDataProvider(data)\n"
            "text = fdp.ConsumeUnicodeNoSurrogates(64)\n"
            "try:\n"
            "    out = sqlparse.parse(text)\n"
            "except SQLParseError:\n"
            "    return\n"
            "assert isinstance(out, tuple)\n"
            "assert json.dumps(len(out)) is not None\n"
            "assert sqlmod is not None\n"
        ),
    )
    files = {e.rel_path: e.content for e in backend.emit_files(spec, None, [])}
    src = files["atheris_harness.py"]
    before, _, after = src.partition("with atheris.instrument_imports():")
    assert "import json" in before
    assert "sqlparse" not in before
    assert "    import sqlparse" in after
    assert "    from sqlparse.exceptions import SQLParseError" in after
    assert "    from sqlparse import sql as sqlmod" in after
    assert src.count("import sqlparse\n") == 1


def test_python_validator_catches_undefined_target_name() -> None:
    backend = PythonAtherisBackend()
    bad_spec = _py_spec(
        target_import_or_header="sqlparse.keywords",
        target_callable="find_delimited_spans",
        extra_imports=[],
        harness_body=(
            "fdp = atheris.FuzzedDataProvider(data)\n"
            "text = fdp.ConsumeUnicodeNoSurrogates(64)\n"
            "spans = find_delimited_spans(text)\n"
            "assert spans is not None\n"
        ),
    )
    report = backend.validate_spec(bad_spec)
    assert report.overall_status == "HARNESS_DEFECT"
    assert any(
        i.code == "undefined_name" and "find_delimited_spans" in i.message
        for i in report.steps[0].issues
    )

    fixed_spec = _py_spec(
        target_import_or_header="sqlparse.keywords",
        target_callable="find_delimited_spans",
        extra_imports=["from sqlparse.keywords import find_delimited_spans"],
        harness_body=bad_spec.harness_body,
    )
    assert backend.validate_spec(fixed_spec).overall_status == "CLEAN"


def test_python_backend_flags_uninstrumented_target_import(tmp_path: Path) -> None:
    backend = PythonAtherisBackend()
    spec = _py_spec(target_import_or_header="sqlparse", target_callable="parse", harness_body="sqlparse.parse(data.decode('utf-8', 'replace'))\nassert True\n")
    bad_harness = tmp_path / "atheris_harness.py"
    bad_harness.write_text(
        "import atheris\nimport sqlparse\nwith atheris.instrument_imports():\n    import sqlparse\n",
        encoding="utf-8",
    )
    report = backend.run_static_checks(spec, [], tmp_path, tmp_path)
    assert report.overall_status == "HARNESS_DEFECT"
    assert any(
        i.code == "uninstrumented_target_import"
        for step in report.steps
        for i in step.issues
    )


def test_escape_dict_token_uses_libfuzzer_hex_escapes() -> None:
    from fuzzer_llm.export.bundle_exporter import _escape_dict_token

    assert _escape_dict_token("\n") == '"\\x0A"'
    assert _escape_dict_token("\r\n") == '"\\x0D\\x0A"'
    assert _escape_dict_token("\t") == '"\\x09"'
    assert _escape_dict_token('a"b\\c') == '"a\\"b\\\\c"'
    assert _escape_dict_token("SELECT") == '"SELECT"'
    assert _escape_dict_token("bad\x00\xff") == '"bad\\x00\\xFF"'

