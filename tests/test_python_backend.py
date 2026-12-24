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
