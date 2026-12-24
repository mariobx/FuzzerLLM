"""Tests for M14 IR, backend registry, KB loader, static engine, regression guard, and bundle exporter."""

from __future__ import annotations

import json
import stat
from pathlib import Path
from typing import Any

import pytest

from fuzzer_llm.backends import (
    EmittedFile,
    clear_registry,
    get_backend,
    list_languages,
    register_backend,
)
from fuzzer_llm.export import export_bundle
from fuzzer_llm.ir import (
    HarnessSpec,
    SeedInputSpec,
    StaticAuditReport,
    StaticCheckStep,
    ValidationIssue,
)
from fuzzer_llm.kb.kb_loader import load_language_kb
from fuzzer_llm.verification import audit_spec_regression, verify_spec_statically


class _InMemoryBackend:
    language = "python"
    supported_engines = ("fake",)
    default_engine = "fake"
    kb_subdir = "python"
    allowed_api_methods = frozenset({"fdp.ConsumeBytes"})

    def doctor_checks(self) -> list[dict[str, str]]:
        return [{"tool": "fake", "status": "ok", "note": "builtin"}]

    def validate_spec(self, spec: HarnessSpec) -> StaticAuditReport:
        return StaticAuditReport(
            language=spec.language,
            engine=spec.engine,
            overall_status="CLEAN",
            calls_target=True,
            api_calls=["fdp.ConsumeBytes"],
        )

    def emit_files(self, spec: HarnessSpec, symbol: Any, usage_snippets: list[Any]) -> list[EmittedFile]:
        return [
            EmittedFile(rel_path="harness.py", content=spec.harness_body),
            EmittedFile(rel_path="build.sh", content="#!/usr/bin/env bash\nset -euo pipefail\necho build\n", executable=True),
            EmittedFile(rel_path="run.sh", content="#!/usr/bin/env bash\nset -euo pipefail\necho run\n", executable=True),
        ]

    def run_static_checks(
        self, spec: HarnessSpec, emitted_files: list[EmittedFile], bundle_dir: Path, src_dir: Path
    ) -> StaticAuditReport:
        assert (bundle_dir / "harness.py").is_file()
        return StaticAuditReport(
            language=spec.language,
            engine=spec.engine,
            overall_status="CLEAN",
            calls_target=True,
            api_calls=["fdp.ConsumeBytes"],
            steps=[
                StaticCheckStep(name="syntax", status="passed"),
                StaticCheckStep(name="optional_tool", status="skipped_tool_missing"),
            ],
        )


def _spec(**overrides: Any) -> HarnessSpec:
    data: dict[str, Any] = {
        "target_id": "python:parser.py:parse_packet:1",
        "language": "python",
        "engine": "atheris",
        "target_import_or_header": "parser",
        "target_callable": "parse_packet",
        "harness_body": "parse_packet(data)\n",
        "seed_inputs": [
            SeedInputSpec(name="txt", content_utf8="hello"),
            SeedInputSpec(name="bin", content_hex="deadbeef"),
        ],
        "dict_tokens": ['magic"1', "a\\b"],
    }
    data.update(overrides)
    return HarnessSpec(**data)


def test_canonical_hash_stability_and_registry() -> None:
    s1 = _spec(invariants=["a"])
    s2 = _spec(invariants=["b"], ineligibility_reason="ignored")
    s3 = _spec(target_callable="other_fn")
    assert s1.canonical_hash() == s2.canonical_hash()
    assert s1.canonical_hash() != s3.canonical_hash()

    clear_registry()
    try:
        register_backend(_InMemoryBackend())
        assert list_languages() == ["python"]
        assert get_backend("python").default_engine == "fake"
        with pytest.raises(KeyError):
            get_backend("rust")
    finally:
        clear_registry()


def test_kb_loader_python_and_missing(tmp_path: Path) -> None:
    kb = load_language_kb("python")
    assert len(kb.documents) >= 11
    results = kb.search("FuzzedDataProvider ConsumeUnicode", top_k=3)
    assert len(results) >= 1 and results[0].score > 0
    assert len(kb.format_context(results, max_chars=250)) <= 250

    missing = load_language_kb("nonexistent", kb_root=tmp_path)
    assert len(missing.documents) == 0
    assert missing.search("anything") == []


def test_static_engine_guard_and_bundle_exporter(tmp_path: Path) -> None:
    backend = _InMemoryBackend()
    spec = _spec()
    emitted, report = verify_spec_statically(backend, spec, None, [], tmp_path)
    assert report.overall_status == "CLEAN"
    assert report.error_count == 0
    assert report.skipped_count == 1

    # Regression guard catches fatal error addition & dropped calls_target
    bad_spec = _spec(expected_errors=["Exception"])
    bad_report = report.model_copy(update={"calls_target": False, "api_calls": []})
    audit = audit_spec_regression(spec, bad_spec, report, bad_report)
    assert audit.passed is False
    assert any("calls_target" in v for v in audit.violations)
    assert any("api_calls" in v for v in audit.violations)
    assert any("Exception" in v for v in audit.violations)

    # Report format_diagnostic renders failed issues
    failed_report = StaticAuditReport(
        language="python",
        engine="atheris",
        overall_status="HARNESS_DEFECT",
        steps=[
            StaticCheckStep(
                name="ast",
                status="failed",
                issues=[ValidationIssue(code="syntax", message="bad syntax", line=3, column=1)],
            )
        ],
    )
    diag = failed_report.format_diagnostic()
    assert "bad syntax" in diag and "line=3" in diag

    out = export_bundle(tmp_path / "bundle", spec, emitted, report, repair_history=[{"attempt": 1}])
    assert (out / "harness.py").is_file()
    assert (out / "build.sh").stat().st_mode & stat.S_IXUSR
    assert (out / "run.sh").stat().st_mode & stat.S_IXUSR
    assert (out / "seeds" / "seed_000.txt").read_text(encoding="utf-8") == "hello"
    assert (out / "seeds" / "seed_001.bin").read_bytes() == bytes.fromhex("deadbeef")
    assert '"magic\\"1"' in (out / "fuzz.dict").read_text(encoding="utf-8")
    assert (out / "reports" / "static_checks.json").is_file()
    assert (out / "reports" / "repair_history.json").is_file()
    assert (out / "reports" / "target_report.md").is_file()
    traj_files = list((out / "trajectory").glob("*_trajectory.json"))
    assert len(traj_files) == 1
    assert "roi" not in json.dumps(json.loads(traj_files[0].read_text(encoding="utf-8"))).lower()
    with pytest.raises(ValueError):
        export_bundle(tmp_path / "esc", spec, [EmittedFile(rel_path="../evil", content="x")], report)
