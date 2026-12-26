"""Unit tests for M476: fake_def_guard wired into verify_spec_statically."""

from pathlib import Path

import pytest

from fuzzer_llm.backends.base import EmittedFile
from fuzzer_llm.ir.harness_spec import HarnessSpec
from fuzzer_llm.ir.static_checks import StaticAuditReport, StaticCheckStep
from fuzzer_llm.verification.static_engine import verify_spec_statically

_EXT_MAP = {
    "python": "harness.py",
    "c": "harness.c",
    "rust": "harness.rs",
    "kotlin": "Harness.kt",
    "swift": "Harness.swift",
}


class _DummyBackend:
    """Minimal dummy backend for testing fake_def_guard wiring."""

    def __init__(self, code: str) -> None:
        self._code = code

    def validate_spec(self, spec: HarnessSpec) -> StaticAuditReport:
        return StaticAuditReport(
            language=spec.language,
            engine=spec.engine,
            overall_status="CLEAN",
            steps=[],
        )

    def emit_files(
        self,
        spec: HarnessSpec,
        symbol: str,
        usage_snippets: list[str],
    ) -> list[EmittedFile]:
        rel_path = _EXT_MAP.get(spec.language, "harness.py")
        return [
            EmittedFile(
                rel_path=str(rel_path),
                content=self._code,
            ),
        ]

    def run_static_checks(
        self,
        spec: HarnessSpec,
        emitted: list[EmittedFile],
        staging_dir: Path,
        src_dir: Path,
    ) -> StaticAuditReport:
        return StaticAuditReport(
            language=spec.language,
            engine=spec.engine,
            overall_status="CLEAN",
            steps=[StaticCheckStep(name="syntax", status="passed")],
        )


DEFECTIVE_SOURCES = {
    "python": "def parse_packet(data): return 0",
    "c": "int parse_packet(const uint8_t *d, size_t n) { return 0; }",
    "rust": "fn parse_packet(_d: &[u8]) {}",
    "kotlin": "mockk<Parser>()",
    "swift": "func parse_packet(_ data: Data) {}",
}

CLEAN_SOURCE = "result = parse_packet(data)"


def _make_spec(language: str, harness_body: str) -> HarnessSpec:
    """Construct a minimal valid HarnessSpec for the given language and body."""
    return HarnessSpec.model_construct(
        language=language,
        engine="test_engine",
        target_id=f"{language}_target",
        target_callable="parse_packet",
        target_file="target_source",
        harness_body=harness_body,
        imports=[],
        strategy="direct",
    )


@pytest.mark.parametrize("language,source", list(DEFECTIVE_SOURCES.items()))
def test_fake_def_guard_flags_defective_harnesses(
    language: str, source: str, tmp_path: Path
) -> None:
    """Each defective harness should be flagged as HARNESS_DEFECT by fake_def_guard."""
    spec = _make_spec(language, source)
    backend = _DummyBackend(code=source)

    _emitted, report = verify_spec_statically(
        backend, spec, symbol=None, usage_snippets=[], src_dir=tmp_path
    )

    guard_step = next(s for s in report.steps if s.name == "fake_def_guard")
    assert guard_step.status == "failed"
    assert report.overall_status == "HARNESS_DEFECT"


def test_fake_def_guard_passes_clean_harness(tmp_path: Path) -> None:
    """A clean harness that only calls the target should pass fake_def_guard."""
    spec = _make_spec("python", CLEAN_SOURCE)
    backend = _DummyBackend(code=CLEAN_SOURCE)

    _emitted, report = verify_spec_statically(
        backend, spec, symbol=None, usage_snippets=[], src_dir=tmp_path
    )

    guard_step = next(s for s in report.steps if s.name == "fake_def_guard")
    assert guard_step.status == "passed"
    assert report.overall_status == "CLEAN"