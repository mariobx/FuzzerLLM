from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

from fuzzer_llm.verification.smoke_repair import run_smoke_repair_loop
from fuzzer_llm.verification.smoke_runner import SmokeResult


def _compile_error(tmp_path: Path, symbol: str) -> SmokeResult:
    return SmokeResult(
        status="compile_error",
        language="c",
        bundle_dir=str(tmp_path),
        sandbox_tier="bwrap",
        exit_code=1,
        error_summary=f"undeclared identifier {symbol}",
    )


def _passed(tmp_path: Path) -> SmokeResult:
    return SmokeResult(
        status="passed_with_cov",
        language="c",
        bundle_dir=str(tmp_path),
        sandbox_tier="bwrap",
        exit_code=0,
        cov_edges=12,
        execs=100,
    )


def _diagnosis(bucket: str, needs_repair: bool) -> MagicMock:
    diag = MagicMock()
    diag.bucket = bucket
    diag.needs_repair = needs_repair
    diag.repair_prompt_block = ""
    return diag


def test_oscillation_guard_aborts_on_repeated_triage_signature(tmp_path: Path):
    error_result = _compile_error(tmp_path, "foo")
    raw_log = "fuzz.c:10: error: use of undeclared identifier 'foo'"

    def verify_fn(path: Path) -> SmokeResult:
        return error_result

    def repair_fn(path: Path, result: SmokeResult, diagnosis: Any, prompt_block: str) -> bool:
        return True

    triage = MagicMock(category="missing_symbol", symbol="foo", root_cause_excerpt="")
    plan = MagicMock(prompt_block="")

    with patch(
        "fuzzer_llm.verification.smoke_repair.triage_compiler_stderr", return_value=triage
    ), patch(
        "fuzzer_llm.verification.smoke_repair.enrich_with_lsp_context", return_value=""
    ), patch(
        "fuzzer_llm.verification.smoke_repair.build_coverage_mutation_plan",
        return_value=plan,
    ), patch(
        "fuzzer_llm.verification.smoke_repair.diagnose_smoke_result",
        return_value=_diagnosis("harness_defect", True),
    ):
        result = run_smoke_repair_loop(
            tmp_path,
            repair_fn=repair_fn,
            verify_fn=verify_fn,
            raw_log_fn=lambda r: raw_log,
            max_repairs=5,
        )

    assert result.attempts == 1
    assert result.stopped_reason.startswith("oscillation_detected:")


def test_distinct_errors_continue_and_succeed(tmp_path: Path):
    results = [
        _compile_error(tmp_path, "foo"),
        _compile_error(tmp_path, "bar"),
        _passed(tmp_path),
    ]
    calls = {"n": 0}

    def verify_fn(path: Path) -> SmokeResult:
        idx = calls["n"]
        calls["n"] += 1
        return results[idx]

    def repair_fn(path: Path, result: SmokeResult, diagnosis: Any, prompt_block: str) -> bool:
        return True

    triages = [
        MagicMock(category="missing_symbol", symbol="foo", root_cause_excerpt=""),
        MagicMock(category="missing_symbol", symbol="bar", root_cause_excerpt=""),
    ]
    triage_iter = iter(triages)

    def triage_side_effect(*args, **kwargs):
        return next(triage_iter)

    plan = MagicMock(prompt_block="")
    diag_ok = _diagnosis("ok", False)
    diag_repair = _diagnosis("harness_defect", True)
    diag_iter = iter([diag_repair, diag_repair, diag_ok])

    def diag_side_effect(*args, **kwargs):
        return next(diag_iter)

    with patch(
        "fuzzer_llm.verification.smoke_repair.triage_compiler_stderr",
        side_effect=triage_side_effect,
    ), patch(
        "fuzzer_llm.verification.smoke_repair.enrich_with_lsp_context", return_value=""
    ), patch(
        "fuzzer_llm.verification.smoke_repair.build_coverage_mutation_plan",
        return_value=plan,
    ), patch(
        "fuzzer_llm.verification.smoke_repair.diagnose_smoke_result",
        side_effect=diag_side_effect,
    ):
        result = run_smoke_repair_loop(
            tmp_path,
            repair_fn=repair_fn,
            verify_fn=verify_fn,
            raw_log_fn=lambda r: f"fuzz.c:10: error: {r.error_summary}",
        )

    assert result.attempts == 2
    assert result.improved is True
    assert result.stopped_reason == "repaired"


def test_no_repair_needed_returns_immediately(tmp_path: Path):
    passed = _passed(tmp_path)

    def verify_fn(path: Path) -> SmokeResult:
        return passed

    def repair_fn(path: Path, result: SmokeResult, diagnosis: Any, prompt_block: str) -> bool:
        raise AssertionError("repair_fn should not be called")

    with patch(
        "fuzzer_llm.verification.smoke_repair.diagnose_smoke_result",
        return_value=_diagnosis("ok", False),
    ):
        result = run_smoke_repair_loop(
            tmp_path,
            repair_fn=repair_fn,
            verify_fn=verify_fn,
            max_repairs=5,
        )

    assert result.attempts == 0
    assert result.stopped_reason == "repaired" or result.stopped_reason == "no_repair_needed"