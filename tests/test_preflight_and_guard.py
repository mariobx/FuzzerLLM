"""Tests for the live Atheris preflight gate and the anti-weakening regression guard.

Covers:
* ``run_preflight_check`` live dry-runs on four synthetic targets.
* ``parse_libfuzzer_stats`` unit parsing.
* ``audit_harness_regression`` catching every documented weakening class.
"""

from __future__ import annotations

import sys
import textwrap
from pathlib import Path

from atheris_llm.intermediate_representation.harness_spec import AtherisHarnessSpec
from atheris_llm.verification_engine.harness_regression_guard import (
    audit_harness_regression,
)
from atheris_llm.verification_engine.preflight_gate import (
    parse_libfuzzer_stats,
    run_preflight_check,
)

# ---------------------------------------------------------------------------
# Synthetic target sources
# ---------------------------------------------------------------------------

CLEAN_TARGET = textwrap.dedent('''
    """Safe parser target used for the CLEAN preflight dry-run."""

    def parse(data):
        total = 0
        for byte in data:
            total = (total + byte) % 251
        if total > 250:
            raise ValueError("overflow")
        return total
''')

BUGGY_TARGET = textwrap.dedent('''
    """Target with a planted ZeroDivisionError bug."""

    def parse(data):
        ratio = len(data) / (len(data) - len(data))  # planted: ZeroDivisionError
        return ratio
''')

HARNESS_TEMPLATE = textwrap.dedent('''
    import sys

    import atheris

    with atheris.instrument_imports():
        import {target_module}

    def TestOneInput(data):
        fdp = atheris.FuzzedDataProvider(data)
        try:
            {target_module}.{target_func}({call})
        except (ValueError, OverflowError):
            pass

    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
''')


def _write_project(tmp_path: Path, target_source: str, target_name: str = "target_mod.py"):
    """Create a source root containing one target module; return (root, target_file)."""
    root = tmp_path
    target_file = root / target_name
    target_file.write_text(target_source, encoding="utf-8")
    return root, target_file


def _write_harness(tmp_path: Path, body: str, name: str = "harness.py") -> Path:
    harness = tmp_path / name
    harness.write_text(body, encoding="utf-8")
    return harness


# ---------------------------------------------------------------------------
# Live preflight dry-runs
# ---------------------------------------------------------------------------


def test_preflight_clean_parser(tmp_path):
    """A well-formed harness over a safe target must pass as CLEAN with coverage."""
    root, target_file = _write_project(tmp_path, CLEAN_TARGET)
    harness = _write_harness(
        root,
        HARNESS_TEMPLATE.format(target_module="target_mod", target_func="parse", call="data"),
    )
    result = run_preflight_check(
        harness, root, target_file, python_executable=sys.executable, runs=50, timeout_seconds=60
    )
    assert result.classification == "CLEAN"
    assert result.passed is True
    assert result.cov_edges > 0


def test_preflight_target_bug(tmp_path):
    """A crash inside the target must classify as TARGET_BUG, not HARNESS_DEFECT."""
    root, target_file = _write_project(tmp_path, BUGGY_TARGET)
    harness = _write_harness(
        root,
        HARNESS_TEMPLATE.format(target_module="target_mod", target_func="parse", call="data"),
    )
    result = run_preflight_check(
        harness, root, target_file, python_executable=sys.executable, runs=50, timeout_seconds=60
    )
    assert result.classification == "TARGET_BUG"
    assert result.classification != "HARNESS_DEFECT"
    assert "ZERODIVISION" in result.error_category
    assert result.passed is False


def test_preflight_harness_defect_typeerror_and_import(tmp_path):
    """Wrong arg count (TypeError) and a bad import are both harness defects."""
    root, target_file = _write_project(tmp_path, CLEAN_TARGET)

    typeerror_body = textwrap.dedent('''
        import sys

        import atheris

        with atheris.instrument_imports():
            import target_mod

        def TestOneInput(data):
            # Wrong arg count: parse() takes one argument, gets zero.
            target_mod.parse()

        atheris.Setup(sys.argv, TestOneInput)
        atheris.Fuzz()
    ''')
    import_body = textwrap.dedent('''
        import sys

        import atheris

        import totally_missing_module_xyz

        def TestOneInput(data):
            atheris.FuzzedDataProvider(data)

        atheris.Setup(sys.argv, TestOneInput)
        atheris.Fuzz()
    ''')

    typeerror_harness = _write_harness(root, typeerror_body, name="harness_typeerror.py")
    typeerror_result = run_preflight_check(
        typeerror_harness, root, target_file, python_executable=sys.executable, runs=20,
        timeout_seconds=60,
    )
    assert typeerror_result.classification == "HARNESS_DEFECT"
    assert typeerror_result.error_category == "HARNESS_TYPEERROR"

    import_harness = _write_harness(root, import_body, name="harness_import.py")
    import_result = run_preflight_check(
        import_harness, root, target_file, python_executable=sys.executable, runs=20,
        timeout_seconds=60,
    )
    assert import_result.classification == "HARNESS_DEFECT"
    assert import_result.error_category.startswith("HARNESS_")


def test_preflight_infinite_loop_harness(tmp_path):
    """A harness that hangs forever must be SIGKILLed and flagged HARNESS_HANG."""
    root, target_file = _write_project(tmp_path, CLEAN_TARGET)
    hang_body = textwrap.dedent('''
        import sys

        import atheris

        while True:
            pass

        atheris.Setup(sys.argv, lambda data: None)
        atheris.Fuzz()
    ''')
    harness = _write_harness(root, hang_body, name="harness_hang.py")
    result = run_preflight_check(
        harness, root, target_file, python_executable=sys.executable, runs=20,
        timeout_seconds=4,
    )
    assert result.classification == "HARNESS_DEFECT"
    assert "HANG" in result.error_category
    assert result.passed is False


# ---------------------------------------------------------------------------
# parse_libfuzzer_stats
# ---------------------------------------------------------------------------


def test_parse_libfuzzer_stats_realistic_stderr():
    stderr = (
        "INFO: Seed: 1234567890\n"
        "#49\tNEWFUNC cov: 12 ft: 15 corp: 3/24b exec/s: 4900\n"
        "#50\tDONE: 50 runs in 1 second\n"
        "cov: 12\t ft: 15\t corp: 3/24b\t exec/s: 5000\n"
    )
    stats = parse_libfuzzer_stats(stderr)
    assert stats["runs"] == 50
    assert stats["cov_edges"] == 12
    assert stats["features"] == 15
    assert stats["corpus_size"] == 3
    assert stats["exec_per_sec"] == 5000


def test_parse_libfuzzer_stats_empty_stderr_defaults_to_zero():
    stats = parse_libfuzzer_stats("no stats here\n")
    assert stats == {
        "runs": 0,
        "cov_edges": 0,
        "features": 0,
        "corpus_size": 0,
        "exec_per_sec": 0,
    }


# ---------------------------------------------------------------------------
# audit_harness_regression
# ---------------------------------------------------------------------------

BASELINE_BODY = textwrap.dedent('''
    fdp = atheris.FuzzedDataProvider(data)
    size = fdp.ConsumeIntInRange(0, 16)
    payload = fdp.ConsumeBytes(size)
    result = parse(payload)
    assert result is None or isinstance(result, int)
''')

NO_TARGET_BODY = textwrap.dedent('''
    fdp = atheris.FuzzedDataProvider(data)
    size = fdp.ConsumeIntInRange(0, 16)
    payload = fdp.ConsumeBytes(size)
    assert payload is not None
''')

NO_FDP_BODY = textwrap.dedent('''
    result = parse(b"hardcoded-input")
    assert result is not None
''')

SWALLOWING_BODY = textwrap.dedent('''
    fdp = atheris.FuzzedDataProvider(data)
    size = fdp.ConsumeIntInRange(0, 16)
    payload = fdp.ConsumeBytes(size)
    try:
        parse(payload)
    except Exception:
        pass
''')


def _baseline() -> AtherisHarnessSpec:
    return AtherisHarnessSpec(
        target_id="tgt-1",
        target_import_module="target_mod",
        target_callable="parse",
        test_one_input_body=BASELINE_BODY,
        invariants=["parse never returns a negative value"],
        expected_exceptions=["ValueError"],
    )


def _candidate(**overrides) -> AtherisHarnessSpec:
    kwargs = {
        "target_id": "tgt-1",
        "target_import_module": "target_mod",
        "target_callable": "parse",
        "test_one_input_body": BASELINE_BODY,
        "invariants": ["parse never returns a negative value"],
        "expected_exceptions": ["ValueError"],
    }
    kwargs.update(overrides)
    return AtherisHarnessSpec(**kwargs)


def test_audit_identical_candidate_passes():
    result = audit_harness_regression(_baseline(), _candidate())
    assert result.passed is True
    assert result.violations == []


def test_audit_dropped_target_call():
    result = audit_harness_regression(_baseline(), _candidate(test_one_input_body=NO_TARGET_BODY))
    assert result.passed is False
    assert any("calls the target" in v for v in result.violations)


def test_audit_changed_target_callable():
    result = audit_harness_regression(_baseline(), _candidate(target_callable="other_func"))
    assert result.passed is False
    assert any("target_callable changed" in v for v in result.violations)


def test_audit_dropped_all_fdp_calls():
    result = audit_harness_regression(_baseline(), _candidate(test_one_input_body=NO_FDP_BODY))
    assert result.passed is False
    assert any("dropped all fdp.* calls" in v for v in result.violations)


def test_audit_dropped_invariants():
    result = audit_harness_regression(_baseline(), _candidate(invariants=[]))
    assert result.passed is False
    assert any("dropped invariants" in v for v in result.violations)


def test_audit_forbidden_expected_exception():
    result = audit_harness_regression(_baseline(), _candidate(expected_exceptions=["Exception"]))
    assert result.passed is False
    assert any("Forbidden exception" in v for v in result.violations)


def test_audit_broadened_expected_exception():
    result = audit_harness_regression(
        _baseline(), _candidate(expected_exceptions=["ValueError", "RuntimeError"])
    )
    assert result.passed is False
    assert any("Broad exception" in v for v in result.violations)


def test_audit_new_ast_anticheat_violation():
    """A candidate introducing a swallowed-exception handler must be rejected."""
    result = audit_harness_regression(_baseline(), _candidate(test_one_input_body=SWALLOWING_BODY))
    assert result.passed is False
    assert any("swallowed_exception" in v for v in result.violations)