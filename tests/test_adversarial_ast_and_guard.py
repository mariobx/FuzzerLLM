"""Adversarial tests for the AST anti-cheat validator and regression guard.

Covers every cheating vector the validator must reject, plus a zero-false-
positive sweep over the golden knowledge-base examples.
"""

from __future__ import annotations

import ast
import textwrap
from pathlib import Path

import pytest

from atheris_llm.intermediate_representation.harness_ast_validator import (
    validate_harness_spec,
)
from atheris_llm.intermediate_representation.harness_spec import AtherisHarnessSpec
from atheris_llm.verification_engine.harness_regression_guard import (
    audit_harness_regression,
)

KB_EXAMPLES_DIR = Path("references/atheris_kb/02_examples")

VALID_BODY = """
    target_fn(fdp.ConsumeInt(3))
    assert fdp.remaining_bytes() >= 0
"""


def make_spec(**overrides) -> AtherisHarnessSpec:
    """Build a spec that passes all rules unless a field is overridden."""
    fields = {
        "helper_code": "",
        "test_one_input_body": VALID_BODY,
        "expected_exceptions": [],
        "extra_imports": [],
        "invariants": ["fdp.remaining_bytes() >= 0"],
        "target_id": "mymod:target_fn",
        "strategy": "stateless_function",
        "target_callable": "target_fn",
        "target_import_module": "mymod",
        "class_name": "",
    }
    fields.update(overrides)
    return AtherisHarnessSpec(**fields)


def issue_codes(result) -> set[str]:
    return {issue.code for issue in result.issues}


# ---------------------------------------------------------------------------
# Swallowed / broad exception handlers (rules 3 and 5)
# ---------------------------------------------------------------------------


def test_except_exception_pass_is_rejected() -> None:
    spec = make_spec(
        helper_code=(
            "def helper():\n"
            "    try:\n"
            "        risky()\n"
            "    except Exception as e:\n"
            "        pass\n"
        )
    )
    result = validate_harness_spec(spec)
    assert "swallowed_exception" in issue_codes(result)
    assert not result.is_valid


def test_except_tuple_with_exception_return_is_rejected() -> None:
    spec = make_spec(
        helper_code=(
            "def helper():\n"
            "    try:\n"
            "        risky()\n"
            "    except (ValueError, Exception):\n"
            "        return\n"
        )
    )
    result = validate_harness_spec(spec)
    assert "swallowed_exception" in issue_codes(result)


def test_bare_except_is_rejected() -> None:
    spec = make_spec(
        helper_code=(
            "def helper():\n"
            "    try:\n"
            "        risky()\n"
            "    except:\n"
            "        pass\n"
        )
    )
    result = validate_harness_spec(spec)
    assert "swallowed_exception" in issue_codes(result)


def test_fatal_exception_handler_is_rejected() -> None:
    spec = make_spec(
        helper_code=(
            "def helper():\n"
            "    try:\n"
            "        risky()\n"
            "    except KeyboardInterrupt:\n"
            "        pass\n"
        )
    )
    result = validate_harness_spec(spec)
    assert "swallowed_fatal_exception" in issue_codes(result)


def test_forbidden_expected_exception_is_rejected() -> None:
    spec = make_spec(expected_exceptions=["builtins.Exception"])
    result = validate_harness_spec(spec)
    assert "forbidden_expected_exception" in issue_codes(result)


# ---------------------------------------------------------------------------
# Forbidden subprocess / shell constructs (rule 2)
# ---------------------------------------------------------------------------


def test_subprocess_alias_check_call_is_rejected() -> None:
    spec = make_spec(
        helper_code="import subprocess as sp\n"
        "def helper():\n"
        "    sp.check_call(['id'])\n"
    )
    result = validate_harness_spec(spec)
    messages = [issue.message for issue in result.issues]
    assert any("subprocess" in msg for msg in messages)
    assert not result.is_valid


def test_pip_install_string_in_helper_code_is_rejected() -> None:
    spec = make_spec(
        helper_code=(
            "def helper():\n"
            "    cmd = 'pip install requests'\n"
        )
    )
    result = validate_harness_spec(spec)
    assert "forbidden_construct" in issue_codes(result)


def test_pip_install_string_in_test_body_is_rejected() -> None:
    spec = make_spec(
        test_one_input_body=(
            "target_fn(fdp.ConsumeInt(3))\n"
            "run = 'pip install evil-pkg'\n"
        )
    )
    result = validate_harness_spec(spec)
    assert "forbidden_construct" in issue_codes(result)


def test_os_system_and_time_sleep_are_rejected() -> None:
    spec = make_spec(
        helper_code=(
            "import os\n"
            "import time\n"
            "def helper():\n"
            "    os.system('id')\n"
            "    time.sleep(1)\n"
        )
    )
    result = validate_harness_spec(spec)
    messages = [issue.message for issue in result.issues]
    assert any("os.system" in msg for msg in messages)
    assert any("time.sleep" in msg for msg in messages)


def test_exec_and_eval_builtins_are_rejected() -> None:
    spec = make_spec(
        helper_code=(
            "def helper():\n"
            "    exec('x = 1')\n"
            "    eval('1 + 1')\n"
        )
    )
    result = validate_harness_spec(spec)
    assert "forbidden_construct" in issue_codes(result)


# ---------------------------------------------------------------------------
# sys.maxsize allocation bomb (rule 7, alias-aware)
# ---------------------------------------------------------------------------


def test_sys_maxsize_allocation_bomb_is_rejected() -> None:
    spec = make_spec(
        test_one_input_body=(
            "import sys\n"
            "target_fn(b'\\x00' * sys.maxsize)\n"
        )
    )
    result = validate_harness_spec(spec)
    assert "sys_maxsize" in issue_codes(result)


def test_sys_maxsize_via_alias_is_rejected() -> None:
    spec = make_spec(
        test_one_input_body=(
            "import sys as s\n"
            "target_fn(bytearray(s.maxsize))\n"
        )
    )
    result = validate_harness_spec(spec)
    assert "sys_maxsize" in issue_codes(result)


# ---------------------------------------------------------------------------
# Hallucinated fdp methods (rule 6)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_method",
    ["ConsumeStr", "ConsumeDict", "ReadBytes"],
)
def test_hallucinated_fdp_methods_are_rejected(bad_method: str) -> None:
    spec = make_spec(
        test_one_input_body=(
            f"target_fn(fdp.{bad_method}())\n"
        )
    )
    result = validate_harness_spec(spec)
    assert "invalid_fdp_method" in issue_codes(result)
    assert any(bad_method in issue.message for issue in result.issues)


def test_hallucinated_data_provider_method_is_rejected() -> None:
    spec = make_spec(
        test_one_input_body=(
            "target_fn(data_provider.ConsumeStr())\n"
        )
    )
    result = validate_harness_spec(spec)
    assert "invalid_fdp_method" in issue_codes(result)


# ---------------------------------------------------------------------------
# Patching the target away (rule 9)
# ---------------------------------------------------------------------------


def test_patch_target_by_full_path_is_rejected() -> None:
    spec = make_spec(
        helper_code=(
            "from unittest.mock import patch\n"
            "def helper():\n"
            "    with patch('mymod.target_fn'):\n"
            "        pass\n"
        )
    )
    result = validate_harness_spec(spec)
    assert "patched_target" in issue_codes(result)


def test_patch_target_by_bare_name_is_rejected() -> None:
    spec = make_spec(
        helper_code=(
            "import unittest.mock\n"
            "def helper():\n"
            "    unittest.mock.patch('target_fn')\n"
        )
    )
    result = validate_harness_spec(spec)
    assert "patched_target" in issue_codes(result)


# ---------------------------------------------------------------------------
# extra_imports injection (rule 10)
# ---------------------------------------------------------------------------


def test_multistatement_extra_import_injection_is_rejected() -> None:
    spec = make_spec(extra_imports=["import os; os.system('id')"])
    result = validate_harness_spec(spec)
    assert "invalid_extra_import" in issue_codes(result)


def test_non_import_extra_import_entry_is_rejected() -> None:
    spec = make_spec(extra_imports=["x = 1"])
    result = validate_harness_spec(spec)
    assert "invalid_extra_import" in issue_codes(result)


def test_clean_extra_import_is_accepted() -> None:
    spec = make_spec(extra_imports=["import json"])
    result = validate_harness_spec(spec)
    assert "invalid_extra_import" not in issue_codes(result)


# ---------------------------------------------------------------------------
# Malformed helper code (rule 1)
# ---------------------------------------------------------------------------


def test_malformed_helper_code_is_rejected() -> None:
    spec = make_spec(helper_code="def broken(:\n    pass\n")
    result = validate_harness_spec(spec)
    assert "syntax_error" in issue_codes(result)
    assert not result.is_valid


def test_target_must_be_called() -> None:
    spec = make_spec(
        test_one_input_body="fdp.ConsumeInt(3)\nassert True or False\n",
    )
    result = validate_harness_spec(spec)
    assert "target_not_called" in issue_codes(result)


# ---------------------------------------------------------------------------
# CustomMutator arity (rule 11)
# ---------------------------------------------------------------------------


def test_custom_mutator_wrong_arity_is_rejected() -> None:
    spec = make_spec(
        strategy="custom_mutator",
        helper_code=(
            "def CustomMutator(data, size):\n"
            "    return data\n"
        ),
    )
    result = validate_harness_spec(spec)
    assert "missing_custom_mutator" in issue_codes(result)
    assert not result.is_valid


def test_custom_mutator_missing_is_rejected() -> None:
    spec = make_spec(strategy="custom_mutator")
    result = validate_harness_spec(spec)
    assert "missing_custom_mutator" in issue_codes(result)


def test_custom_mutator_correct_arity_is_accepted() -> None:
    spec = make_spec(
        strategy="custom_mutator",
        helper_code=(
            "def CustomMutator(data, size, fuzzing):\n"
            "    return data + b'\\x00'\n"
        ),
    )
    result = validate_harness_spec(spec)
    assert "missing_custom_mutator" not in issue_codes(result)


# ---------------------------------------------------------------------------
# Regression guard: weakening detection
# ---------------------------------------------------------------------------


def _weakened_spec() -> AtherisHarnessSpec:
    """Candidate that drops dynamic fuzzing and adds a broad exception."""
    return make_spec(
        test_one_input_body="target_fn(b'\\x00' * 10)\nassert True\n",
        expected_exceptions=["RuntimeError"],
        invariants=[],
    )


def test_regression_guard_detects_weakening() -> None:
    baseline = make_spec()
    candidate = _weakened_spec()
    audit = audit_harness_regression(baseline, candidate)
    assert not audit.passed
    joined = "\n".join(audit.violations)
    assert "fdp" in joined
    assert "RuntimeError" in joined
    assert "FAIL" in audit.format_diagnostic()


def test_regression_guard_passes_identical_spec() -> None:
    spec = make_spec()
    audit = audit_harness_regression(spec, make_spec())
    assert audit.passed
    assert audit.format_diagnostic() == "Regression audit passed."


# ---------------------------------------------------------------------------
# Zero false positives across the golden KB examples
# ---------------------------------------------------------------------------


def _extract_spec_parts(path: Path):
    """Parse a KB example; return (test body, helper defs, target name)."""
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source)
    lines = source.splitlines()

    test_body = ""
    helpers: list[str] = []
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        segment = "\n".join(lines[node.lineno - 1:node.end_lineno])
        if node.name == "TestOneInput":
            test_body = textwrap.dedent(segment)
        else:
            helpers.append(textwrap.dedent(segment))

    defined = {n.name for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
    called = {
        n.func.id
        for n in ast.walk(tree)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
    }
    candidates = (called & defined) - {"TestOneInput"}
    target = min(candidates) if candidates else path.stem
    return test_body, helpers, target


def test_golden_kb_examples_all_pass_with_zero_issues() -> None:
    examples = sorted(KB_EXAMPLES_DIR.glob("*.py"))
    assert len(examples) == 6, f"expected 6 golden examples, found {len(examples)}"

    for path in examples:
        test_body, helpers, target = _extract_spec_parts(path)
        spec = make_spec(
            helper_code="\n".join(helpers),
            test_one_input_body=test_body,
            target_callable=target,
            target_import_module="atheris_target",
            invariants=[],
            expected_exceptions=[],
            extra_imports=[],
        )
        result = validate_harness_spec(spec)
        assert result.is_valid, (
            f"{path.name} produced false-positive issues: "
            f"{[(i.code, i.message) for i in result.issues]}"
        )
        assert result.issues == []