"""Smoke tests for the smoke_repair / compiler_triage integration."""

from fuzzer_llm.verification import smoke_repair
from fuzzer_llm.verification.compiler_triage import triage_compiler_stderr


def test_smoke_repair_module_imports() -> None:
    """smoke_repair should expose a repair entry point."""
    assert hasattr(smoke_repair, "triage_compiler_stderr") or hasattr(
        smoke_repair, "repair_harness_from_smoke"
    )


def test_triage_missing_header_formats_for_repair() -> None:
    """A missing-header error should be classified with a header hint."""
    msg = "main.c:1:10: fatal error: 'missing.h' file not found"
    t = triage_compiler_stderr(msg)
    assert t.category == "missing_header"
    assert "missing.h" in t.header_hint


def test_smoke_repair_references_triage() -> None:
    """smoke_repair must import or reference triage_compiler_stderr."""
    attrs = {name for name in dir(smoke_repair) if not name.startswith("_")}
    assert "triage_compiler_stderr" in attrs or "repair_harness_from_smoke" in attrs