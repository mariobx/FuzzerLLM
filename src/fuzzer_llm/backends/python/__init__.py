"""Python static-only backend (Atheris) — zero target execution."""

from __future__ import annotations

from fuzzer_llm.backends.python.backend import PythonAtherisBackend
from fuzzer_llm.backends.python.emitter import emit_python_files
from fuzzer_llm.backends.python.validator import (
    PYTHON_VALID_FDP_METHODS,
    validate_python_spec,
)

__all__ = [
    "PYTHON_VALID_FDP_METHODS",
    "PythonAtherisBackend",
    "emit_python_files",
    "validate_python_spec",
]
