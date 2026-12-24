"""C and C++ static-only fuzzing backends (libFuzzer / AFL++)."""

from __future__ import annotations

from fuzzer_llm.backends.c_cpp.backend import CFuzzBackend, CppFuzzBackend
from fuzzer_llm.backends.c_cpp.emitter import emit_c_cpp_files
from fuzzer_llm.backends.c_cpp.validator import CPP_VALID_FDP_METHODS, validate_c_cpp_spec

__all__ = [
    "CPP_VALID_FDP_METHODS",
    "CFuzzBackend",
    "CppFuzzBackend",
    "emit_c_cpp_files",
    "validate_c_cpp_spec",
]
