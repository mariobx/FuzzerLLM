"""Go static-only fuzzing backend (`testing.F` / `go test -fuzz`)."""

from __future__ import annotations

from fuzzer_llm.backends.go.backend import GoFuzzBackend
from fuzzer_llm.backends.go.emitter import emit_go_files
from fuzzer_llm.backends.go.validator import GO_ALLOWED_FUZZ_TYPES, validate_go_spec

__all__ = [
    "GO_ALLOWED_FUZZ_TYPES",
    "GoFuzzBackend",
    "emit_go_files",
    "validate_go_spec",
]
