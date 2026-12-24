"""Rust static-only fuzzing backend (cargo-fuzz / LibAFL) — ZERO cargo/rustc execution."""

from __future__ import annotations

from fuzzer_llm.backends.rust.backend import RustFuzzBackend
from fuzzer_llm.backends.rust.emitter import emit_rust_files
from fuzzer_llm.backends.rust.validator import RUST_ALLOWED_API, validate_rust_spec

__all__ = [
    "RUST_ALLOWED_API",
    "RustFuzzBackend",
    "emit_rust_files",
    "validate_rust_spec",
]
