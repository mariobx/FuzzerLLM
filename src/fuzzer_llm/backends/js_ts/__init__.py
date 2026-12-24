"""JavaScript and TypeScript static-only fuzzing backends (Jazzer.js)."""

from __future__ import annotations

from fuzzer_llm.backends.js_ts.backend import JsFuzzBackend, TsFuzzBackend
from fuzzer_llm.backends.js_ts.emitter import emit_js_ts_files
from fuzzer_llm.backends.js_ts.validator import JS_VALID_FDP_METHODS, validate_js_ts_spec

__all__ = [
    "JS_VALID_FDP_METHODS",
    "JsFuzzBackend",
    "TsFuzzBackend",
    "emit_js_ts_files",
    "validate_js_ts_spec",
]
