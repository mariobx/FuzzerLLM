"""M276 Crash-to-Permanent-Regression-Test Synthesizer.

Turns any discovered crash (PoV bytes, signature, error kind, target function,
language) into a clean, permanent, CI-ready regression unit test file that
developers can commit alongside their fix.  100% static/offline — zero target
execution!
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

RegLanguage = Literal["python", "c", "cpp", "rust", "go", "javascript"]

_MAX_INLINE_POV_BYTES = 16 * 1024  # 16 KiB


@dataclass
class CrashRegressionSpec:
    """Describes a discovered crash to be turned into a regression test."""

    crash_id: str
    error_kind: str
    target_func: str
    language: RegLanguage
    pov_bytes: bytes
    module_or_header: str = "target"
    cwe_id: str | None = None
    notes: str = ""


@dataclass
class SynthesizedRegressionTest:
    """A fully generated, CI-ready regression test artifact."""

    crash_id: str
    language: RegLanguage
    filename: str
    code: str
    pov_sha256: str
    pov_size: int
    run_hint: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "crash_id": self.crash_id,
            "language": self.language,
            "filename": self.filename,
            "code": self.code,
            "pov_sha256": self.pov_sha256,
            "pov_size": self.pov_size,
            "run_hint": self.run_hint,
        }


def _sanitize_identifier(raw: str) -> str:
    """Convert *raw* into a safe identifier (alphanumeric + underscore)."""
    cleaned = re.sub(r"[^0-9A-Za-z_]", "_", raw)
    if not cleaned or cleaned[0].isdigit():
        cleaned = f"_{cleaned}"
    return cleaned


def _safe_filename(crash_id: str, language: RegLanguage) -> str:
    safe = _sanitize_identifier(crash_id)
    if language == "python":
        return f"test_regression_{safe}.py"
    if language in ("c", "cpp"):
        return f"regression_{safe}.c"
    if language == "rust":
        return f"regression_{safe}.rs"
    if language == "go":
        return f"regression_{safe}_test.go"
    if language == "javascript":
        return f"regression_{safe}.test.mjs"
    return f"regression_{safe}.txt"


def _pov_hex_literal(pov_bytes: bytes) -> tuple[str, bool]:
    """Return (hex_string, truncated_flag) for inline embedding."""
    if len(pov_bytes) <= _MAX_INLINE_POV_BYTES:
        return pov_bytes.hex(), False
    return pov_bytes[:_MAX_INLINE_POV_BYTES].hex(), True


def _pov_byte_array(pov_bytes: bytes) -> tuple[str, bool]:
    """Return (comma-separated byte list, truncated_flag)."""
    if len(pov_bytes) <= _MAX_INLINE_POV_BYTES:
        return ", ".join(f"0x{b:02x}" for b in pov_bytes), False
    return ", ".join(f"0x{b:02x}" for b in pov_bytes[:_MAX_INLINE_POV_BYTES]), True


def _generate_python(
    spec: CrashRegressionSpec,
    safe_id: str,
    safe_func: str,
    pov_hex: str,
    truncated: bool,
    sha256: str,
) -> str:
    cwe_line = f"  CWE: {spec.cwe_id}\n" if spec.cwe_id else ""
    notes_line = f"  Notes: {spec.notes}\n" if spec.notes else ""
    trunc_comment = (
        "  # NOTE: payload truncated to 16 KiB for inline embedding.\n"
        if truncated
        else ""
    )
    return f'''"""Regression test for crash {spec.crash_id}.

  Error kind: {spec.error_kind}
  Target function: {spec.target_func}
  Module: {spec.module_or_header}
{cwe_line}{notes_line}  PoV SHA-256: {sha256}
{trunc_comment}"""

from __future__ import annotations

import {spec.module_or_header} as _mod

POV_BYTES = bytes.fromhex("{pov_hex}")


def test_regression_{safe_id}() -> None:
    """Replay the PoV that triggered crash {spec.crash_id} ({spec.error_kind})."""
    _mod.{safe_func}(POV_BYTES)
'''


def _generate_c(
    spec: CrashRegressionSpec,
    safe_id: str,
    byte_array: str,
    truncated: bool,
    sha256: str,
) -> str:
    trunc_comment = (
        "/* NOTE: payload truncated to 16 KiB for inline embedding. */\n"
        if truncated
        else ""
    )
    include_line = (
        f'#include "{spec.module_or_header}"\n'
        if spec.module_or_header.endswith((".h", ".hpp", ".hh"))
        else ""
    )
    if len(spec.pov_bytes) == 0:
        pov_decl = "static const uint8_t kPov[1] = {0};\nstatic const size_t kPovSize = 0;"
    else:
        pov_decl = f"static const uint8_t kPov[] = {{{byte_array}}};\nstatic const size_t kPovSize = sizeof(kPov);"
    return f'''/* Regression test for crash {spec.crash_id}.
 * Error kind: {spec.error_kind}
 * Target function: {spec.target_func}
 * Header: {spec.module_or_header}
 * PoV SHA-256: {sha256}
 * {trunc_comment}
 * Build & run: clang -fsanitize=address -o regression_{safe_id} regression_{safe_id}.c -l<target_lib>
 */
#include <stdint.h>
#include <stddef.h>
{include_line}
{pov_decl}

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int main(void) {{
    return LLVMFuzzerTestOneInput(kPov, kPovSize);
}}
'''


def _generate_rust(
    spec: CrashRegressionSpec,
    safe_id: str,
    safe_func: str,
    byte_array: str,
    truncated: bool,
    sha256: str,
) -> str:
    trunc_comment = (
        "// NOTE: payload truncated to 16 KiB for inline embedding.\n"
        if truncated
        else ""
    )
    return f'''//! Regression test for crash {spec.crash_id}.
//! Error kind: {spec.error_kind}
//! Target function: {spec.target_func}
//! Crate: {spec.module_or_header}
//! PoV SHA-256: {sha256}
//! {trunc_comment}

use {spec.module_or_header}::{safe_func};

const POV: &[u8] = &[{byte_array}];

#[test]
fn regression_{safe_id}() {{
    // Replay the PoV that triggered crash {spec.crash_id} ({spec.error_kind}).
    {safe_func}(POV);
}}
'''


def _generate_go(
    spec: CrashRegressionSpec,
    safe_id: str,
    safe_func: str,
    byte_array: str,
    truncated: bool,
    sha256: str,
) -> str:
    trunc_comment = (
        "// NOTE: payload truncated to 16 KiB for inline embedding.\n"
        if truncated
        else ""
    )
    return f'''// Regression test for crash {spec.crash_id}.
// Error kind: {spec.error_kind}
// Target function: {spec.target_func}
// Package: {spec.module_or_header}
// PoV SHA-256: {sha256}
// {trunc_comment}

package {spec.module_or_header}

import "testing"

var pov = []byte{{{byte_array}}}

func TestRegression_{safe_id}(t *testing.T) {{
    // Replay the PoV that triggered crash {spec.crash_id} ({spec.error_kind}).
    {safe_func}(pov)
}}
'''


def _generate_javascript(
    spec: CrashRegressionSpec,
    safe_id: str,
    safe_func: str,
    pov_hex: str,
    truncated: bool,
    sha256: str,
) -> str:
    trunc_comment = (
        "// NOTE: payload truncated to 16 KiB for inline embedding.\n"
        if truncated
        else ""
    )
    return f'''// Regression test for crash {spec.crash_id}.
// Error kind: {spec.error_kind}
// Target function: {spec.target_func}
// Module: {spec.module_or_header}
// PoV SHA-256: {sha256}
// {trunc_comment}

import test from "node:test";
import {{ {safe_func} }} from "{spec.module_or_header}";

const POV = Buffer.from("{pov_hex}", "hex");

test("regression_{safe_id}", () => {{
    // Replay the PoV that triggered crash {spec.crash_id} ({spec.error_kind}).
    {safe_func}(POV);
}});
'''


def synthesize_regression_test(spec: CrashRegressionSpec) -> SynthesizedRegressionTest:
    """Generate a permanent regression test from a crash specification."""
    safe_id = _sanitize_identifier(spec.crash_id)
    safe_func = _sanitize_identifier(spec.target_func)
    sha256 = hashlib.sha256(spec.pov_bytes).hexdigest()
    filename = _safe_filename(spec.crash_id, spec.language)

    if spec.language == "python":
        pov_hex, truncated = _pov_hex_literal(spec.pov_bytes)
        code = _generate_python(spec, safe_id, safe_func, pov_hex, truncated, sha256)
        run_hint = f"pytest {filename}"
    elif spec.language in ("c", "cpp"):
        byte_array, truncated = _pov_byte_array(spec.pov_bytes)
        code = _generate_c(spec, safe_id, byte_array, truncated, sha256)
        run_hint = (
            f"clang -fsanitize=address -o regression_{safe_id} {filename} "
            f"-l<target_lib> && ./regression_{safe_id}"
        )
    elif spec.language == "rust":
        byte_array, truncated = _pov_byte_array(spec.pov_bytes)
        code = _generate_rust(spec, safe_id, safe_func, byte_array, truncated, sha256)
        run_hint = f"cargo test -- {safe_id}"
    elif spec.language == "go":
        byte_array, truncated = _pov_byte_array(spec.pov_bytes)
        code = _generate_go(spec, safe_id, safe_func, byte_array, truncated, sha256)
        run_hint = f"go test -run TestRegression_{safe_id} ./{spec.module_or_header}"
    elif spec.language == "javascript":
        pov_hex, truncated = _pov_hex_literal(spec.pov_bytes)
        code = _generate_javascript(spec, safe_id, safe_func, pov_hex, truncated, sha256)
        run_hint = f"node --test {filename}"
    else:
        raise ValueError(f"Unsupported language: {spec.language!r}")

    return SynthesizedRegressionTest(
        crash_id=spec.crash_id,
        language=spec.language,
        filename=filename,
        code=code,
        pov_sha256=sha256,
        pov_size=len(spec.pov_bytes),
        run_hint=run_hint,
    )


def write_regression_test(artifact: SynthesizedRegressionTest, out_dir: Path) -> Path:
    """Safely write the synthesized test file into *out_dir*."""
    out_dir = out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / artifact.filename
    if not target.is_relative_to(out_dir):
        raise ValueError(f"Unsafe write path: {target} is not inside {out_dir}")
    target.write_text(artifact.code, encoding="utf-8")
    return target
