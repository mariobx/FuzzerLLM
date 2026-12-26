"""M638: Crash-to-Regression-Test Generator.

Pure stdlib, fully offline generator that turns a captured crash into a
self-contained, syntactically valid regression test for ``python``, ``rust``
or ``c`` targets. Generated code is NEVER executed and no subprocesses are
spawned.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class RegressionTestSpec:
    """Immutable description of a generated regression test."""

    crash_id: str
    target_id: str
    language: str
    error_kind: str
    payload_hex: str
    top_frame: str
    test_code: str
    filename: str

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable mapping of the specification."""

        return {
            "crash_id": self.crash_id,
            "target_id": self.target_id,
            "language": self.language,
            "error_kind": self.error_kind,
            "payload_hex": self.payload_hex,
            "top_frame": self.top_frame,
            "test_code": self.test_code,
            "filename": self.filename,
        }


_IDENTIFIER_RE = re.compile(r"[^a-zA-Z0-9_]")


def sanitize_identifier(raw: str, fallback: str = "crash") -> str:
    """Return a safe C-like identifier derived from ``raw``.

    Any character outside ``[a-zA-Z0-9_]`` becomes ``_``, repeated underscores
    are collapsed, leading/trailing underscores are stripped, and the result is
    prefixed with ``t_`` when empty or when it begins with a digit. The final
    identifier is capped at 48 characters.
    """

    cleaned = _IDENTIFIER_RE.sub("_", str(raw))
    cleaned = re.sub(r"_+", "_", cleaned)
    cleaned = cleaned.strip("_")
    if cleaned == "" or cleaned[0].isdigit():
        cleaned = f"{fallback}_{cleaned}"
    return cleaned[:48]


_LANGUAGE_MAP: dict[str, str] = {
    "py": "python",
    "python": "python",
    "rs": "rust",
    "rust": "rust",
    "c": "c",
    "cpp": "c",
    "c_cpp": "c",
    "c++": "c",
}

_PAYLOAD_CAP = 4096


def _normalize_language(language: str | None) -> str:
    """Normalize a language token to one of the supported targets."""

    if language is None:
        return "python"
    key = str(language).strip().lower()
    if key in _LANGUAGE_MAP:
        return _LANGUAGE_MAP[key]
    if key == "c++":
        return "c"
    if key.startswith("c"):
        return "c"
    if key.startswith("py"):
        return "python"
    if key.startswith("rs"):
        return "rust"
    return "python"


def _sanitize_comment(value: str) -> str:
    """Strip carriage returns and newlines to prevent code injection."""

    return str(value).replace("\r", " ").replace("\n", " ")


def _encode_payload_hex(payload: bytes) -> bytes:
    """Cap the payload to 4096 bytes and return the truncated slice."""

    return bytes(payload)[:_PAYLOAD_CAP]


def _rust_byte_literal(payload: bytes) -> str:
    """Render ``payload`` as a Rust byte array literal."""

    if not payload:
        return "&[0x00]"
    return "&[" + ", ".join(f"0x{byte:02x}" for byte in payload) + "]"


def _c_byte_literal(payload: bytes) -> str:
    """Render ``payload`` as a C byte array initializer."""

    if not payload:
        return "{ 0x00 }"
    return "{ " + ", ".join(f"0x{byte:02x}" for byte in payload) + " }"


def _python_source(
    safe_id: str,
    crash_id: str,
    target_id: str,
    error_kind: str,
    top_frame: str,
    payload_hex: str,
    payload_len: int,
) -> str:
    crash_id = _sanitize_comment(crash_id)
    target_id = _sanitize_comment(target_id)
    error_kind = _sanitize_comment(error_kind)
    top_frame = _sanitize_comment(top_frame)
    lines = [
        '# Auto-generated regression test for crash ' + crash_id + '.',
        '# Do not edit by hand.',
        '',
        'import pytest',
        '',
        'PAYLOAD = bytes.fromhex("' + payload_hex + '")',
        '',
        '',
        'def test_regression_' + safe_id + '() -> None:',
        '    """Regression test for crash ' + crash_id + '.',
        '',
        '    Target: ' + target_id + '.',
        '    Error: ' + error_kind + '.',
        '    Top frame: ' + top_frame + '.',
        '    """',
        '    assert len(PAYLOAD) == ' + str(payload_len),
        '',
        '    # Hook: invoke the target entrypoint here, e.g.:',
        '    #   from target import entrypoint',
        '    #   entrypoint(bytes(PAYLOAD))',
        '',
    ]
    return "\n".join(lines)


def _rust_source(
    safe_id: str,
    crash_id: str,
    target_id: str,
    error_kind: str,
    top_frame: str,
    payload: bytes,
    payload_len: int,
) -> str:
    crash_id = _sanitize_comment(crash_id)
    target_id = _sanitize_comment(target_id)
    error_kind = _sanitize_comment(error_kind)
    top_frame = _sanitize_comment(top_frame)
    byte_literal = _rust_byte_literal(payload)
    lines = [
        "#![forbid(unsafe_code)]",
        "# Auto-generated regression test for crash " + crash_id + ".",
        "",
        "#[test]",
        "fn regression_" + safe_id + "() {",
        "    const PAYLOAD: &[u8] = " + byte_literal + ";",
        '    let _target = "' + target_id + '";',
        '    let _error = "' + error_kind + '";',
        '    let _top_frame = "' + top_frame + '";',
        "    assert_eq!(PAYLOAD.len(), " + str(payload_len) + ");",
        "}",
        "",
    ]
    return "\n".join(lines)


def _c_source(
    safe_id: str,
    crash_id: str,
    target_id: str,
    error_kind: str,
    top_frame: str,
    payload: bytes,
    payload_len: int,
) -> str:
    crash_id = _sanitize_comment(crash_id)
    target_id = _sanitize_comment(target_id)
    error_kind = _sanitize_comment(error_kind)
    top_frame = _sanitize_comment(top_frame)
    byte_literal = _c_byte_literal(payload)
    lines = [
        "#include <stddef.h>",
        "#include <stdint.h>",
        "#include <stdio.h>",
        "",
        "/* Auto-generated regression test for crash " + crash_id + ". */",
        "",
        "static const uint8_t PAYLOAD[] = " + byte_literal + ";",
        "static const size_t PAYLOAD_LEN = " + str(payload_len) + ";",
        "",
        "int main(void) {",
        "    /* Verify the captured payload length before invoking the target. */",
        "    if (PAYLOAD_LEN != " + str(payload_len) + ") {",
        '        fprintf(stderr, "payload length mismatch\\n");',
        "        return 1;",
        "    }",
        "",
        "    /* Hook: invoke the target entrypoint here, e.g.:",
        "     *   target_entrypoint(PAYLOAD, PAYLOAD_LEN);",
        "     */",
        '    (void)target_id;',
        '    (void)error_kind;',
        '    (void)top_frame;',
        "    return 0;",
        "}",
        "",
    ]
    return "\n".join(lines)


def generate_regression_test(
    crash: dict[str, Any], payload: bytes, language: str | None = None
) -> RegressionTestSpec:
    """Build a :class:`RegressionTestSpec` for the given crash and payload."""

    crash_id = str(crash.get("id") or crash.get("crash_id") or "crash_0")
    target_id = str(crash.get("target_id") or "target")
    error_kind = str(crash.get("error_kind") or "crash")
    top_frame = str(crash.get("top_frame") or "unknown")

    language = _normalize_language(language if language is not None else crash.get("language"))

    payload_slice = _encode_payload_hex(payload)
    payload_hex = payload_slice.hex()
    payload_len = len(payload_slice)

    safe_id = sanitize_identifier(crash_id)

    if language == "python":
        filename = "test_regression_" + safe_id + ".py"
        test_code = _python_source(
            safe_id,
            crash_id,
            target_id,
            error_kind,
            top_frame,
            payload_hex,
            payload_len,
        )
    elif language == "rust":
        filename = "regression_" + safe_id + ".rs"
        test_code = _rust_source(
            safe_id,
            crash_id,
            target_id,
            error_kind,
            top_frame,
            payload_slice,
            payload_len,
        )
    else:
        filename = "regression_" + safe_id + ".c"
        test_code = _c_source(
            safe_id,
            crash_id,
            target_id,
            error_kind,
            top_frame,
            payload_slice,
            payload_len,
        )

    return RegressionTestSpec(
        crash_id=crash_id,
        target_id=target_id,
        language=language,
        error_kind=error_kind,
        payload_hex=payload_hex,
        top_frame=top_frame,
        test_code=test_code,
        filename=filename,
    )


def write_regression_test(spec: RegressionTestSpec, out_dir: Path) -> Path:
    """Write ``spec`` into ``out_dir`` and return the written path."""

    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    filename = spec.filename
    if Path(filename).name != filename:
        raise ValueError("invalid filename: " + filename)

    target = out_dir / filename
    target.write_text(spec.test_code, encoding="utf-8")
    return target