"""Deterministic emitter for Atheris fuzz harnesses from validated specs.

This module turns an :class:`AtherisHarnessSpec` into a clean, runnable
Python harness source string (and optionally a seed/dictionary bundle on
disk). Emission is fully deterministic: identical specs always produce
byte-identical output.
"""

from __future__ import annotations

import ast
import re
import textwrap
from pathlib import Path

from fuzzer_llm.intermediate_representation.harness_ast_validator import (
    validate_harness_spec,
)
from fuzzer_llm.intermediate_representation.harness_spec import AtherisHarnessSpec
from fuzzer_llm.target_ingestion.target_discovery import TargetCandidate

_UNSAFE_STEM_CHARS = re.compile(r"[^A-Za-z0-9_-]")
_FDP_ASSIGNMENT = re.compile(r"\bfdp\s*=")


class HarnessEmissionError(ValueError):
    """Raised when a spec fails validation or the emitted source fails to parse."""


def _sanitize_stem(raw: str) -> str:
    """Return a filesystem-safe seed filename stem (no path traversal)."""
    cleaned = _UNSAFE_STEM_CHARS.sub("_", raw)
    cleaned = cleaned.strip("._")
    return cleaned or "seed"


def _indent_block(body: str, indent: str) -> list[str]:
    """Indent each non-empty line of ``body`` by ``indent``; keep blanks blank."""
    indented: list[str] = []
    for line in body.splitlines():
        indented.append(f"{indent}{line}" if line.strip() else "")
    return indented


def _format_validation_failure(validation: object) -> str:
    details: list[str] = []
    issues = getattr(validation, "issues", ()) or ()
    for issue in issues:
        code = getattr(issue, "code", None)
        message = getattr(issue, "message", None)
        if code and message:
            details.append(f"{code}: {message}")
        elif code or message:
            details.append(str(code or message))
        else:
            details.append(str(issue))
    if not details:
        details.append("unknown validation failure")
    return "Harness spec validation failed: " + "; ".join(details)


def emit_harness_source(spec: AtherisHarnessSpec, candidate: TargetCandidate) -> str:
    """Validate ``spec`` and emit a deterministic Atheris harness source string.

    Raises:
        HarnessEmissionError: if validation fails or the emitted source does
            not parse as valid Python.
    """
    validation = validate_harness_spec(spec)
    if not validation.is_valid:
        raise HarnessEmissionError(_format_validation_failure(validation))

    if spec.class_name:
        import_symbol = spec.class_name
    else:
        import_symbol = spec.target_callable.split(".")[0]

    invariant_text = ", ".join(spec.invariants) if spec.invariants else "none"
    lines: list[str] = [
        '"""',
        f"Atheris harness for target {spec.target_id}.",
        "",
        f"Strategy: {spec.strategy}",
        f"Invariants: {invariant_text}",
        ("Recommended libFuzzer flags: -max_len="
         f"{spec.max_len} -timeout=10 -artifact_prefix=crashes/"),
        '"""',
        "",
        "import os",
        "",
        'os.environ.setdefault("PYTHONHASHSEED", "0")',
        "",
        "import sys",
        "import atheris",
    ]
    if spec.strategy == "async_coroutine":
        lines.append("import asyncio")
    for extra in spec.extra_imports:
        stripped = extra.strip()
        if stripped:
            lines.append(stripped)

    lines.append("")
    lines.append("with atheris.instrument_imports():")
    lines.append(f"    from {spec.target_import_module} import {import_symbol}")
    lines.append("")

    if spec.strategy == "async_coroutine":
        # Persistent loop on purpose: asyncio.run() would close the loop and
        # break repeated coroutine execution across fuzz iterations.
        lines.append("_LOOP = asyncio.new_event_loop()")
        lines.append("")

    helper = textwrap.dedent(spec.helper_code).strip()
    if helper:
        lines.append(helper)
        lines.append("")

    lines.append("def TestOneInput(data: bytes) -> None:")
    body = textwrap.dedent(spec.test_one_input_body or "").strip("\n")
    body_lines = body.splitlines() or ["pass"]
    if not any(_FDP_ASSIGNMENT.match(line.strip()) or _FDP_ASSIGNMENT.search(line)
               for line in body_lines):
        body_lines.insert(0, "fdp = atheris.FuzzedDataProvider(data)")

    if spec.expected_exceptions:
        lines.append("    try:")
        lines.extend(_indent_block("\n".join(body_lines), "        "))
        exceptions = ", ".join(spec.expected_exceptions)
        lines.append(f"    except ({exceptions}):")
        lines.append("        return")
    else:
        lines.extend(_indent_block("\n".join(body_lines), "    "))

    lines.append("")
    lines.append('if __name__ == "__main__":')
    if spec.strategy == "custom_mutator":
        lines.append(
            "    atheris.Setup(sys.argv, TestOneInput, custom_mutator=CustomMutator,"
            " enable_python_coverage=True)"
        )
    else:
        lines.append("    atheris.Setup(sys.argv, TestOneInput, enable_python_coverage=True)")
    lines.append("    atheris.Fuzz()")

    emitted = "\n".join(lines) + "\n"
    try:
        ast.parse(emitted)
    except SyntaxError as exc:
        raise HarnessEmissionError(
            f"Emitted harness for target {spec.target_id} failed to parse: {exc}"
        ) from exc
    return emitted


def write_harness_bundle(
    spec: AtherisHarnessSpec,
    candidate: TargetCandidate,
    harness_dir: Path,
) -> dict[str, Path]:
    """Emit the harness and write seeds/dictionary under ``harness_dir``.

    Returns a mapping with ``harness`` always present, ``seeds_dir`` when the
    spec carries seed inputs, and ``dict_path`` when the spec carries dict
    tokens.
    """
    source = emit_harness_source(spec, candidate)
    harness_dir.mkdir(parents=True, exist_ok=True)

    harness_path = harness_dir / "atheris_harness.py"
    harness_path.write_text(source, encoding="utf-8")

    result: dict[str, Path] = {"harness": harness_path}

    if spec.seed_inputs:
        seeds_dir = harness_dir / "seeds"
        seeds_dir.mkdir(parents=True, exist_ok=True)
        for index, seed in enumerate(spec.seed_inputs):
            raw_stem = getattr(seed, "name", None) or f"seed_{index:04d}"
            stem = _sanitize_stem(str(raw_stem))
            if seed.content_hex:
                payload = bytes.fromhex(seed.content_hex)
            else:
                payload = (seed.content_utf8 or "").encode("utf-8")
            (seeds_dir / f"{stem}.bin").write_bytes(payload)
        result["seeds_dir"] = seeds_dir

    if spec.dict_tokens:
        dict_path = harness_dir / "fuzz.dict"
        entries = []
        for token in spec.dict_tokens:
            out: list[str] = []
            for ch in token:
                code = ord(ch)
                if ch == "\\":
                    out.append("\\\\")
                elif ch == '"':
                    out.append('\\"')
                elif code > 255:
                    out.extend(f"\\x{b:02X}" for b in ch.encode("utf-8"))
                elif code < 32 or code >= 127:
                    out.append(f"\\x{code:02X}")
                else:
                    out.append(ch)
            entries.append('"' + "".join(out) + '"')
        dict_path.write_text("\n".join(entries) + "\n", encoding="utf-8")
        result["dict_path"] = dict_path

    return result