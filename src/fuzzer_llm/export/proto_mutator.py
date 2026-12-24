from __future__ import annotations

import hashlib
import re
from typing import Any

from fuzzer_llm.ir.harness_spec import HarnessSpec

__all__ = ["render_lpm_harness_stub", "render_proto_schema"]

_MAX_TERMINALS = 32


def _sanitize_terminal(name: str) -> str:
    """Return an upper-case enum-safe identifier for a grammar terminal."""
    raw = str(name)
    cleaned = re.sub(r"[^0-9A-Za-z_]", "_", raw).strip("_")
    if not cleaned:
        digest = hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:6].upper()
        return f"TOKEN_SYM_{digest}"
    if not cleaned[0].isalpha() and cleaned[0] != "_":
        cleaned = "T_" + cleaned
    upper = cleaned.upper()
    if upper == "TOKEN_UNKNOWN":
        digest = hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:6].upper()
        return f"TOKEN_LIT_{digest}"
    return upper


def render_proto_schema(spec: HarnessSpec, grammar: Any = None) -> str:
    """Render a minimal but valid proto2 schema for the fuzz target.

    Always includes a payload/tokens/flags message. When a grammar exposes
    terminals, they are sanitized into an enum and wired in via a repeated
    field.
    """
    target_id = getattr(spec, "target_id", "unknown") or "unknown"
    strategy = getattr(spec, "strategy", "unknown") or "unknown"

    lines = [
        'syntax = "proto2";',
        "",
        "package fuzzer_llm;",
        "",
        f"// Target: {target_id} (strategy: {strategy})",
        "message FuzzInput {",
        "  optional bytes payload = 1;",
        "  repeated string tokens = 2;",
        "  optional uint32 flags = 3;",
    ]

    if grammar is not None and getattr(grammar, "terminals", None):
        seen: set[str] = {"TOKEN_UNKNOWN"}
        ordered: list[str] = []
        for raw in grammar.terminals:
            token = _sanitize_terminal(raw)
            if token in seen:
                continue
            if len(ordered) >= _MAX_TERMINALS:
                break
            seen.add(token)
            ordered.append(token)

        if ordered:
            lines.append("")
            lines.append("enum GrammarToken {")
            lines.append("  TOKEN_UNKNOWN = 0;")
            for idx, token in enumerate(ordered, start=1):
                lines.append(f"  {token} = {idx};")
            lines.append("}")
            lines.append("")
            lines.append("  repeated GrammarToken grammar_tokens = 4;")

    lines.append("}")
    lines.append("")
    return "\n".join(lines)


def render_lpm_harness_stub(spec: HarnessSpec) -> str:
    """Render a non-executing C++ libFuzzer harness stub for the target."""
    target_callable = getattr(spec, "target_callable", "") or "<target>"
    return "\n".join(
        [
            "// Auto-generated libFuzzer harness stub (non-executing scaffold).",
            '#include "src/libfuzzer/libfuzzer_macro.h"',
            "",
            "DEFINE_PROTO_FUZZER(const fuzzer_llm::FuzzInput& input) {",
            f"  // TODO: invoke target_callable({target_callable}) with:",
            "  //   input.payload()",
            "  //   input.tokens()",
            "  //   input.flags()",
            "}",
            "",
        ]
    )
