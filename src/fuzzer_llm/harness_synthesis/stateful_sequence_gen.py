"""Stateful API / Protocol Sequence Fuzz Driver Synthesizer (Wave Q M614)."""

from __future__ import annotations

from dataclasses import dataclass, field

_MAX_GEN_STEPS = 128
_MIN_GEN_STEPS = 1
_MAX_OPS = 64
_IDENT_LIMIT = 64

_ARG_KINDS = ("bytes", "u32", "str", "none")


@dataclass(frozen=True)
class ApiOpSpec:
    """Specification of a single callable API operation."""

    name: str
    args_kind: str = "bytes"


@dataclass(frozen=True)
class StatefulDriverSpec:
    """High-level description of the stateful driver to synthesize."""

    language: str
    init_fn: str
    cleanup_fn: str
    ops: tuple[ApiOpSpec, ...] = field(default_factory=tuple)
    max_steps: int = 32
    header_or_import: str = ""

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-friendly representation of this spec."""

        return {
            "language": self.language,
            "init_fn": self.init_fn,
            "cleanup_fn": self.cleanup_fn,
            "ops": [{"name": op.name, "args_kind": op.args_kind} for op in self.ops],
            "max_steps": self.max_steps,
            "header_or_import": self.header_or_import,
        }


def _safe_ident(name: str, fallback: str) -> str:
    """Return a syntactically safe identifier for use in generated code."""

    cleaned = "".join(ch for ch in str(name) if ch.isalnum() or ch in "_.:")[:_IDENT_LIMIT]
    if not cleaned:
        return fallback
    if not (cleaned[0].isalpha() or cleaned[0] == "_"):
        cleaned = "_" + cleaned
    return cleaned[:_IDENT_LIMIT]


def _clamp_int(value: object, low: int, high: int) -> int:
    """Clamp ``value`` into the inclusive range ``[low, high]``."""

    try:
        number = int(value)
    except (TypeError, ValueError):
        return low
    return max(low, min(high, number))


def _args_kind(op: ApiOpSpec) -> str:
    """Normalize an operation's ``args_kind`` to a known value."""

    kind = getattr(op, "args_kind", "bytes")
    return kind if kind in _ARG_KINDS else "none"


def _sanitize_preamble(text: str) -> list[str]:
    """Return sanitized preamble lines (hardened: only identifiers survive)."""

    lines: list[str] = []
    for raw in str(text).split("\n"):
        stripped = raw.strip()
        if not stripped:
            continue
        kept = "".join(ch for ch in stripped if ch.isalnum() or ch in " ._#/:*+-")
        kept = kept.strip()
        if kept:
            lines.append(kept[:_IDENT_LIMIT * 4])
    return lines


def _normalize(spec: StatefulDriverSpec) -> tuple[list[str], list[ApiOpSpec], int, str, str]:
    """Return (safe op names, ops, clamped max_steps, safe init, safe cleanup)."""

    ops = list(spec.ops)[:_MAX_OPS]
    if not ops:
        ops = [ApiOpSpec("noop", "none")]
    names = [_safe_ident(op.name, "op") for op in ops]
    max_steps = _clamp_int(spec.max_steps, _MIN_GEN_STEPS, _MAX_GEN_STEPS)
    init = _safe_ident(spec.init_fn, "ctx_init")
    cleanup = _safe_ident(spec.cleanup_fn, "ctx_cleanup")
    return names, ops, max_steps, init, cleanup


def _emit_c_cpp(spec: StatefulDriverSpec, is_cpp: bool) -> str:
    names, ops, max_steps, init, cleanup = _normalize(spec)
    n = len(names)
    lines: list[str] = _sanitize_preamble(spec.header_or_import)
    lines.append("#include <stdint.h>")
    lines.append("#include <stddef.h>")
    if is_cpp:
        lines.append("extern \"C\" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);")
    lines.append("")
    lines.append("/* Auto-generated stateful fuzz driver. */")
    lines.append("int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {")
    lines.append(f"    void *ctx = {init}();")
    lines.append("    size_t pos = 0;")
    lines.append(f"    for (size_t step = 0; step < {max_steps}u; ++step) {{")
    lines.append("        if (pos >= size) { break; }")
    lines.append("        uint8_t op = data[pos++];")
    lines.append(f"        switch (op % {n}u) {{")
    for idx, (name, op) in enumerate(zip(names, ops, strict=False)):
        lines.append(f"        case {idx}u:")
        kind = _args_kind(op)
        if kind == "none":
            lines.append(f"            {name}(ctx);")
        elif kind == "u32":
            lines.append("            if (pos + 4 > size) { break; }")
            lines.append("            uint32_t val = (uint32_t)data[pos] | ((uint32_t)data[pos + 1] << 8)"
                         " | ((uint32_t)data[pos + 2] << 16) | ((uint32_t)data[pos + 3] << 24);")
            lines.append("            pos += 4;")
            lines.append(f"            {name}(ctx, val);")
        else:
            lines.append("            uint32_t len = data[pos] % 64;")
            lines.append("            pos += 1;")
            lines.append("            if (pos + len > size) { len = (size > pos) ? (uint32_t)(size - pos) : 0u; }")
            lines.append(f"            {name}(ctx, data + pos, (size_t)len);")
            lines.append("            pos += len;")
        lines.append("            break;")
    lines.append("        default: break;")
    lines.append("        }")
    lines.append("    }")
    lines.append(f"    {cleanup}(ctx);")
    lines.append("    return 0;")
    lines.append("}")
    return "\n".join(lines) + "\n"


def _emit_rust(spec: StatefulDriverSpec) -> str:
    names, ops, max_steps, init, cleanup = _normalize(spec)
    n = len(names)
    lines: list[str] = [f"// {line}" for line in _sanitize_preamble(spec.header_or_import)]
    lines.append("// Auto-generated stateful fuzz driver.")
    lines.append("use libfuzzer_sys::fuzz_target;")
    lines.append("")
    lines.append("fuzz_target!(|data: &[u8]| {")
    lines.append(f"    let ctx = {init}();")
    lines.append("    let mut pos = 0usize;")
    lines.append(f"    for _step in 0..{max_steps}usize {{")
    lines.append("        if pos >= data.len() { break; }")
    lines.append("        let op = data[pos];")
    lines.append("        pos += 1;")
    lines.append(f"        match op % {n} {{")
    for idx, (name, op) in enumerate(zip(names, ops, strict=False)):
        kind = _args_kind(op)
        lines.append(f"            {idx} => {{")
        if kind == "none":
            lines.append(f"                {name}(ctx);")
        elif kind == "u32":
            lines.append("                if pos + 4 > data.len() { break; }")
            lines.append("                let val = (data[pos] as u32) | ((data[pos + 1] as u32) << 8)"
                         " | ((data[pos + 2] as u32) << 16) | ((data[pos + 3] as u32) << 24);")
            lines.append("                pos += 4;")
            lines.append(f"                {name}(ctx, val);")
        else:
            lines.append("                let len = (data[pos] as usize) % 64;")
            lines.append("                pos += 1;")
            lines.append("                let end = (pos + len).min(data.len());")
            lines.append(f"                {name}(ctx, &data[pos..end]);")
            lines.append("                pos = end;")
        lines.append("            }")
    lines.append("            _ => {}")
    lines.append("        }")
    lines.append("    }")
    lines.append(f"    {cleanup}(ctx);")
    lines.append("});")
    return "\n".join(lines) + "\n"


def _emit_python(spec: StatefulDriverSpec) -> str:
    names, ops, max_steps, init, cleanup = _normalize(spec)
    n = len(names)
    lines: list[str] = _sanitize_preamble(spec.header_or_import)
    lines.append("import atheris")
    lines.append("from atheris import FuzzedDataProvider")
    lines.append("")
    lines.append("def TestOneInput(data: bytes) -> None:")
    lines.append("    provider = FuzzedDataProvider(data)")
    lines.append(f"    ctx = {init}()")
    lines.append("    try:")
    lines.append(f"        for _ in range({max_steps}):")
    lines.append("            if provider.remaining_bytes() < 1:")
    lines.append("                break")
    lines.append(f"            op = provider.ConsumeIntInRange(0, {n - 1})")
    for idx, (name, op_spec) in enumerate(zip(names, ops, strict=False)):
        kind = _args_kind(op_spec)
        kw = "if" if idx == 0 else "elif"
        lines.append(f"            {kw} op == {idx}:")
        if kind == "none":
            lines.append(f"                {name}(ctx)")
        elif kind == "u32":
            lines.append("                if provider.remaining_bytes() < 4:")
            lines.append("                    break")
            lines.append("                val = provider.ConsumeIntInRange(0, 2**32 - 1)")
            lines.append(f"                {name}(ctx, val)")
        else:
            lines.append("                buf = provider.ConsumeBytes(provider.ConsumeIntInRange(0, 63))")
            if kind == "str":
                lines.append("                buf = buf.decode(\"utf-8\", \"replace\")")
            lines.append(f"                {name}(ctx, buf)")
    lines.append("    finally:")
    lines.append(f"        {cleanup}(ctx)")
    lines.append("")
    lines.append("if __name__ == \"__main__\":")
    lines.append("    atheris.Setup([], TestOneInput)")
    lines.append("    atheris.Fuzz()")
    return "\n".join(lines) + "\n"


def synthesize_stateful_driver(spec: StatefulDriverSpec) -> str:
    """Synthesize a stateful fuzz driver for the target ``spec`` language."""

    try:
        lang = str(getattr(spec, "language", "c")).lower()
    except Exception:
        lang = "c"
    try:
        if lang == "cpp":
            return _emit_c_cpp(spec, is_cpp=True)
        if lang == "rust":
            return _emit_rust(spec)
        if lang in ("python", "py"):
            return _emit_python(spec)
        return _emit_c_cpp(spec, is_cpp=False)
    except Exception:
        return "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) { return 0; }\n"