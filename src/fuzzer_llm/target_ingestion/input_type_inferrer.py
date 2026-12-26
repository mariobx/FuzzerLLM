"""M678: Multi-Language Function Parameter and Fuzzer Input-Adapter Inferrer."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

_MAX_SOURCE_BYTES = 65536
_MAX_RECOMMENDATIONS = 200

_EXT_LANG_MAP: dict[str, str] = {
    ".py": "python",
    ".rs": "rust",
    ".c": "c_cpp",
    ".cpp": "c_cpp",
    ".cc": "c_cpp",
    ".cxx": "c_cpp",
    ".h": "c_cpp",
    ".hpp": "c_cpp",
    ".go": "go",
    ".ts": "typescript",
    ".tsx": "typescript",
}

_FUNC_PREFIXES: dict[str, tuple[str, ...]] = {
    "python": ("def ",),
    "rust": ("fn ",),
    "go": ("func ",),
    "typescript": ("function ",),
}

_C_KEYWORDS = frozenset({
    "if", "for", "while", "switch", "return", "else", "do", "sizeof",
})


@dataclass(frozen=True)
class InputAdapterRecommendation:
    """A single recommendation for how to feed fuzzed data into a function."""

    function_name: str
    language: str
    raw_params: str
    adapter_kind: str
    harness_snippet_hint: str
    confidence: float

    def to_dict(self) -> dict[str, object]:
        """Serialize to a plain dictionary."""
        return {
            "function_name": self.function_name,
            "language": self.language,
            "raw_params": self.raw_params,
            "adapter_kind": self.adapter_kind,
            "harness_snippet_hint": self.harness_snippet_hint,
            "confidence": self.confidence,
        }


@dataclass(frozen=True)
class InputAdapterReport:
    """Aggregated report of input-adapter recommendations for one source."""

    language: str
    functions_analyzed: int
    recommendations: tuple[InputAdapterRecommendation, ...]

    def to_dict(self) -> dict[str, object]:
        """Serialize to a plain dictionary."""
        return {
            "language": self.language,
            "functions_analyzed": self.functions_analyzed,
            "recommendations": [r.to_dict() for r in self.recommendations],
        }


def _detect_language(
    file_path: str, source: str, explicit: str
) -> str:
    """Detect the programming language from extension or syntax cues."""
    if explicit != "auto":
        return explicit
    suffix = ""
    dot_idx = file_path.rfind(".")
    if dot_idx >= 0:
        suffix = file_path[dot_idx:].lower()
    ext_lang = _EXT_LANG_MAP.get(suffix, "")
    if ext_lang:
        return ext_lang
    for line in source.split("\n"):
        stripped = line.lstrip()
        if stripped.startswith("def "):
            return "python"
        if stripped.startswith("fn "):
            return "rust"
        if stripped.startswith("func "):
            return "go"
        if stripped.startswith("function ") or stripped.startswith(
            "export function "
        ):
            return "typescript"
    return "c_cpp"


def _extract_func_name(line: str, language: str) -> str | None:
    """Extract the function name from a declaration line (linear scan)."""
    for prefix in _FUNC_PREFIXES.get(language, ()):
        idx = line.find(prefix)
        if idx < 0:
            continue
        rest = line[idx + len(prefix):]
        paren_pos = rest.find("(")
        if paren_pos <= 0:
            continue
        return rest[:paren_pos].strip()
    # C/C++ heuristic: look for 'name(' preceded by a type token
    stripped = line.lstrip()
    if not stripped or stripped[0] in "{}/*#":
        return None
    paren_pos = stripped.find("(")
    if paren_pos <= 0:
        return None
    open_paren = -1
    for i in range(len(stripped)):
        if stripped[i] == "(":
            open_paren = i
            break
    if open_paren < 0:
        return None
    before = stripped[:open_paren].rstrip()
    space_idx = before.rfind(" ")
    if space_idx < 0:
        return None
    candidate = before[space_idx + 1:]
    if not candidate or candidate in _C_KEYWORDS:
        return None
    return candidate


def _classify_params(raw_params: str) -> tuple[str, float]:
    """Classify the adapter kind from the raw parameter string (linear)."""
    p = raw_params.strip()
    if not p or p == "void":
        return ("raw_bytes", 0.5)

    parts = [seg.strip() for seg in p.split(",")]
    num_parts: list[str] = []
    non_num_parts: list[str] = []
    has_json = False
    has_file = False
    has_bytes = False
    has_string = False

    for part in parts:
        low = part.lower()
        if any(
            tok in low
            for tok in (
                "path", "file *", "filename", "file_path",
            )
        ):
            has_file = True
        elif any(
            tok in low
            for tok in (
                "json", "dict", "value", "serde_json",
                "map[", "record<",
            )
        ):
            has_json = True
        elif any(
            tok in low
            for tok in (
                "bytes", "&[u8]", "uint8_t", "const char *",
                "[]byte", "uint8array", "buffer",
            )
        ):
            has_bytes = True
        elif any(tok in low for tok in ("str", "string")):
            has_string = True
        else:
            is_numeric = False
            for nt in (
                "int", "u32", "u64", "i32", "usize",
                "float", "f64", "double", "number",
            ):
                if nt in low:
                    is_numeric = True
                    break
            if is_numeric:
                num_parts.append(part)
            else:
                non_num_parts.append(part)

    if has_file:
        return ("file_buffer", 0.95)
    if has_json:
        return ("structured_json", 0.92)
    if has_bytes and len(parts) <= 2:
        return ("raw_bytes", 0.88)
    if has_string and len(parts) == 1:
        return ("utf8_string", 0.90)
    if len(parts) >= 2 and (num_parts or non_num_parts):
        return ("fuzzed_data_provider", 0.75)
    if num_parts and not non_num_parts:
        return ("numeric_tuple", 0.85)
    return ("raw_bytes", 0.60)


def _make_hint(func_name: str, kind: str, language: str) -> str:
    """Build a short harness snippet hint string."""
    if kind == "fuzzed_data_provider":
        return (
            f"extern \"C\" int LLVMFuzzerTestOneInput(const uint8_t* D,"
            f" size_t S) {{ auto F = FuzzedDataProvider(D, S);"
            f" {func_name}(/* use F */); return 0; }}"
        )
    if kind == "raw_bytes":
        return (
            f"LLVMFuzzerTestOneInput: pass data as bytes/buffer to"
            f" {func_name}()"
        )
    if kind == "utf8_string":
        return (
            f"LLVMFuzzerTestOneInput: decode data as UTF-8 string,"
            f" pass to {func_name}()"
        )
    if kind == "structured_json":
        return (
            f"LLVMFuzzerTestOneInput: parse data as JSON, pass to"
            f" {func_name}()"
        )
    if kind == "numeric_tuple":
        return (
            f"LLVMFuzzerTestOneInput: read numeric values from data,"
            f" pass tuple to {func_name}()"
        )
    if kind == "file_buffer":
        return (
            f"LLVMFuzzerTestOneInput: write data to temp file, pass path"
            f" to {func_name}()"
        )
    return f"LLVMFuzzerTestOneInput for {func_name}"


def infer_input_adapters_from_source(
    source: str,
    *,
    language: str = "auto",
    file_path: str = "<memory>",
) -> InputAdapterReport:
    """Analyze *source* and recommend input adapters for each function."""
    detected_lang = _detect_language(file_path, source, language)
    recommendations: list[InputAdapterRecommendation] = []
    functions_analyzed = 0

    for line in source.split("\n"):
        if len(recommendations) >= _MAX_RECOMMENDATIONS:
            break
        func_name = _extract_func_name(line, detected_lang)
        if func_name is None:
            continue
        open_paren = line.find("(", line.find(func_name))
        if open_paren < 0:
            continue
        close_paren = line.find(")", open_paren + 1)
        if close_paren < 0:
            close_paren = len(line)
        raw_params = line[open_paren + 1:close_paren].strip()
        functions_analyzed += 1
        kind, confidence = _classify_params(raw_params)
        hint = _make_hint(func_name, kind, detected_lang)
        recommendations.append(
            InputAdapterRecommendation(
                function_name=func_name,
                language=detected_lang,
                raw_params=raw_params,
                adapter_kind=kind,
                harness_snippet_hint=hint,
                confidence=confidence,
            )
        )

    return InputAdapterReport(
        language=detected_lang,
        functions_analyzed=functions_analyzed,
        recommendations=tuple(recommendations),
    )


def infer_input_adapters_from_file(path: Path) -> InputAdapterReport:
    """Read *path* (capped at 64 KiB) and infer input adapters."""
    raw = path.read_bytes()[:_MAX_SOURCE_BYTES]
    source = raw.decode("utf-8", errors="replace")
    return infer_input_adapters_from_source(
        source, language="auto", file_path=str(path)
    )