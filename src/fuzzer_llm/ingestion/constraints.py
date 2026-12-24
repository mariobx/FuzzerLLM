"""Target constraint analyzer (OSS-Fuzz-Gen Function Analyzer style)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field


class TargetConstraints(BaseModel):
    cleanup_pairs: list[str] = Field(default_factory=list)
    roundtrip_pair: str | None = None
    constructor_hints: list[str] = Field(default_factory=list)
    error_types: list[str] = Field(default_factory=list)
    suggested_size_guard: int = 1

    def format_prompt_block(self) -> str:
        lines: list[str] = []
        if self.roundtrip_pair:
            lines.append(f"- roundtrip_pair: {self.roundtrip_pair}")
        if self.cleanup_pairs:
            lines.append(f"- cleanup_pairs: {'; '.join(self.cleanup_pairs)}")
        if self.constructor_hints:
            lines.append(f"- constructor_hints: {' | '.join(self.constructor_hints[:4])}")
        if self.error_types:
            lines.append(f"- error_types: {', '.join(self.error_types)}")
        if self.suggested_size_guard > 1:
            lines.append(f"- suggested_size_guard: size >= {self.suggested_size_guard}")
        return "\n".join(lines)


_INVERSE_PAIRS: dict[str, tuple[str, ...]] = {
    "parse": ("print", "stringify", "format", "serialize", "dump", "dumps", "unparse"),
    "loads": ("dumps",),
    "load": ("dump",),
    "unmarshal": ("marshal",),
    "decode": ("encode",),
    "deserialize": ("serialize",),
    "from_str": ("to_string",),
    "read": ("write",),
}


def _find_roundtrip_pair(symbol: Any, symbols: dict[str, Any]) -> str | None:
    name_lower = symbol.name.lower()
    best_score = -1
    best_qualname = None

    for key, inverse_words in _INVERSE_PAIRS.items():
        if key not in name_lower:
            continue
        for sym in symbols.values():
            if not getattr(sym, "is_exported", False):
                continue
            if sym.target_id == symbol.target_id:
                continue
            if sym.language != symbol.language:
                continue
            sym_name_lower = sym.name.lower()
            if not any(word in sym_name_lower for word in inverse_words):
                continue

            score = 0
            if symbol.file_path == getattr(sym, "file_path", None):
                score += 2
            if symbol.name.lower().split("_")[0] == sym.name.lower().split("_")[0]:
                score += 1
            if "unformatted" in sym_name_lower:
                score += 1

            if score > best_score:
                best_score = score
                best_qualname = sym.qualname

    return best_qualname


def _detect_cleanup_pairs(symbol: Any, symbols: dict[str, Any]) -> list[str]:
    source = symbol.source_code or ""
    sig = symbol.signature or ""
    name = symbol.name
    lang = symbol.language
    pairs = []

    if lang in ("c", "cpp"):
        if "cJSON_Parse" in name + source and any("cJSON_Delete" in s.name for s in symbols.values()):
            pairs.append("cJSON_Parse* -> free result with cJSON_Delete(ptr)")
        ret_sig = sig.split("(", 1)[0]
        returns_non_const_ptr = "*" in ret_sig and "const" not in ret_sig.split("*")[0]
        allocates_heap = any(t in source for t in ("malloc(", "calloc(", "strdup("))
        returns_static = bool(re.search(r"\bstatic\b", ret_sig))
        if allocates_heap or (returns_non_const_ptr and not returns_static):
            pairs.append("malloc/calloc -> free(ptr) before return 0")
        if "fopen(" in source:
            pairs.append("fopen -> fclose(fp)")
        if lang == "cpp" and "new " in source:
            pairs.append("new -> delete")

    if lang == "go" and ("os.Open" in source or "os.Create" in source):
        pairs.append("defer f.Close()")

    if lang == "python" and "open(" in source:
        pairs.append("use with-statement")

    return pairs


def _extract_constructor_hints(symbol: Any, src_dir: Path) -> list[str]:
    hints = []
    file_path = symbol.file_path
    if not file_path:
        return hints

    if symbol.language == "cpp":
        if "." not in symbol.qualname:
            return hints
        cls = symbol.qualname.split(".")[0]
        target = src_dir / Path(file_path).with_suffix("")
        candidates = [target.with_suffix(suf) for suf in (".h", ".hpp")]
        candidates.extend(src_dir.rglob(f"{target.stem}.h"))

        seen_paths: set[Path] = set()
        for path in candidates:
            if path in seen_paths or not path.is_file() or ".git" in path.parts:
                continue
            seen_paths.add(path)
            try:
                lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                continue

            in_class = False
            i = 0
            while i < len(lines) and len(hints) < 6:
                stripped = lines[i].strip()
                if not in_class:
                    if re.search(rf"\bclass\s+{re.escape(cls)}\b", stripped) and not stripped.endswith(";"):
                        in_class = True
                    i += 1
                    continue
                if stripped.startswith("};"):
                    break
                if (f"{cls}(" in stripped or stripped.startswith("explicit ")) and not stripped.startswith("//"):
                    sig_buf = stripped
                    while "(" in sig_buf and ")" not in sig_buf and i + 1 < len(lines):
                        i += 1
                        sig_buf += " " + lines[i].strip()
                    hints.append(" ".join(sig_buf.split())[:140])
                i += 1
            if hints:
                return hints
            # Fallback for header-only template/typedef libraries (e.g. SimpleIni):
            alias_hits = [
                " ".join(ln.strip().split())[:140]
                for ln in lines
                if (ln.strip().startswith(("typedef ", "using ")) and cls in ln)
                or re.search(rf"\b(?:struct|class)\s+{re.escape(cls)}\b", ln)
            ]
            if alias_hits:
                return alias_hits[:6]

    elif symbol.language == "rust":
        path = src_dir / file_path
        if path.exists():
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
            count = 0
            for line in lines:
                if line.strip().startswith(("pub fn new", "pub fn from_str")):
                    hints.append(line.strip())
                    count += 1
                    if count >= 4:
                        break

    elif symbol.language == "python":
        path = src_dir / file_path
        if path.exists():
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
            count = 0
            for line in lines:
                if line.strip().startswith("def __init__"):
                    hints.append(line.strip())
                    count += 1
                    if count >= 4:
                        break

    return hints


def _extract_error_types(symbol: Any) -> list[str]:
    source = symbol.source_code or ""
    found: list[str] = []
    for pattern in (
        r"raise\s+(\w*(?:Error|Exception))",
        r"throw\s+new\s+(\w*(?:Error|Exception))",
    ):
        found.extend(re.findall(pattern, source))
    deduped = list(dict.fromkeys(e for e in found if e not in ("Exception", "BaseException", "Error")))
    return deduped[:6]


def analyze_target_constraints(symbol: Any, ckg: Any, src_dir: Path) -> TargetConstraints:
    symbols = getattr(ckg, "symbols", {}) or {}
    source = symbol.source_code or ""

    match = re.search(r"(?:size|len\(data\)|buf_len)\s*<\s*(\d+)", source)
    suggested_size_guard = int(match.group(1)) if match else 1
    suggested_size_guard = max(1, min(64, suggested_size_guard))

    roundtrip_pair = _find_roundtrip_pair(symbol, symbols)
    cleanup_pairs = _detect_cleanup_pairs(symbol, symbols)
    constructor_hints = _extract_constructor_hints(symbol, src_dir)
    error_types = _extract_error_types(symbol)

    return TargetConstraints(
        cleanup_pairs=cleanup_pairs,
        roundtrip_pair=roundtrip_pair,
        constructor_hints=constructor_hints,
        error_types=error_types,
        suggested_size_guard=suggested_size_guard,
    )
