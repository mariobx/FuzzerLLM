"""M646: Multi-File Interprocedural Call-Graph and Dangerous-Sink Reachability Ranker.

Pure stdlib, 100% offline, ZERO code execution. Line-by-line O(N) tokenisation
designed to be ReDoS-immune: no nested quantifiers, no backtracking over
arbitrary text. Each file is capped at 64 KiB and scanned with a single
anchored pass.
"""

from __future__ import annotations

import re
from collections import defaultdict, deque
from dataclasses import dataclass
from pathlib import Path

MAX_FILE_BYTES = 65_536  # 64 KiB cap per file.
MAX_K = 500

# O(N) identifier tokeniser: single quantifier, anchored by the regex engine.
_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{1,63}")

# Anchored single-line declaration header prefixes (language specific).
_HEADER_PATTERNS = {
    "python": re.compile(r"^\s*def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("),
    "rust": re.compile(r"^\s*(?:pub\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("),
    "go": re.compile(r"^\s*func\s+(?:\w+\.\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\("),
    "js": re.compile(
        r"^\s*(?:export\s+|async\s+|get\s+|set\s+)*function\s+"
        r"([A-Za-z_][A-Za-z0-9_]*)\s*\("
    ),
    "c": re.compile(
        r"^\s*(?:[A-Za-z_][A-Za-z0-9_]*\s+)+([A-Za-z_][A-Za-z0-9_]*)\s*"
        r"\([^;]*\)\s*\{"
    ),
}

# Direct dangerous-sink membership set (exact lowercase token match).
_DANGEROUS_SINKS = frozenset({
    "unsafe", "memcpy", "memmove", "strcpy", "sprintf",
    "eval", "exec", "system", "popen", "pickle", "loads",
    "deserialize", "unmarshal", "raw_parts", "transmute",
    "from_raw", "sql", "query_raw", "ptr", "offset",
})

# Parser-boundary keywords (substring of the function name).
_PARSER_BOUNDARY = (
    "parse", "decode", "read", "load", "unpack", "deser",
    "from_bytes", "lexer", "tokenize", "route", "handle", "recv",
)

_SUPPORTED_EXTENSIONS = {
    ".rs", ".c", ".h", ".cc", ".cpp", ".py", ".go",
    ".js", ".ts", ".tsx", ".swift", ".java", ".cs",
}

_SKIP_DIRS = {".git", "node_modules", "target", ".venv", "dist", "build", "__pycache__"}


@dataclass(frozen=True)
class SinkReachabilityEntry:
    function_name: str
    file_path: str
    language: str
    direct_sinks: tuple[str, ...]
    hops_to_sink: int
    is_parser_boundary: bool
    fan_in: int
    composite_score: float

    def to_dict(self) -> dict[str, object]:
        return {
            "function_name": self.function_name,
            "file_path": self.file_path,
            "language": self.language,
            "direct_sinks": list(self.direct_sinks),
            "hops_to_sink": self.hops_to_sink,
            "is_parser_boundary": self.is_parser_boundary,
            "fan_in": self.fan_in,
            "composite_score": self.composite_score,
        }


@dataclass(frozen=True)
class SinkReachabilityReport:
    files_scanned: int
    functions_indexed: int
    call_edges: int
    ranked_targets: tuple[SinkReachabilityEntry, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "files_scanned": self.files_scanned,
            "functions_indexed": self.functions_indexed,
            "call_edges": self.call_edges,
            "ranked_targets": [e.to_dict() for e in self.ranked_targets],
        }


def _detect_language(path: str) -> str:
    ext = path.rsplit(".", 1)[-1].lower() if "." in path else ""
    if ext == "py":
        return "python"
    if ext == "rs":
        return "rust"
    if ext == "go":
        return "go"
    if ext in ("js", "ts", "tsx"):
        return "js"
    if ext == "swift":
        return "swift"
    if ext == "java":
        return "java"
    if ext == "cs":
        return "cs"
    # .c, .h, .cc, .cpp all fall through to C-family.
    return "c"


def _extract_body_remainder(line: str, language: str) -> str:
    """Return the substring of `line` that forms the inline function body.

    Handles single-line declarations such as:
        fn parse_hdr(b: &[u8]) { low_copy(b); }
        def f(x): eval(x)
        func Handle(w http.ResponseWriter, r *http.Request) { sink() }
        function f(x) { sink() }
    Returns an empty string when no body remainder is present.
    """
    if language == "python":
        # Find the declaration's terminating colon: first ':' after the ')'.
        close_paren = line.find(")")
        if close_paren == -1:
            return ""
        colon = line.find(":", close_paren)
        if colon == -1:
            return ""
        return line[colon + 1:]

    # Brace-delimited languages: body starts after the first '{'.
    brace = line.find("{")
    if brace == -1:
        return ""
    return line[brace + 1:]


def _scan_source_text(text: str, language: str, file_path: str):
    """Single O(N) pass. Yields (function_name, list_of_body_tokens)."""
    body_tokens: list[str] = []
    current: str | None = None
    header = _HEADER_PATTERNS.get(language)

    for raw_line in text.split("\n"):
        line = raw_line[:MAX_FILE_BYTES]
        if header is not None:
            match = header.match(line)
            if match:
                # Flush the previous function body before switching.
                if current is not None:
                    yield current, body_tokens
                current = match.group(1)
                body_tokens = []
                # Scan any body remainder on the same declaration line.
                remainder = _extract_body_remainder(line, language)
                if remainder:
                    for token in _TOKEN_RE.findall(remainder):
                        body_tokens.append(token.lower())
                continue

        if current is not None:
            for token in _TOKEN_RE.findall(line):
                body_tokens.append(token.lower())

    if current is not None:
        yield current, body_tokens


def _compute_composite_score(
    hops: int,
    direct_sink_count: int,
    is_parser_boundary: bool,
    fan_in: int,
) -> float:
    if hops >= 0:
        reachability = 55.0 / (1.0 + hops)
    else:
        reachability = 5.0
    sink_bonus = min(20.0, direct_sink_count * 6.0)
    parser_bonus = 20.0 if is_parser_boundary else 0.0
    fan_bonus = min(5.0, fan_in * 1.5)
    raw = reachability + sink_bonus + parser_bonus + fan_bonus
    raw = max(0.0, min(100.0, raw))
    return round(raw, 2)


def _is_parser_boundary(name: str) -> bool:
    return any(kw in name for kw in _PARSER_BOUNDARY)


def scan_source_for_reachability(
    sources: dict[str, str],
    *,
    top_k: int = 25,
) -> SinkReachabilityReport:
    k = max(1, min(top_k, MAX_K))

    # ---- Pass 1: index functions (name -> set of files) ====================
    functions: dict[tuple[str, str], dict] = {}
    files_scanned = 0

    for file_path, text in sources.items():
        language = _detect_language(file_path)
        truncated = text[:MAX_FILE_BYTES]
        files_scanned += 1

        for name, body_tokens in _scan_source_text(truncated, language, file_path):
            key = (name, file_path)
            if key not in functions:
                functions[key] = {
                    "name": name,
                    "path": file_path,
                    "language": language,
                    "tokens": list(body_tokens),
                    "direct_sinks": tuple(
                        sorted({t for t in body_tokens if t in _DANGEROUS_SINKS})
                    ),
                    "callers": set(),
                    "hops": -1,
                }
            else:
                info = functions[key]
                info["tokens"].extend(body_tokens)
                extra = [t for t in body_tokens if t in _DANGEROUS_SINKS]
                merged = set(info["direct_sinks"]) | set(extra)
                info["direct_sinks"] = tuple(sorted(merged))

    functions_indexed = len(functions)

    # ---- Pass 2: build caller -> callee directed edges =====================
    # index sets for cross-file / same-name lookups.
    name_to_keys: dict[str, set] = defaultdict(set)
    for (name, _path) in functions:
        name_to_keys[name].add((name, _path))

    call_edges = 0
    callee_to_callers: dict[tuple[str, str], set] = defaultdict(set)

    for (name, path), info in functions.items():
        caller_key = (name, path)
        for token in info["tokens"]:
            candidates = name_to_keys.get(token)
            if not candidates:
                continue
            for callee_key in candidates:
                if callee_key == caller_key:
                    continue  # exclude self-recursion
                # edge: caller_key calls callee_key
                if callee_key not in callee_to_callers[caller_key]:
                    callee_to_callers[caller_key].add(callee_key)
                    call_edges += 1

    # ---- Pass 3: reverse BFS over callee -> callers ========================
    # for edge caller->callee, reverse path is callee->caller.
    reverse_adj: dict[tuple[str, str], set] = defaultdict(set)
    for caller_key, callees in callee_to_callers.items():
        for callee_key in callees:
            reverse_adj[callee_key].add(caller_key)

    queue: deque = deque()
    for key, info in functions.items():
        if info["direct_sinks"]:
            info["hops"] = 0
            queue.append(key)

    while queue:
        current = queue.popleft()
        current_hops = functions[current]["hops"]
        for caller_key in reverse_adj.get(current, ()):  # caller of current
            caller_info = functions[caller_key]
            if caller_info["hops"] == -1:
                caller_info["hops"] = current_hops + 1
                queue.append(caller_key)

    # ---- Pass 4: fan-in + scoring =========================================
    fan_in: dict[tuple[str, str], int] = {key: 0 for key in functions}
    for _caller_key, callees in callee_to_callers.items():
        # fan-in is per-callee: count incoming edges per callee.
        for callee_key in callees:
            fan_in[callee_key] += 1

    entries: list[SinkReachabilityEntry] = []
    for key, info in functions.items():
        hops = info["hops"]
        parser_boundary = _is_parser_boundary(info["name"])
        score = _compute_composite_score(
            hops,
            len(info["direct_sinks"]),
            parser_boundary,
            fan_in[key],
        )
        entries.append(
            SinkReachabilityEntry(
                function_name=info["name"],
                file_path=info["path"],
                language=info["language"],
                direct_sinks=info["direct_sinks"],
                hops_to_sink=hops,
                is_parser_boundary=parser_boundary,
                fan_in=fan_in[key],
                composite_score=score,
            )
        )

    entries.sort(key=lambda e: (-e.composite_score, e.file_path, e.function_name))

    return SinkReachabilityReport(
        files_scanned=files_scanned,
        functions_indexed=functions_indexed,
        call_edges=call_edges,
        ranked_targets=tuple(entries[:k]),
    )


def scan_repo_sink_reachability(
    repo_dir: Path,
    *,
    max_files: int = 200,
    top_k: int = 25,
) -> SinkReachabilityReport:
    sources: dict[str, str] = {}

    for path in sorted(repo_dir.rglob("*")):
        if not path.is_file():
            continue
        if any(part in _SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() not in _SUPPORTED_EXTENSIONS:
            continue
        if len(sources) >= max_files:
            break

        try:
            raw = path.read_bytes()
        except OSError:
            continue
        if len(raw) > MAX_FILE_BYTES:
            raw = raw[:MAX_FILE_BYTES]
        try:
            text = raw.decode("utf-8", errors="replace")
        except Exception:
            continue
        sources[str(path)] = text

    return scan_source_for_reachability(sources, top_k=top_k)