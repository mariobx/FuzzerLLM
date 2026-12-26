"""Seed generation for LLM fuzzing ingestion."""
from __future__ import annotations

import ast
import hashlib
import re
import tempfile
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fuzzer_llm.verification.seed_quality import SeedCorpusMetrics, evaluate_seed_corpus

_FORMAT_SEEDS: dict[str, list[tuple[str, str]]] = {
    "json": [
        ("json_obj", '{"key": "value", "num": 42, "bool": true, "arr": [1, 2, 3]}'),
        ("json_empty", '{"items": [], "meta": {}}'),
        ("json_nested", '{"a": {"b": {"c": [true, null, "x"]}}}'),
        ("json_escaped", '{"q": "line\\nbreak \\"quote\\"", "u": "\\u00e9"}'),
        ("json_array", '[{"id": 1}, {"id": 2}, {"id": 3}]'),
        ("json_numbers", '{"i": -7, "f": 3.14, "e": 1e10, "z": 0.0}'),
        ("json_unicode", '{"name": "caf\\u00e9 \\u4f60\\u597d"}'),
        ("json_mixed", '{"tags": ["a", 1, true, null], "v": 2.5e-3}'),
    ],
    "ini": [
        ("ini_basic", "[section]\nkey = value\nother = 123"),
        ("ini_multisec", "[db]\nhost = localhost\n[log]\nlevel = debug"),
        ("ini_comments", "; comment\n[section]\n# another\nk = v"),
        ("ini_quotes", '[s]\nkey = "quoted value"\nnum = 42'),
        ("ini_empty", "[empty]\n"),
        ("ini_multiline", "[s]\nkey = line1\n    line2\n    line3"),
        ("ini_equals", "[s]\npath = /usr/local/bin\nurl = http://x"),
        ("ini_values", "[s]\nflag = true\ncnt = 0\nname = test"),
    ],
    "toml": [
        ("toml_basic", 'name = "test"\nversion = "1.0.0"'),
        ("toml_table", '[package]\nname = "app"\nversion = "0.1.0"'),
        ("toml_array", 'items = [1, 2, 3]\nnames = ["a", "b"]'),
        ("toml_datetime", 'd = 2021-01-01T00:00:00Z'),
        ("toml_nested", '[a.b]\nx = 1\n[y.z]\ny = 2'),
        ("toml_string", 's = "double"\nt = \'single\'\nu = """triple"""'),
        ("toml_numbers", 'i = -1\nf = 3.14\ne = 1e10'),
        ("toml_bool", 'flag = true\noff = false'),
    ],
    "semver": [
        ("semver_basic", "1.0.0"),
        ("semver_patch", "0.1.5"),
        ("semver_pre", "1.2.3-alpha.1"),
        ("semver_build", "1.0.0+build.42"),
        ("semver_prebuild", "1.0.0-beta.2+exp.sha.5114f85"),
        ("semver_major", "2.0.0"),
        ("semver_zero", "0.0.0"),
        ("semver_complex", "1.0.0-rc.1+20210101.1"),
    ],
    "http": [
        ("http_req", "GET /index.html HTTP/1.1\r\nHost: example.com\r\n"),
        ("http_resp", "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"),
        ("http_post", "POST /submit HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n"),
        ("http_headers", "GET / HTTP/1.1\r\nAccept: */*\r\nUser-Agent: fuzzer\r\n"),
        ("http_put", "PUT /resource HTTP/1.1\r\nHost: example.com\r\n"),
        ("http_delete", "DELETE /resource/1 HTTP/1.1\r\nHost: x\r\n"),
        ("http_status", "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\n"),
        ("http_chunk", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"),
    ],
    "uri": [
        ("uri_http", "https://example.com/path?q=1#frag"),
        ("uri_userinfo", "http://user:pass@host.com:8080/p"),
        ("uri_ftp", "ftp://files.example.com/pub/file.txt"),
        ("uri_query", "https://x.com/search?q=python&lang=en"),
        ("uri_encoded", "https://x.com/a%20b/c%3Fd"),
        ("uri_relative", "/relative/path/to/resource"),
        ("uri_mailto", "mailto:user@example.com"),
        ("uri_fragment", "https://x.com/page#section-2"),
    ],
    "env": [
        ("env_basic", "KEY=value"),
        ("env_export", "export PATH=/usr/bin:/bin"),
        ("env_quotes", 'NAME="quoted value"\nNUM=42'),
        ("env_empty", "EMPTY="),
        ("env_dollar", 'HOME=/home/user\nUSER=$USER'),
        ("env_newline", 'MSG=line1\nline2'),
        ("env_upper", "API_KEY=abc123SECRET"),
        ("env_path", "PATH=/usr/local/bin:/usr/bin:/bin"),
    ],
    "generic": [
        ("generic_text", "sample input data for fuzzing"),
        ("generic_numbers", "12345 67890 24680"),
        ("generic_mixed", "abc123 XYZ 456 def"),
        ("generic_symbols", "!@#$%^&*()_+-="),
        ("generic_punct", "hello, world; yes? no!"),
        ("generic_tabs", "col1\tcol2\tcol3"),
        ("generic_empty", ""),
        ("generic_long", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
    ],
}


def _detect_format(symbol: Any) -> str:
    combined = f"{getattr(symbol, 'name', '')} {getattr(symbol, 'file_path', '')}".lower()
    # Split identifiers/paths on non-alphanumeric separators so e.g. init.c != ini,
    # environment.py != env, security.py != uri.
    tokens = re.split(r"[^a-z0-9]+", combined)
    token_set = set(tokens)
    if "json" in token_set or "jsmn" in token_set or "cjson" in token_set or any("json" in t for t in token_set):
        return "json"
    if "ini" in token_set or "simpleini" in token_set or "inih" in token_set:
        return "ini"
    if "toml" in token_set or "tomli" in token_set:
        return "toml"
    if "semver" in token_set:
        return "semver"
    if "http" in token_set or "httpparser" in token_set or any(t.startswith("phr") for t in token_set) or "picohttpparser" in token_set:
        return "http"
    if "uri" in token_set or "url" in token_set or "uriparser" in token_set:
        return "uri"
    if "dotenv" in token_set or "env" in token_set:
        return "env"
    return "generic"


def generate_format_seeds(
    symbol: Any,
    constraints: Any = None,
    *,
    max_seeds: int = 8,
) -> list[dict[str, str | None]]:
    fmt = _detect_format(symbol)
    seeds = _FORMAT_SEEDS.get(fmt, [])
    out: list[dict[str, str | None]] = []
    for name, text in seeds:
        if len(out) >= max_seeds:
            break
        out.append({"name": name, "content_utf8": text[:512], "content_hex": None})
    return out


def _seed_key(item: Any) -> tuple[str | None, str | None]:
    if isinstance(item, dict):
        return item.get("content_utf8"), item.get("content_hex")
    return getattr(item, "content_utf8", None), getattr(item, "content_hex", None)


def merge_seeds(
    llm_seeds: list[Any],
    generated_seeds: list[dict[str, Any]],
    *,
    max_total: int = 12,
) -> list[Any]:
    seen: set[tuple[str | None, str | None]] = set()
    result: list[Any] = []
    for seed in llm_seeds:
        key = _seed_key(seed)
        if key in seen:
            continue
        seen.add(key)
        result.append(seed)
        if len(result) >= max_total:
            break
    for seed in generated_seeds:
        if len(result) >= max_total:
            break
        key = _seed_key(seed)
        if key in seen:
            continue
        seen.add(key)
        result.append(seed)
    return result


# ---------------------------------------------------------------------------
# M487: SeedMind feedback-driven corpus bootstrap
# ---------------------------------------------------------------------------

_SEEDMIND_FEATURES: tuple[str, ...] = (
    "empty_or_minimal",
    "nested_structure",
    "unicode_and_escapes",
    "numeric_boundaries",
    "malformed_delimiters",
    "large_repetition",
)


@dataclass
class SeedMindReport:
    rounds_run: int
    initial_edges: int
    final_edges: int
    seeds: list[dict[str, str | None]]
    requested_features: list[str]
    metrics: SeedCorpusMetrics | None = None


def _seed_payload(item: Any) -> bytes:
    if isinstance(item, (bytes, bytearray)):
        return bytes(item)
    if not isinstance(item, dict):
        return b""
    utf8 = item.get("content_utf8")
    if isinstance(utf8, str):
        return utf8.encode("utf-8")
    hex_text = item.get("content_hex")
    if isinstance(hex_text, str):
        try:
            return bytes.fromhex(hex_text)
        except ValueError:
            return b""
    return b""


def _decode_utf8(raw: bytes) -> str | None:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _make_seed(name: str, raw: bytes) -> dict[str, str | None]:
    return {"name": name, "content_utf8": _decode_utf8(raw), "content_hex": raw.hex()}


def _normalize_requested(item: Any, idx: int) -> dict[str, str | None]:
    name = f"llm_{idx}"
    if isinstance(item, dict) and item.get("name"):
        name = str(item["name"])
    return _make_seed(name, _seed_payload(item))


def _materialize_seeds(seeds_dir: Path, seeds: list[Any]) -> None:
    for old in seeds_dir.iterdir():
        if old.is_file():
            old.unlink()
    for idx, seed in enumerate(seeds):
        payload = _seed_payload(seed)
        raw_name = str(seed.get("name") or "seed") if isinstance(seed, dict) else "seed"
        safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", raw_name)[:64]
        (seeds_dir / f"{idx:03d}_{safe_name}.bin").write_bytes(payload)


def _payload_has_feature(feature: str, raw: bytes) -> bool:
    text = raw.decode("utf-8", errors="replace")
    if feature == "empty_or_minimal":
        return len(raw) <= 2
    if feature == "nested_structure":
        return text.count("{") + text.count("[") >= 3
    if feature == "unicode_and_escapes":
        return "\\" in text or any(ord(ch) > 127 for ch in text)
    if feature == "numeric_boundaries":
        return re.search(r"\d{3,}|[eE][+-]?\d", text) is not None
    if feature == "malformed_delimiters":
        return (
            text.count('"') % 2 == 1
            or text.count("{") != text.count("}")
            or text.count("[") != text.count("]")
        )
    if feature == "large_repetition":
        return re.search(r"(.)\1{7,}", text) is not None
    return False


def _feature_covered(feature: str, payloads: list[bytes]) -> bool:
    return any(_payload_has_feature(feature, raw) for raw in payloads)


def bootstrap_seed_corpus(
    symbol: Any,
    eval_coverage_fn: Callable[[Path], int],
    request_features_fn: Callable[[list[str]], list[dict[str, str | None]] | list[bytes]] | None = None,
    *,
    max_rounds: int = 3,
    max_seeds: int = 16,
) -> SeedMindReport:
    seeds: list[Any] = list(generate_format_seeds(symbol, max_seeds=max_seeds))
    requested_features: list[str] = []
    rounds_run = 0

    with tempfile.TemporaryDirectory(prefix="seedmind_") as tmp:
        bundle_dir = Path(tmp)
        seeds_dir = bundle_dir / "seeds"
        seeds_dir.mkdir(parents=True, exist_ok=True)

        def _write_and_score(cur_seeds: list[Any]) -> tuple[int, SeedCorpusMetrics]:
            _materialize_seeds(seeds_dir, cur_seeds)
            scored_metrics = evaluate_seed_corpus(bundle_dir)
            edges = int(eval_coverage_fn(seeds_dir))
            return edges, scored_metrics

        initial_edges, metrics = _write_and_score(seeds)
        cur_edges = initial_edges

        payloads = [_seed_payload(seed) for seed in seeds]
        missing = [f for f in _SEEDMIND_FEATURES if not _feature_covered(f, payloads)]

        for _ in range(max_rounds):
            if request_features_fn is None or len(seeds) >= max_seeds or not missing:
                break
            batch = missing[:3]
            requested_features.extend(batch)
            missing = [f for f in missing if f not in batch]

            raw_items = request_features_fn(batch)
            new_seeds = [_normalize_requested(item, idx) for idx, item in enumerate(raw_items)]

            before = len(seeds)
            seeds = merge_seeds(seeds, new_seeds, max_total=max_seeds)
            rounds_run += 1
            if len(seeds) == before:
                break

            new_edges, new_metrics = _write_and_score(seeds)
            if new_edges <= cur_edges:
                break
            cur_edges = new_edges
            metrics = new_metrics

    return SeedMindReport(
        rounds_run=rounds_run,
        initial_edges=initial_edges,
        final_edges=cur_edges,
        seeds=seeds,
        requested_features=requested_features,
        metrics=metrics,
    )


# ---------------------------------------------------------------------------
# M488: WildSync repo test-to-seed mining
# ---------------------------------------------------------------------------

_WILD_SUBDIRS: tuple[str, ...] = ("tests", "examples", "benches")
_WILD_SKIP_DIRS: frozenset[str] = frozenset(
    {".git", ".venv", "node_modules", "target", "__pycache__"}
)
_FIXTURE_SUFFIXES: frozenset[str] = frozenset(
    {".json", ".ini", ".toml", ".xml", ".yaml", ".yml", ".txt", ".bin", ".dat", ".cfg", ".csv"}
)
_QUOTED_SOURCE_SUFFIXES: frozenset[str] = frozenset(
    {".c", ".cpp", ".h", ".rs", ".go", ".kt", ".swift", ".js", ".ts"}
)
_QUOTED_LITERAL_RE = re.compile(r'"((?:[^"\\\n]|\\.){4,})"')


def _is_skipped_path(rel: Path) -> bool:
    return any(part in _WILD_SKIP_DIRS for part in rel.parts)


def _looks_like_path(text: str) -> bool:
    if text.startswith(("/", "./", "../", "~/")) or "\\" in text:
        return True
    return "/" in text and " " not in text and re.fullmatch(r"[\w.\-/]+\.\w{1,6}", text) is not None


def _python_literals(path: Path, rel_str: str, max_bytes: int) -> list[tuple[str, bytes]]:
    text = path.read_text(encoding="utf-8", errors="replace")
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return []

    docstring_ids: set[int] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
            and node.body
            and isinstance(node.body[0], ast.Expr)
        ):
            value = node.body[0].value
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                docstring_ids.add(id(value))

    found: list[tuple[int, str, bytes]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Constant) or id(node) in docstring_ids:
            continue
        value = node.value
        if isinstance(value, str):
            payload = value.encode("utf-8")
            text_value = value
        elif isinstance(value, bytes):
            payload = value
            text_value = value.decode("utf-8", errors="replace")
        else:
            continue
        if not 4 <= len(payload) <= max_bytes or _looks_like_path(text_value):
            continue
        lineno = int(getattr(node, "lineno", 0))
        found.append((lineno, f"{rel_str}:{lineno}", payload))

    found.sort(key=lambda item: (item[0], item[1]))
    return [(name, payload) for _, name, payload in found]


def _quoted_literals(path: Path, rel_str: str, max_bytes: int) -> list[tuple[str, bytes]]:
    text = path.read_text(encoding="utf-8", errors="replace")
    out: list[tuple[str, bytes]] = []
    for match in _QUOTED_LITERAL_RE.finditer(text):
        literal = match.group(1)
        payload = literal.encode("utf-8")
        if not 4 <= len(payload) <= max_bytes or _looks_like_path(literal):
            continue
        lineno = text.count("\n", 0, match.start()) + 1
        out.append((f"{rel_str}:{lineno}", payload))
    return out


def _iter_repo_candidates(repo_root: Path, max_bytes: int) -> Iterator[tuple[str, str, bytes]]:
    for sub in _WILD_SUBDIRS:
        base = repo_root / sub
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            rel = path.relative_to(repo_root)
            if _is_skipped_path(rel) or not path.is_file():
                continue
            suffix = path.suffix.lower()
            rel_str = rel.as_posix()
            if suffix in _FIXTURE_SUFFIXES:
                size = path.stat().st_size
                if 0 < size <= max_bytes:
                    yield rel_str, rel_str, path.read_bytes()
                continue
            if suffix == ".py":
                for name, payload in _python_literals(path, rel_str, max_bytes):
                    yield name, rel_str, payload
            elif suffix in _QUOTED_SOURCE_SUFFIXES:
                for name, payload in _quoted_literals(path, rel_str, max_bytes):
                    yield name, rel_str, payload


def mine_repo_test_seeds(
    repo_root: Path,
    *,
    max_seeds: int = 32,
    max_bytes: int = 4096,
) -> list[dict[str, Any]]:
    if max_seeds <= 0 or max_bytes <= 0:
        return []

    seen_digests: set[str] = set()
    out: list[dict[str, Any]] = []
    for name, source_file, payload in _iter_repo_candidates(repo_root, max_bytes):
        if len(out) >= max_seeds:
            break
        if not 0 < len(payload) <= max_bytes:
            continue
        digest = hashlib.sha256(payload).hexdigest()
        if digest in seen_digests:
            continue
        seen_digests.add(digest)
        out.append(
            {
                "name": name,
                "source_file": source_file,
                "content_utf8": _decode_utf8(payload),
                "content_hex": payload.hex(),
                "size_bytes": len(payload),
            }
        )
    return out