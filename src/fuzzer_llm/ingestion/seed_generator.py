"""Seed generation for LLM fuzzing ingestion."""
from __future__ import annotations

import re
from typing import Any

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
