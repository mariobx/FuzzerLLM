"""Kotlin symbol extraction for the CKG builder."""
from __future__ import annotations

import re

from fuzzer_llm.ingestion.ckg_builder import ParameterInfo, SymbolNode
from fuzzer_llm.ingestion.scanner import SourceFile

_FUN_RE = re.compile(
    r"^\s*(?:(?:public|private|internal|protected|suspend|inline|override|open)\s+)*"
    r"fun\s+(?:<[^>]+>\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)"
    r"(?:\s*:\s*([^\s{=]+))?"
)
_UNTRUSTED_TYPE = re.compile(r"ByteArray|String|CharSequence|InputStream|ByteBuffer")
_UNTRUSTED_NAME = re.compile(
    r"data|buf|payload|raw|input|text|src|blob|chunk", re.IGNORECASE
)
_KEYWORDS = {"if", "for", "while", "when", "catch", "return", "fun"}


def _strip_line(line: str) -> str:
    """Remove string literals and trailing comments from a line."""
    out = []
    in_str = False
    str_char = ""
    i = 0
    while i < len(line):
        ch = line[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == str_char:
                in_str = False
        elif ch in ("'", '"'):
            in_str = True
            str_char = ch
        elif ch == "/" and i + 1 < len(line) and line[i + 1] == "/":
            break
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def extract_kotlin_symbols(
    sf: SourceFile, text: str
) -> tuple[list[SymbolNode], list[tuple[str, str, int, bool]]]:
    """Extract Kotlin functions/methods and their call sites from source text."""
    symbols: list[SymbolNode] = []
    raw_calls: list[tuple[str, str, int, bool]] = []
    imports: list[str] = []
    enclosing: list[str] = []
    depth = 0
    entry_depth = 0
    call_re = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(")
    _ENCLOSING_RE = re.compile(
        r"^\s*(?:(?:public|private|internal|protected|abstract|final|open)\s+)*"
        r"(?:class|object|interface)\s+([A-Za-z_][A-Za-z0-9_]*)"
    )

    for i, raw in enumerate(text.splitlines()):
        line = _strip_line(raw)
        if "import " in line:
            imports.append(line.strip())

        # Track enclosing class/object/interface declarations by brace depth.
        if not _FUN_RE.match(line):
            if (
                depth == entry_depth
                and (em := _ENCLOSING_RE.match(line))
                and "{" in line
            ):
                enclosing.append(em.group(1))
                entry_depth = depth + 1

        m = _FUN_RE.match(line)
        if not m:
            depth += line.count("{") - line.count("}")
            while enclosing and entry_depth > 0 and depth < entry_depth:
                enclosing.pop()
                entry_depth -= 1
            continue

        name, params_str, ret = m.group(1), m.group(2), m.group(3) or ""
        prefix = line[: m.start()].lower()
        qualname = ".".join([*enclosing, name]) if enclosing else name

        params: list[ParameterInfo] = []
        for p in (x for x in params_str.split(",") if x.strip()):
            parts = p.split(":", 1)
            pname = parts[0].strip()
            ptype = parts[1].strip() if len(parts) > 1 else ""
            has_untrusted = bool(
                _UNTRUSTED_TYPE.search(ptype) or _UNTRUSTED_NAME.search(pname)
            )
            params.append(
                ParameterInfo(
                    name=pname,
                    type=ptype,
                    has_untrusted_shape=has_untrusted,
                    is_optional=False,
                )
            )

        body_lines = [line]
        brace_depth = line.count("{") - line.count("}")
        end = i
        while brace_depth > 0 and end + 1 < len(text.splitlines()):
            end += 1
            body_lines.append(text.splitlines()[end])
            brace_depth += _strip_line(text.splitlines()[end]).count("{")
            brace_depth -= _strip_line(text.splitlines()[end]).count("}")

        comp = max(1, sum(1 for k in line if k in ("&", "|", "?", "!=")) + 1)
        target_id = f"{sf.rel_path}:{qualname}"
        symbols.append(
            SymbolNode(
                target_id=target_id,
                language="kotlin",
                file_path=sf.rel_path,
                abs_path=sf.abs_path,
                name=name,
                qualname=qualname,
                kind="method" if enclosing else "function",
                signature=line.strip(),
                parameters=params,
                return_type=ret,
                start_line=i + 1,
                end_line=end + 1,
                source_code="\n".join(body_lines),
                imports=imports,
                callee_names=[],
                is_exported="private" not in prefix,
                is_test_file=sf.is_test_file,
                is_async="suspend" in prefix,
                has_unsafe=False,
                complexity_proxy=comp,
                loc=end - i + 1,
            )
        )

        for cm in call_re.finditer(line):
            callee = cm.group(1)
            if callee not in _KEYWORDS:
                raw_calls.append((target_id, callee, i + 1, sf.is_test_file))

        depth += line.count("{") - line.count("}")

    return symbols, raw_calls
