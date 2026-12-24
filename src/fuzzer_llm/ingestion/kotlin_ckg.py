"""Kotlin symbol extraction for the CKG builder."""
from __future__ import annotations

import re

from fuzzer_llm.ingestion.ckg_models import ParameterInfo, SymbolNode
from fuzzer_llm.ingestion.scanner import SourceFile

_FUN_RE = re.compile(
    r"^\s*((?:(?:public|private|internal|protected|suspend|inline|override|open)\s+)*)"
    r"fun\s+(?:<[^>]+>\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)"
    r"(?:\s*:\s*([^\s{=]+))?"
)
_ENCLOSING_RE = re.compile(
    r"^\s*(?:(?:public|private|internal|protected|abstract|final|open|data|sealed)\s+)*"
    r"(?:class|object|interface)\s+([A-Za-z_][A-Za-z0-9_]*)"
)
_CALL_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(")
_BRANCH_RE = re.compile(r"\b(?:if|for|while|when|catch)\b|&&|\|\||\?:")
_UNTRUSTED_TYPE = re.compile(r"ByteArray|String|CharSequence|InputStream|ByteBuffer")
_UNTRUSTED_NAME = re.compile(
    r"data|buf|payload|raw|input|text|src|blob|chunk", re.IGNORECASE
)
_KEYWORDS = {"if", "for", "while", "when", "catch", "return", "fun"}


def _strip_line(line: str) -> str:
    """Remove string literals and trailing comments from a line."""
    out: list[str] = []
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
    # Stack of (type_name, open_brace_depth) for active enclosing scopes.
    enclosing: list[tuple[str, int]] = []
    pending_enclosing: str | None = None
    depth = 0
    lines = text.splitlines()

    for i, raw in enumerate(lines):
        line = _strip_line(raw)
        if line.lstrip().startswith("import "):
            imports.append(line.strip())

        if pending_enclosing is not None and "{" in line:
            enclosing.append((pending_enclosing, depth + 1))
            pending_enclosing = None

        m = _FUN_RE.match(line)
        if not m:
            em = _ENCLOSING_RE.match(line)
            if em:
                if "{" in line:
                    enclosing.append((em.group(1), depth + 1))
                    pending_enclosing = None
                else:
                    pending_enclosing = em.group(1)
            depth += line.count("{") - line.count("}")
            depth = max(depth, 0)
            while enclosing and depth < enclosing[-1][1]:
                enclosing.pop()
            continue

        prefix, name, params_str, ret = m.group(1), m.group(2), m.group(3), m.group(4) or ""
        modifiers = set(prefix.split())
        scope_names = [entry[0] for entry in enclosing]
        qualname = ".".join([*scope_names, name]) if scope_names else name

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
                    type_annotation=ptype,
                    has_untrusted_shape=has_untrusted,
                )
            )

        body_lines = [raw]
        clean_body_lines = [line]
        brace_depth = line.count("{") - line.count("}")
        end = i
        if brace_depth == 0 and "{" not in line and "=" not in line and i + 1 < len(lines):
            next_clean = _strip_line(lines[i + 1])
            if next_clean.lstrip().startswith("{"):
                end = i + 1
                body_lines.append(lines[end])
                clean_body_lines.append(next_clean)
                brace_depth += next_clean.count("{") - next_clean.count("}")
        while brace_depth > 0 and end + 1 < len(lines):
            end += 1
            body_lines.append(lines[end])
            c = _strip_line(lines[end])
            clean_body_lines.append(c)
            brace_depth += c.count("{") - c.count("}")

        clean_body = "\n".join(clean_body_lines)
        comp = 1 + len(_BRANCH_RE.findall(clean_body))
        target_id = f"{sf.rel_path}:{qualname}"

        callees: list[str] = []
        seen_callees: set[str] = set()
        for offset, clean_ln in enumerate(clean_body_lines):
            for cm in _CALL_RE.finditer(clean_ln):
                callee = cm.group(1)
                if callee in _KEYWORDS or (offset == 0 and callee == name):
                    continue
                if callee not in seen_callees:
                    seen_callees.add(callee)
                    callees.append(callee)
                raw_calls.append((target_id, callee, i + offset + 1, sf.is_test_file))

        symbols.append(
            SymbolNode(
                target_id=target_id,
                language="kotlin",
                file_path=sf.rel_path,
                abs_path=sf.abs_path,
                name=name,
                qualname=qualname,
                kind="method" if scope_names else "function",
                signature=raw.strip(),
                parameters=params,
                return_type=ret,
                start_line=i + 1,
                end_line=end + 1,
                source_code="\n".join(body_lines),
                imports=list(imports),
                callee_names=callees,
                is_exported="private" not in modifiers,
                is_test_file=sf.is_test_file,
                is_async="suspend" in modifiers,
                has_unsafe=False,
                complexity_proxy=comp,
                loc=end - i + 1,
            )
        )

        depth += line.count("{") - line.count("}")
        depth = max(depth, 0)
        while enclosing and depth < enclosing[-1][1]:
            enclosing.pop()

    return symbols, raw_calls
