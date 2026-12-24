from __future__ import annotations

import re

from fuzzer_llm.ingestion.ckg_models import ParameterInfo, SymbolNode
from fuzzer_llm.ingestion.scanner import SourceFile

_FUNC_RE = re.compile(
    r"^\s*((?:(?:public|private|internal|fileprivate|open|static|class|mutating|override|nonisolated)\s+)*)"
    r"func\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]+>)?\s*\(([^)]*)\)"
    r"(?:\s*(?:async|throws|rethrows))*\s*(?:->\s*([^\s{]+))?"
)
_UNTRUSTED_TYPE_RE = re.compile(r"Data|String|Substring|Unsafe\w*Pointer|\[\s*UInt8\s*\]")
_UNTRUSTED_NAME_RE = re.compile(
    r"data|buf|payload|raw|input|text|src|blob|chunk", re.IGNORECASE
)
_KEYWORDS = {"if", "guard", "for", "while", "switch", "catch", "return", "func"}
_IMPORT_RE = re.compile(r"^\s*import\s+([A-Za-z_][A-Za-z0-9_.]*)")
_CLS_RE = re.compile(
    r"^\s*(?:(?:public|private|internal|fileprivate|open|final|indirect|nonisolated)\s+)*"
    r"(?:class|struct|enum|actor|extension)\s+([A-Za-z_][A-Za-z0-9_]*)"
)
_CALL_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(")
_BRANCH_RE = re.compile(r"\b(?:if|guard|for|while|switch|case|catch)\b|&&|\|\|")


def _strip_line(line: str) -> str:
    """Remove string literals and trailing // comments from a line."""
    out: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        c = line[i]
        if c == '"':
            j = i + 1
            while j < n:
                if line[j] == "\\":
                    j += 2
                    continue
                if line[j] == '"':
                    break
                j += 1
            i = j + 1
            continue
        if c == "/" and i + 1 < n and line[i + 1] == "/":
            break
        out.append(c)
        i += 1
    return "".join(out)


def _parse_params(param_str: str) -> list[ParameterInfo]:
    params: list[ParameterInfo] = []
    for raw in param_str.split(","):
        part = raw.strip()
        if not part or part == "_":
            continue
        if ":" in part:
            head, _, type_part = part.partition(":")
            type_part = type_part.strip()
        else:
            head = part
            type_part = ""
        tokens = head.split()
        name = tokens[-1] if len(tokens) >= 2 else tokens[0]
        if not name:
            continue
        has_untrusted = bool(
            _UNTRUSTED_TYPE_RE.search(type_part)
            or _UNTRUSTED_NAME_RE.search(name)
        )
        params.append(
            ParameterInfo(
                name=name,
                type_annotation=type_part or "Unknown",
                has_untrusted_shape=has_untrusted,
            )
        )
    return params


def extract_swift_symbols(
    sf: SourceFile, text: str
) -> tuple[list[SymbolNode], list[tuple[str, str, int, bool]]]:
    symbols: list[SymbolNode] = []
    raw_calls: list[tuple[str, str, int, bool]] = []
    imports: list[str] = []
    # Stack of (type_name, open_brace_depth) for active enclosing types.
    enclosing: list[tuple[str, int]] = []
    pending_enclosing: str | None = None
    depth = 0
    lines = text.splitlines()

    for i, raw_line in enumerate(lines):
        clean = _strip_line(raw_line)

        imp = _IMPORT_RE.match(clean)
        if imp:
            imports.append(imp.group(1))

        if pending_enclosing is not None and "{" in clean:
            enclosing.append((pending_enclosing, depth + 1))
            pending_enclosing = None

        fm = _FUNC_RE.match(clean)
        if fm:
            prefix_str, name, params_str, ret = (
                fm.group(1),
                fm.group(2),
                fm.group(3),
                fm.group(4) or "",
            )
            body_lines: list[str] = []
            clean_body_lines: list[str] = []
            brace_depth = depth
            end = i
            saw_open = False
            for j in range(i, len(lines)):
                cj = _strip_line(lines[j])
                if "{" in cj:
                    saw_open = True
                brace_depth += cj.count("{") - cj.count("}")
                body_lines.append(lines[j])
                clean_body_lines.append(cj)
                end = j
                if saw_open and brace_depth <= depth:
                    break
            body = "\n".join(body_lines)
            clean_body = "\n".join(clean_body_lines)
            scope_names = [entry[0] for entry in enclosing]
            qualname = ".".join([*scope_names, name]) if scope_names else name
            modifiers = set(prefix_str.split())
            is_exported = "private" not in modifiers and "fileprivate" not in modifiers
            header_clean = clean.split("{", 1)[0]
            is_async = bool(re.search(r"\basync\b", header_clean))
            comp = 1 + len(_BRANCH_RE.findall(clean_body))

            callees: list[str] = []
            seen_callees: set[str] = set()
            target_id = f"{sf.rel_path}:{qualname}"
            for offset, cj in enumerate(clean_body_lines):
                for cm in _CALL_RE.finditer(cj):
                    word = cm.group(1)
                    if word in _KEYWORDS or (offset == 0 and word == name):
                        continue
                    if word not in seen_callees:
                        seen_callees.add(word)
                        callees.append(word)
                    raw_calls.append((target_id, word, i + offset + 1, sf.is_test_file))

            node = SymbolNode(
                target_id=target_id,
                language="swift",
                file_path=sf.rel_path,
                abs_path=sf.abs_path,
                name=name,
                qualname=qualname,
                kind="method" if scope_names else "function",
                signature=raw_line.strip(),
                parameters=_parse_params(params_str),
                return_type=ret,
                start_line=i + 1,
                end_line=end + 1,
                source_code=body,
                imports=list(imports),
                callee_names=callees,
                is_exported=is_exported,
                is_test_file=sf.is_test_file,
                is_async=is_async,
                has_unsafe=bool(re.search(r"\b(?:Unsafe\w*|withUnsafe\w*)\b", clean_body)),
                complexity_proxy=comp,
                loc=end - i + 1,
            )
            symbols.append(node)

            depth += clean.count("{") - clean.count("}")
            depth = max(depth, 0)
            while enclosing and depth < enclosing[-1][1]:
                enclosing.pop()
            continue

        cls = _CLS_RE.match(clean)
        if cls:
            if "{" in clean:
                enclosing.append((cls.group(1), depth + 1))
                pending_enclosing = None
            else:
                pending_enclosing = cls.group(1)

        depth += clean.count("{") - clean.count("}")
        depth = max(depth, 0)
        while enclosing and depth < enclosing[-1][1]:
            enclosing.pop()

    return symbols, raw_calls
