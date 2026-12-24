from __future__ import annotations

import re

from fuzzer_llm.ingestion.ckg_builder import ParameterInfo, SymbolNode
from fuzzer_llm.ingestion.scanner import SourceFile

_FUNC_RE = re.compile(
    r"^\s*(?:(?:public|private|internal|fileprivate|open|static|class|mutating|override)\s+)*"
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
    r"^\s*(?:public|private|internal|fileprivate|open|static|class\s+)*"
    r"(?:class|struct|enum|actor|extension)\s+([A-Za-z_][A-Za-z0-9_]*)"
)
_PREFIX_RE = re.compile(
    r"^\s*((?:(?:public|private|internal|fileprivate|open|static|class|mutating|override)\s+)+)"
)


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
        label: str | None = None
        if ":" in part:
            head, _, type_part = part.partition(":")
            type_part = type_part.strip()
        else:
            head = part
            type_part = ""
        tokens = head.split()
        name = tokens[-1] if len(tokens) >= 2 else tokens[0]
        if len(tokens) >= 2 and tokens[0] != name:
            label = tokens[0]
        if not name:
            continue
        has_untrusted = bool(
            _UNTRUSTED_TYPE_RE.search(type_part)
            or _UNTRUSTED_NAME_RE.search(name)
        )
        params.append(
            ParameterInfo(
                name=name,
                label=label,
                type=type_part or "Unknown",
                has_untrusted_shape=has_untrusted,
            )
        )
    return params


def _find_callees(body: str) -> list[str]:
    callees: list[str] = []
    seen: set[str] = set()
    for line in body.splitlines():
        clean = _strip_line(line)
        for m in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", clean):
            word = m.group(1)
            if word in _KEYWORDS or word in seen:
                continue
            seen.add(word)
            callees.append(word)
    return callees


def extract_swift_symbols(
    sf: SourceFile, text: str
) -> tuple[list[SymbolNode], list[tuple[str, str, int, bool]]]:
    symbols: list[SymbolNode] = []
    raw_calls: list[tuple[str, str, int, bool]] = []
    imports: list[str] = []
    enclosing: str | None = None
    depth = 0
    lines = text.splitlines()

    for i, raw_line in enumerate(lines):
        clean = _strip_line(raw_line)

        imp = _IMPORT_RE.match(clean)
        if imp:
            imports.append(imp.group(1))

        cls = _CLS_RE.match(clean)
        if cls:
            enclosing = cls.group(1)

        fm = _FUNC_RE.match(raw_line)
        if fm:
            name, params_str, ret = fm.group(1), fm.group(2), fm.group(3) or ""
            body_lines: list[str] = []
            brace_depth = depth
            end = i
            for j in range(i, len(lines)):
                brace_depth += lines[j].count("{") - lines[j].count("}")
                body_lines.append(lines[j])
                if brace_depth <= depth:
                    end = j
                    break
            body = "\n".join(body_lines)
            qualname = f"{enclosing}.{name}" if enclosing else name
            m_prefix = _PREFIX_RE.match(raw_line)
            prefix = m_prefix.group(1).split() if m_prefix else []
            is_exported = "private" not in prefix and "fileprivate" not in prefix
            comp = body.count("\n") + 1
            node = SymbolNode(
                target_id=f"{sf.rel_path}:{qualname}",
                language="swift",
                file_path=sf.rel_path,
                abs_path=sf.abs_path,
                name=name,
                qualname=qualname,
                kind="method" if enclosing else "function",
                signature=raw_line.strip(),
                parameters=_parse_params(params_str),
                return_type=ret,
                start_line=i + 1,
                end_line=end + 1,
                source_code=body,
                imports=imports,
                callee_names=_find_callees(body),
                is_exported=is_exported,
                is_test_file=sf.is_test_file,
                is_async="async" in raw_line,
                has_unsafe=bool(re.search(r"Unsafe|withUnsafe", body)),
                complexity_proxy=comp,
                loc=end - i + 1,
            )
            symbols.append(node)

            for j in range(i, end + 1):
                for m in re.finditer(
                    r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", _strip_line(lines[j])
                ):
                    word = m.group(1)
                    if word not in _KEYWORDS:
                        raw_calls.append(
                            (node.target_id, word, j + 1, sf.is_test_file)
                        )

            depth += raw_line.count("{") - raw_line.count("}")
            depth = max(depth, 0)
            continue

        depth += clean.count("{") - clean.count("}")
        depth = max(depth, 0)

    return symbols, raw_calls
