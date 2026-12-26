from __future__ import annotations

import re
from typing import Any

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
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")

_TS_CLASS_TYPES = frozenset(
    {
        "class_declaration",
        "struct_declaration",
        "actor_declaration",
        "enum_declaration",
        "extension_declaration",
        "protocol_declaration",
    }
)
_TS_PARAM_TYPES = frozenset({"parameter", "function_parameter"})

_ts_parser: Any = None
_ts_load_attempted = False


def _get_ts_parser() -> Any:
    """Return a cached tree-sitter Swift parser, or None if unavailable."""
    global _ts_parser, _ts_load_attempted
    if not _ts_load_attempted:
        _ts_load_attempted = True
        try:
            import tree_sitter_swift
            from tree_sitter import Language, Parser

            _ts_parser = Parser(Language(tree_sitter_swift.language()))
        except Exception:
            _ts_parser = None
    return _ts_parser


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


def _extract_swift_symbols_regex(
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


# ---------------------------------------------------------------------------
# tree-sitter primary extractor
# ---------------------------------------------------------------------------


def _node_text(node: Any, src_bytes: bytes) -> str:
    return src_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _ts_class_name(node: Any, src_bytes: bytes) -> str | None:
    for child in node.children:
        if child.type in ("type_identifier", "user_type", "simple_identifier"):
            m = _IDENT_RE.search(_node_text(child, src_bytes))
            if m:
                return m.group(0)
            return None
    return None


def _ts_function_name(fn: Any, src_bytes: bytes) -> str | None:
    name_node = fn.child_by_field_name("name")
    if name_node is None:
        name_node = next((c for c in fn.children if c.type == "simple_identifier"), None)
    if name_node is None:
        return None
    m = _IDENT_RE.search(_node_text(name_node, src_bytes))
    return m.group(0) if m else None


def _ts_body(fn: Any) -> Any:
    body = fn.child_by_field_name("body")
    if body is None:
        body = next((c for c in fn.children if c.type == "function_body"), None)
    return body


def _ts_param_nodes(fn: Any) -> list[Any]:
    nodes: list[Any] = []
    for child in fn.children:
        if child.type in _TS_PARAM_TYPES:
            nodes.append(child)
        elif child.type == "function_value_parameters":
            nodes.extend(c for c in child.children if c.type in _TS_PARAM_TYPES)
    return nodes


def _ts_parse_param(node: Any, src_bytes: bytes) -> ParameterInfo | None:
    raw = _node_text(node, src_bytes).strip()
    head, sep, type_part = raw.partition(":")
    type_text = type_part.strip().rstrip(",").strip() if sep else ""
    candidates = [tok for tok in head.split() if tok != "_"]
    if not candidates:
        return None
    name = candidates[-1]
    has_untrusted = bool(
        _UNTRUSTED_TYPE_RE.search(type_text) or _UNTRUSTED_NAME_RE.search(name)
    )
    return ParameterInfo(
        name=name,
        type_annotation=type_text or "Unknown",
        has_untrusted_shape=has_untrusted,
    )


def _ts_collect_calls(body: Any, src_bytes: bytes) -> list[tuple[str, int]]:
    """Return (callee_name, line_1based) for call_expression nodes in document order."""
    found: list[tuple[str, int]] = []
    stack: list[Any] = [body]
    while stack:
        node = stack.pop()
        if node.type == "call_expression" and node.children:
            callee_text = _node_text(node.children[0], src_bytes)
            idents = _IDENT_RE.findall(callee_text)
            if idents:
                found.append((idents[-1], node.start_point[0] + 1))
        stack.extend(reversed(node.children))
    return found


def _extract_swift_symbols_treesitter(
    parser: Any, sf: SourceFile, text: str
) -> tuple[list[SymbolNode], list[tuple[str, str, int, bool]]]:
    src_bytes = text.encode("utf-8")
    tree = parser.parse(src_bytes)
    root = tree.root_node
    lines = text.splitlines()

    symbols: list[SymbolNode] = []
    raw_calls: list[tuple[str, str, int, bool]] = []
    imports: list[str] = []

    # Pre-order DFS in document order; each entry carries its enclosing scope.
    stack: list[tuple[Any, tuple[str, ...]]] = [(root, ())]
    while stack:
        node, scope = stack.pop()

        if node.type == "import_declaration":
            imp = _IMPORT_RE.match(_node_text(node, src_bytes).strip())
            if imp:
                imports.append(imp.group(1))
            continue

        if node.type == "function_declaration":
            name = _ts_function_name(node, src_bytes)
            if name is None:
                continue
            start_line = node.start_point[0] + 1
            end_line = node.end_point[0] + 1
            body = _ts_body(node)
            body_start = body.start_byte if body is not None else node.end_byte
            header_text = src_bytes[node.start_byte : body_start].decode(
                "utf-8", errors="replace"
            )
            header_before_brace = header_text.split("{", 1)[0]
            prefix = re.split(r"\bfunc\b", header_before_brace, maxsplit=1)[0]
            modifiers = set(prefix.split())
            is_exported = "private" not in modifiers and "fileprivate" not in modifiers
            is_async = bool(re.search(r"\basync\b", header_before_brace))
            ret_m = re.search(r"->\s*([^\s{]+)", header_before_brace)
            return_type = ret_m.group(1) if ret_m else ""

            params = [
                p
                for p in (_ts_parse_param(c, src_bytes) for c in _ts_param_nodes(node))
                if p is not None
            ]

            source_code = _node_text(node, src_bytes)
            body_text = _node_text(body, src_bytes) if body is not None else ""

            qualname = ".".join([*scope, name]) if scope else name
            target_id = f"{sf.rel_path}:{qualname}"

            callees: list[str] = []
            seen: set[str] = set()
            if body is not None:
                for callee, line in _ts_collect_calls(body, src_bytes):
                    if callee in _KEYWORDS:
                        continue
                    if line == start_line and callee == name:
                        continue
                    if callee not in seen:
                        seen.add(callee)
                        callees.append(callee)
                    raw_calls.append((target_id, callee, line, sf.is_test_file))

            signature = lines[start_line - 1].strip() if start_line - 1 < len(lines) else ""

            symbols.append(
                SymbolNode(
                    target_id=target_id,
                    language="swift",
                    file_path=sf.rel_path,
                    abs_path=sf.abs_path,
                    name=name,
                    qualname=qualname,
                    kind="method" if scope else "function",
                    signature=signature,
                    parameters=params,
                    return_type=return_type,
                    start_line=start_line,
                    end_line=end_line,
                    source_code=source_code,
                    imports=list(imports),
                    callee_names=callees,
                    is_exported=is_exported,
                    is_test_file=sf.is_test_file,
                    is_async=is_async,
                    has_unsafe=bool(
                        re.search(r"\b(?:Unsafe\w*|withUnsafe\w*)\b", source_code)
                    ),
                    complexity_proxy=1 + len(_BRANCH_RE.findall(body_text)),
                    loc=end_line - start_line + 1,
                )
            )
            # Nested bodies are not descended into (matches regex baseline).
            continue

        child_scope = scope
        if node.type in _TS_CLASS_TYPES:
            cls_name = _ts_class_name(node, src_bytes)
            if cls_name:
                child_scope = (*scope, cls_name)

        stack.extend((child, child_scope) for child in reversed(node.children))

    return symbols, raw_calls


def extract_swift_symbols(
    sf: SourceFile, text: str
) -> tuple[list[SymbolNode], list[tuple[str, str, int, bool]]]:
    """Extract Swift symbols, preferring tree-sitter and falling back to regex."""
    parser = _get_ts_parser()
    if parser is not None:
        try:
            return _extract_swift_symbols_treesitter(parser, sf, text)
        except Exception:
            pass
    return _extract_swift_symbols_regex(sf, text)