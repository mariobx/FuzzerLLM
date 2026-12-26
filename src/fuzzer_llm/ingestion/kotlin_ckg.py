"""Kotlin symbol extraction for the CKG builder."""
from __future__ import annotations

import re
from typing import Any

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


# ---------------------------------------------------------------------------
# AST plumbing (tree-sitter-kotlin) — lazily initialised, tolerant to absence
# ---------------------------------------------------------------------------
_TS_PARSER: Any = None
_TS_LANG: Any = None
_TS_INIT_DONE = False


def _get_parser() -> Any:
    """Return a configured tree-sitter Parser for Kotlin, or None if unavailable."""
    global _TS_PARSER, _TS_LANG, _TS_INIT_DONE
    if _TS_INIT_DONE:
        return _TS_PARSER
    _TS_INIT_DONE = True
    try:
        import tree_sitter_kotlin as _ts_kotlin
        from tree_sitter import Language, Parser
    except Exception:
        return None
    try:
        _TS_LANG = Language(_ts_kotlin.language())
        _TS_PARSER = Parser(_TS_LANG)
        return _TS_PARSER
    except Exception:
        try:
            # Some tree-sitter versions accept the capsule directly.
            _TS_PARSER = Parser()
            _TS_PARSER.set_language(_ts_kotlin.language())  # type: ignore[attr-defined]
            return _TS_PARSER
        except Exception:
            _TS_PARSER = None
            return None


def _node_text(node: Any) -> str:
    """Decode a tree-sitter node's source text."""
    try:
        data = node.text
    except Exception:
        return ""
    if data is None:
        return ""
    if isinstance(data, bytes):
        try:
            return data.decode("utf-8", errors="replace")
        except Exception:
            return ""
    return str(data)


def _walk(node: Any):
    """Depth-first traversal of a tree-sitter node."""
    stack = [node]
    while stack:
        cur = stack.pop()
        yield cur
        try:
            children = list(cur.children)
        except Exception:
            children = []
        for child in reversed(children):
            stack.append(child)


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


def _param_info(pname: str, ptype: str) -> ParameterInfo:
    has_untrusted = bool(
        _UNTRUSTED_TYPE.search(ptype) or _UNTRUSTED_NAME.search(pname)
    )
    return ParameterInfo(
        name=pname,
        type_annotation=ptype,
        has_untrusted_shape=has_untrusted,
    )


def _parse_param_text(param_text: str) -> ParameterInfo:
    """Parse a rendered `name: type` parameter string into ParameterInfo."""
    raw = param_text.strip()
    # Strip common modifiers.
    for mod in ("vararg", "noinline", "crossinline", "val", "var"):
        if raw.startswith(mod + " "):
            raw = raw[len(mod) + 1 :].strip()
    parts = raw.split(":", 1)
    pname = parts[0].strip()
    ptype = parts[1].strip() if len(parts) > 1 else ""
    # Trim default values.
    if "=" in ptype:
        ptype = ptype.split("=", 1)[0].strip()
    return _param_info(pname, ptype)


def _find_child(node: Any, *types: str) -> Any:
    try:
        children = list(node.children)
    except Exception:
        return None
    for child in children:
        if getattr(child, "type", None) in types:
            return child
    return None


def _children_of_type(node: Any, *types: str) -> list[Any]:
    try:
        children = list(node.children)
    except Exception:
        return []
    return [c for c in children if getattr(c, "type", None) in types]


def _extract_function_name(fn_node: Any) -> str | None:
    """Return the function's own identifier, ignoring extension receivers."""
    try:
        children = list(fn_node.children)
    except Exception:
        return None
    # Look for a direct identifier child immediately before
    # function_value_parameters.
    for idx, child in enumerate(children):
        if getattr(child, "type", None) == "identifier":
            # Ensure it's not part of an extension receiver (`String.foo`).
            prev = children[idx - 1] if idx > 0 else None
            if prev is not None and getattr(prev, "type", None) == ".":
                continue
            # Also check the next non-trivial sibling is function_value_parameters
            # or type parameters; this distinguishes the real name.
            for nxt in children[idx + 1 :]:
                ntype = getattr(nxt, "type", None)
                if ntype in ("function_value_parameters", "type_parameters"):
                    return _node_text(child)
                if ntype is not None and ntype != "type_parameters":
                    break
    # Fallback: last identifier before function_value_parameters.
    param_idx = -1
    for idx, child in enumerate(children):
        if getattr(child, "type", None) == "function_value_parameters":
            param_idx = idx
            break
    if param_idx > 0:
        for child in reversed(children[:param_idx]):
            if getattr(child, "type", None) == "identifier":
                return _node_text(child)
    return None


def _extract_return_type(fn_node: Any) -> str:
    """Return the declared return type text, if any."""
    try:
        children = list(fn_node.children)
    except Exception:
        return ""
    for idx, child in enumerate(children):
        if getattr(child, "type", None) == "user_type" and idx > 0 and getattr(children[idx - 1], "type", None) == ":":
                return _node_text(child)
    # Function with explicit return type can also use `type_parameters` / `:`.
    text = _node_text(fn_node)
    m = re.search(r"\)\s*:\s*([^\s{=]+)", text)
    if m:
        return m.group(1)
    return ""


def _collect_calls_from_body(body_node: Any) -> list[str]:
    """Collect callee identifier names from call_expression nodes."""
    callees: list[str] = []
    seen: set[str] = set()
    for node in _walk(body_node):
        if getattr(node, "type", None) != "call_expression":
            continue
        name = _resolve_callee_name(node)
        if name and name not in seen and name not in _KEYWORDS:
            seen.add(name)
            callees.append(name)
    return callees


def _resolve_callee_name(call_node: Any) -> str | None:
    """Resolve a call_expression's callee name."""
    try:
        children = list(call_node.children)
    except Exception:
        return None
    # Case 1: direct identifier before value_arguments.
    for idx, child in enumerate(children):
        ctype = getattr(child, "type", None)
        if ctype == "value_arguments":
            # Look backward for identifier.
            for prev in reversed(children[:idx]):
                ptype = getattr(prev, "type", None)
                if ptype == "identifier":
                    return _node_text(prev)
                if ptype == "navigation_expression":
                    return _trailing_nav_identifier(prev)
            break
    # Case 2: navigation_expression directly among children.
    for child in children:
        if getattr(child, "type", None) == "navigation_expression":
            name = _trailing_nav_identifier(child)
            if name:
                return name
    # Fallback: look for identifier in the first child position.
    if children and getattr(children[0], "type", None) == "identifier":
        return _node_text(children[0])
    return None


def _trailing_nav_identifier(nav_node: Any) -> str | None:
    """Return the trailing identifier inside navigation_expression -> navigation_suffix."""
    result: str | None = None
    for node in _walk(nav_node):
        ntype = getattr(node, "type", None)
        if ntype == "navigation_suffix":
            try:
                sub_children = list(node.children)
            except Exception:
                continue
            for sc in sub_children:
                if getattr(sc, "type", None) in ("identifier", "simple_identifier"):
                    result = _node_text(sc)
    return result


def _call_name(cnode: Any, src_bytes: bytes | None = None) -> str | None:
    """Extract the callee identifier for a call_expression.

    In tree-sitter-kotlin, `url.trim()` parses as a `call_expression` whose
    first child is a `navigation_expression` (`url.trim`) followed by
    `call_suffix`/`value_arguments`. Bare calls (`decodeHeader(...)`) have an
    identifier as the first child. We inspect the callee expression before
    `call_suffix`/`value_arguments` and take the trailing identifier of its
    text so both forms are captured.
    """
    try:
        children = list(cnode.children)
    except Exception:
        return None
    if not children:
        return None

    callee_node: Any = None
    for child in children:
        ctype = getattr(child, "type", None)
        if ctype in ("call_suffix", "value_arguments"):
            break
        if ctype is None:
            continue
        callee_node = child
        break

    if callee_node is None:
        callee_node = children[0]

    callee_text = _node_text(callee_node)
    if not callee_text and src_bytes is not None:
        try:
            start = callee_node.start_byte
            end = callee_node.end_byte
            callee_text = src_bytes[start:end].decode("utf-8", errors="replace")
        except Exception:
            callee_text = ""
    if not callee_text:
        return None

    identifiers = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", callee_text)
    if not identifiers:
        return None
    return identifiers[-1]


def _extract_ast_symbols(
    sf: SourceFile, text: str
) -> tuple[list[SymbolNode], list[tuple[str, str, int, bool]]] | None:
    """Extract symbols using tree-sitter-kotlin AST. Returns None on failure."""
    parser = _get_parser()
    if parser is None:
        return None
    try:
        tree = parser.parse(text.encode("utf-8"))
    except Exception:
        return None
    if tree is None:
        return None
    root = getattr(tree, "root_node", None)
    if root is None:
        return None

    src_bytes = text.encode("utf-8")
    symbols: list[SymbolNode] = []
    raw_calls: list[tuple[str, str, int, bool]] = []
    lines = text.splitlines()

    for fn in _walk(root):
        if getattr(fn, "type", None) != "function_declaration":
            continue
        start_line = fn.start_point[0] + 1
        end_line = fn.end_point[0] + 1
        start_row = fn.start_point[0]
        end_row = fn.end_point[0]

        name = _extract_function_name(fn)
        if not name:
            continue

        # Header modifiers / async detection.
        header_text = _node_text(fn)
        before_fun = header_text.split("fun", 1)[0] if "fun" in header_text else ""
        is_async = "suspend" in before_fun
        is_exported = "private" not in before_fun

        # Parameters.
        params: list[ParameterInfo] = []
        params_node = _find_child(fn, "function_value_parameters")
        if params_node is not None:
            for pnode in _children_of_type(params_node, "parameter"):
                params.append(_parse_param_text(_node_text(pnode)))

        ret_type = _extract_return_type(fn)

        # Enclosing container / qualname.
        qual_parts: list[str] = []
        parent = fn.parent
        while parent is not None and getattr(parent, "type", None) is not None:
            ptype = parent.type
            if ptype in ("class_declaration", "object_declaration", "interface_declaration"):
                cname = _find_class_name(parent)
                if cname:
                    qual_parts.insert(0, cname)
            parent = parent.parent
        qualname = ".".join([*qual_parts, name]) if qual_parts else name
        target_id = f"{sf.rel_path}:{qualname}"

        # Body / calls / complexity.
        body_node = _find_child(fn, "function_body")
        body_text = ""
        callees: list[str] = []
        if body_node is not None:
            body_text = _node_text(body_node)
            seen: set[str] = set()
            for cnode in _walk(body_node):
                if getattr(cnode, "type", None) != "call_expression":
                    continue
                cname = _call_name(cnode, src_bytes)
                if cname and cname not in seen and cname not in _KEYWORDS:
                    seen.add(cname)
                    callees.append(cname)
            comp = 1 + len(_BRANCH_RE.findall(body_text))
        else:
            comp = 1

        source_code = "\n".join(lines[start_row : end_row + 1])

        for callee in callees:
            raw_calls.append((target_id, callee, start_line, sf.is_test_file))

        symbols.append(
            SymbolNode(
                target_id=target_id,
                language="kotlin",
                file_path=sf.rel_path,
                abs_path=sf.abs_path,
                name=name,
                qualname=qualname,
                kind="function",
                                signature=f"fun {name}(" + ", ".join(f"{p.name}: {p.type_annotation}" for p in params) + ")" + (f": {ret_type}" if ret_type else ""),
start_line=start_line,
                end_line=end_line,
                parameters=params,
                return_type=ret_type,
                is_async=is_async,
                is_exported=is_exported,
                is_test_file=sf.is_test_file,
                has_unsafe=any(p.has_untrusted_shape for p in params),
                complexity_proxy=comp,
                loc=max(1, end_line - start_line + 1),
                callee_names=callees,
                source_code=source_code,
                lsp_resolved=False,
            )
        )

    return symbols, raw_calls


def _find_class_name(cls_node: Any) -> str | None:
    """Return the declared name identifier of a class/object/interface node."""
    try:
        children = list(cls_node.children)
    except Exception:
        return None
    for child in children:
        if getattr(child, "type", None) in ("identifier", "type_identifier", "simple_identifier"):
            return _node_text(child)
    return None


def _fallback_regex_symbols(
    sf: SourceFile, text: str
) -> tuple[list[SymbolNode], list[tuple[str, str, int, bool]]]:
    """Regex-based fallback when tree-sitter-kotlin is unavailable."""
    symbols: list[SymbolNode] = []
    raw_calls: list[tuple[str, str, int, bool]] = []
    lines = text.splitlines()
    enclosing: str | None = None
    i = 0
    while i < len(lines):
        line = _strip_line(lines[i])
        em = _ENCLOSING_RE.match(line)
        if em:
            enclosing = em.group(1)
        fm = _FUN_RE.match(line)
        if not fm:
            i += 1
            continue
        mods, fname, params_text, ret = fm.group(1), fm.group(2), fm.group(3), fm.group(4) or ""
        start = i
        # Find end of function by scanning braces.
        depth = 0
        end = i
        body_lines: list[str] = []
        for j in range(i, len(lines)):
            cur = _strip_line(lines[j])
            for ch in cur:
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
            if j == i and "{" not in cur and "}" not in cur:
                body_lines.append(cur)
                end = j
                continue
            body_lines.append(cur)
            end = j
            if depth <= 0:
                break
        body_text = "\n".join(body_lines)
        params: list[ParameterInfo] = []
        if params_text:
            for raw in params_text.split(","):
                if raw.strip():
                    params.append(_parse_param_text(raw))
        callees: list[str] = []
        seen: set[str] = set()
        for m in _CALL_RE.finditer(body_text):
            cname = m.group(1)
            if cname in _KEYWORDS or cname in seen:
                continue
            seen.add(cname)
            callees.append(cname)
        qualname = f"{enclosing}.{fname}" if enclosing else fname
        target_id = f"{sf.rel_path}:{qualname}"
        is_async = "suspend" in mods
        is_exported = "private" not in mods
        comp = 1 + len(_BRANCH_RE.findall(body_text))
        source_code = "\n".join(lines[start : end + 1])
        for callee in callees:
            raw_calls.append((target_id, callee, start + 1, sf.is_test_file))
        symbols.append(
            SymbolNode(
                target_id=target_id,
                language="kotlin",
                file_path=sf.rel_path,
                abs_path=sf.abs_path,
                name=fname,
                qualname=qualname,
                kind="function",
                                signature=f"fun {fname}(" + ", ".join(f"{p.name}: {p.type_annotation}" for p in params) + ")" + (f": {ret}" if ret else ""),
start_line=start + 1,
                end_line=end + 1,
                parameters=params,
                return_type=ret,
                is_async=is_async,
                is_exported=is_exported,
                is_test_file=sf.is_test_file,
                has_unsafe=any(p.has_untrusted_shape for p in params),
                complexity_proxy=comp,
                loc=max(1, end - start + 1),
                callee_names=callees,
                source_code=source_code,
                lsp_resolved=False,
            )
        )
        i = end + 1
    return symbols, raw_calls


def extract_kotlin_symbols(
    sf: SourceFile, text: str
) -> tuple[list[SymbolNode], list[tuple[str, str, int, bool]]]:
    """Extract Kotlin symbols and raw call edges from source text."""
    try:
        ast_result = _extract_ast_symbols(sf, text)
    except Exception:
        ast_result = None
    if ast_result is not None:
        return ast_result
    return _fallback_regex_symbols(sf, text)