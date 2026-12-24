"""Multi-language tree-sitter Code Knowledge Graph (CKG) builder.

Purely static parsing across Python, C, C++, Rust, Go, JavaScript, and
TypeScript. Never executes target code, never runs compilers, and makes zero
network requests.
"""

from __future__ import annotations

import re
from collections import defaultdict
from pathlib import Path
from typing import Literal

import tree_sitter_c
import tree_sitter_cpp
import tree_sitter_go
import tree_sitter_javascript
import tree_sitter_python
import tree_sitter_rust
import tree_sitter_typescript
from pydantic import BaseModel, Field
from tree_sitter import Language, Node, Parser

from fuzzer_llm.ingestion.scanner import LanguageId, SourceFile

__all__ = [
    "CodeKnowledgeGraph",
    "ParameterInfo",
    "SymbolNode",
    "UsageSnippet",
    "build_ckg",
]

_UNTRUSTED_TYPE_RE = re.compile(
    r"\b(?:bytes|str|bytearray|memoryview|string|Buffer|Uint8Array|Vec\s*<\s*u8\s*>)\b"
    r"|char\s*\*|uint8_t\s*\*|&\s*\[\s*u8\s*\]|&\s*str|\[\s*\]\s*byte",
    re.IGNORECASE,
)
_UNSAFE_C_RE = re.compile(r"\b(?:memcpy|memmove|strcpy|strncpy|strcat|sprintf|gets|reinterpret_cast)\b")
_IMPORT_NODE_TYPES = frozenset(
    {
        "import_statement",
        "import_from_statement",
        "preproc_include",
        "use_declaration",
        "import_declaration",
        "using_declaration",
    }
)
_COMPLEXITY_NODE_TYPES = frozenset(
    {
        "if_statement",
        "if_expression",
        "elif_clause",
        "for_statement",
        "for_in_statement",
        "for_expression",
        "while_statement",
        "while_expression",
        "match_statement",
        "match_expression",
        "switch_statement",
        "expression_switch_statement",
        "case_clause",
        "switch_case",
        "except_clause",
        "catch_clause",
        "conditional_expression",
        "ternary_expression",
    }
)
_CALL_NODE_TYPES = frozenset({"call", "call_expression"})
_MAX_HELPER_CONTEXT_CHARS = 6000
_MAX_SNIPPET_LINES = 25
_MAX_SNIPPETS_PER_SYMBOL = 5


class ParameterInfo(BaseModel):
    name: str
    type_annotation: str = ""
    has_untrusted_shape: bool = False


class SymbolNode(BaseModel):
    target_id: str
    language: LanguageId
    file_path: str
    abs_path: str
    name: str
    qualname: str
    kind: Literal["function", "method", "class_init"]
    signature: str
    parameters: list[ParameterInfo] = Field(default_factory=list)
    return_type: str = ""
    start_line: int
    end_line: int
    source_code: str
    imports: list[str] = Field(default_factory=list)
    callee_names: list[str] = Field(default_factory=list)
    is_exported: bool = True
    is_test_file: bool = False
    is_async: bool = False
    has_unsafe: bool = False
    complexity_proxy: int = 1
    loc: int = 1


class UsageSnippet(BaseModel):
    source_file: str
    caller_name: str
    line: int
    is_from_test: bool
    snippet: str


class CodeKnowledgeGraph(BaseModel):
    src_dir: str
    symbols: dict[str, SymbolNode] = Field(default_factory=dict)
    call_edges: list[tuple[str, str]] = Field(default_factory=list)
    usage_snippets: dict[str, list[UsageSnippet]] = Field(default_factory=dict)
    helper_context: dict[str, str] = Field(default_factory=dict)


def _get_parser(language: LanguageId, rel_path: str) -> Parser:
    if language == "ts":
        lang_ptr = (
            tree_sitter_typescript.language_tsx()
            if rel_path.endswith(".tsx")
            else tree_sitter_typescript.language_typescript()
        )
    else:
        module_map = {
            "python": tree_sitter_python,
            "c": tree_sitter_c,
            "cpp": tree_sitter_cpp,
            "rust": tree_sitter_rust,
            "go": tree_sitter_go,
            "js": tree_sitter_javascript,
        }
        lang_ptr = module_map[language].language()
    return Parser(Language(lang_ptr))


def _node_text(node: Node | None, src_bytes: bytes) -> str:
    if node is None:
        return ""
    return src_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _extract_c_func_name(declarator: Node | None, src_bytes: bytes) -> tuple[str, str]:
    """Return (name, qualname) from nested C/C++ declarators."""
    cur = declarator
    while cur is not None:
        if cur.type == "identifier":
            name = _node_text(cur, src_bytes)
            return name, name
        if cur.type == "field_identifier":
            name = _node_text(cur, src_bytes)
            return name, name
        if cur.type == "qualified_identifier":
            qual = _node_text(cur, src_bytes).replace("::", ".")
            return qual.split(".")[-1], qual
        if cur.type == "destructor_name":
            name = _node_text(cur, src_bytes)
            return name, name
        inner = cur.child_by_field_name("declarator")
        if inner is not None:
            cur = inner
            continue
        name_child = cur.child_by_field_name("name")
        if name_child is not None:
            cur = name_child
            continue
        break
    return "", ""


def _extract_callee_name(call_node: Node, src_bytes: bytes) -> str:
    fn = call_node.child_by_field_name("function")
    if fn is None:
        return ""
    txt = _node_text(fn, src_bytes).strip()
    if not txt:
        return ""
    # Normalize obj.method, mod::func, pkg.Func -> trailing identifier.
    parts = re.split(r"[.::]+|->", txt)
    name = parts[-1].strip() if parts else txt
    return name if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) else ""


def _extract_params(node: Node, language: LanguageId, src_bytes: bytes) -> list[ParameterInfo]:
    params_node = node.child_by_field_name("parameters")
    if params_node is None:
        decl = node.child_by_field_name("declarator")
        while decl is not None and decl.type != "function_declarator":
            decl = decl.child_by_field_name("declarator")
        if decl is not None:
            params_node = decl.child_by_field_name("parameters")
    if params_node is None:
        return []

    out: list[ParameterInfo] = []
    for child in params_node.named_children:
        if child.type in ("comment", "self_parameter", "line_comment", "block_comment"):
            continue
        raw = _node_text(child, src_bytes).strip()
        if not raw or raw in ("self", "cls", "this"):
            continue
        name_node = child.child_by_field_name("name") or child.child_by_field_name("pattern")
        if name_node is not None:
            pname = _node_text(name_node, src_bytes).strip().lstrip("*&")
        else:
            tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", raw)
            pname = tokens[-1] if tokens else raw
        type_node = child.child_by_field_name("type")
        type_ann = _node_text(type_node, src_bytes).strip() if type_node is not None else raw
        has_untrusted = bool(_UNTRUSTED_TYPE_RE.search(type_ann)) or bool(
            re.search(r"(?:data|buf|payload|raw|input|text|src|blob|chunk)", pname, re.IGNORECASE)
        )
        out.append(ParameterInfo(name=pname, type_annotation=type_ann, has_untrusted_shape=has_untrusted))
    return out


def _collect_complexity_and_calls(node: Node, src_bytes: bytes) -> tuple[int, list[tuple[str, int]]]:
    complexity = 1
    calls: list[tuple[str, int]] = []
    stack = [node]
    while stack:
        cur = stack.pop()
        if cur.type in _COMPLEXITY_NODE_TYPES:
            complexity += 1
        if cur.type in _CALL_NODE_TYPES:
            cname = _extract_callee_name(cur, src_bytes)
            if cname:
                calls.append((cname, cur.start_point[0] + 1))
        stack.extend(cur.children)
    return complexity, calls


def _extract_imports(root: Node, src_bytes: bytes) -> list[str]:
    imports: list[str] = []
    stack = [root]
    while stack:
        cur = stack.pop()
        if cur.type in _IMPORT_NODE_TYPES:
            line = _node_text(cur, src_bytes).strip().splitlines()[0]
            if line:
                imports.append(line)
            continue
        if cur.type in ("program", "module", "source_file", "translation_unit"):
            stack.extend(reversed(cur.children))
    return imports


def _is_exported(language: LanguageId, name: str, node: Node, parent: Node | None, src_bytes: bytes) -> bool:
    if language == "python":
        return not name.startswith("_") or name == "__init__"
    if language == "go":
        return bool(name) and name[0].isupper()
    if language == "rust":
        head = _node_text(node, src_bytes).split("{", 1)[0]
        return bool(re.search(r"\bpub\b", head))
    if language in ("c", "cpp"):
        head = _node_text(node, src_bytes).split("{", 1)[0]
        return not bool(re.search(r"\bstatic\b", head))
    if language in ("js", "ts"):
        if parent is not None and parent.type == "export_statement":
            return True
        if parent is not None and parent.parent is not None and parent.parent.type == "export_statement":
            return True
        return not name.startswith("_")
    return True


def _trim_snippet(lines: list[str], target_line_1based: int) -> str:
    idx = max(0, target_line_1based - 1)
    half = _MAX_SNIPPET_LINES // 2
    start = max(0, idx - half)
    end = min(len(lines), start + _MAX_SNIPPET_LINES)
    start = max(0, end - _MAX_SNIPPET_LINES)
    return "\n".join(lines[start:end])


def _extract_symbols_from_file(
    sf: SourceFile,
    src_bytes: bytes,
    root: Node,
) -> tuple[list[SymbolNode], list[tuple[str, str, int, bool]]]:
    """Return (symbols, raw_calls[(caller_tid, callee_name, line_1based, is_test)])."""
    text = src_bytes.decode("utf-8", errors="replace")
    lines = text.splitlines()
    imports = _extract_imports(root, src_bytes)
    symbols: list[SymbolNode] = []
    raw_calls: list[tuple[str, str, int, bool]] = []

    def emit_symbol(
        node: Node,
        name: str,
        qualname: str,
        kind: Literal["function", "method", "class_init"],
        parent: Node | None,
        *,
        force_exported: bool | None = None,
    ) -> None:
        if not name:
            return
        start_line = node.start_point[0] + 1
        end_line = node.end_point[0] + 1
        src_code = _node_text(node, src_bytes)
        sig_first = src_code.splitlines()[0].strip() if src_code else name
        sig = sig_first.rstrip("{").strip()
        params = _extract_params(node, sf.language, src_bytes)
        ret_node = node.child_by_field_name("return_type") or node.child_by_field_name("result")
        ret_type = _node_text(ret_node, src_bytes).strip().lstrip(":").strip()
        complexity, calls = _collect_complexity_and_calls(node, src_bytes)
        callee_names = sorted({c for c, _ in calls})
        header = src_code.split("{", 1)[0].split("\n", 1)[0]
        is_async = bool(re.search(r"\basync\b", header))
        has_unsafe = (sf.language == "rust" and "unsafe" in src_code) or (
            sf.language in ("c", "cpp") and bool(_UNSAFE_C_RE.search(src_code))
        )
        exported = (
            force_exported
            if force_exported is not None
            else _is_exported(sf.language, name, node, parent, src_bytes)
        )
        target_id = f"{sf.language}:{sf.rel_path}:{qualname}:{start_line}"
        symbols.append(
            SymbolNode(
                target_id=target_id,
                language=sf.language,
                file_path=sf.rel_path,
                abs_path=sf.abs_path,
                name=name,
                qualname=qualname,
                kind=kind,
                signature=sig[:300],
                parameters=params,
                return_type=ret_type,
                start_line=start_line,
                end_line=end_line,
                source_code=src_code,
                imports=imports,
                callee_names=callee_names,
                is_exported=exported,
                is_test_file=sf.is_test_file,
                is_async=is_async,
                has_unsafe=has_unsafe,
                complexity_proxy=complexity,
                loc=max(1, end_line - start_line + 1),
            )
        )
        for cname, cline in calls:
            raw_calls.append((target_id, cname, cline, sf.is_test_file))

    def walk(node: Node, parent: Node | None, scope: list[str]) -> None:
        ntype = node.type
        if sf.language == "python":
            if ntype == "class_definition":
                cname = _node_text(node.child_by_field_name("name"), src_bytes)
                for ch in node.children:
                    walk(ch, node, [*scope, cname] if cname else scope)
                return
            if ntype == "function_definition":
                name = _node_text(node.child_by_field_name("name"), src_bytes)
                qual = ".".join([*scope, name]) if scope else name
                kind: Literal["function", "method", "class_init"] = (
                    "class_init" if scope and name == "__init__" else ("method" if scope else "function")
                )
                emit_symbol(node, name, qual, kind, parent)
                return
        elif sf.language in ("c", "cpp"):
            if ntype in ("class_specifier", "struct_specifier"):
                cname = _node_text(node.child_by_field_name("name"), src_bytes)
                for ch in node.children:
                    walk(ch, node, [*scope, cname] if cname else scope)
                return
            if ntype == "function_definition":
                name, qual = _extract_c_func_name(node.child_by_field_name("declarator"), src_bytes)
                if scope and "." not in qual:
                    qual = ".".join([*scope, name])
                kind = "method" if ("." in qual or scope) else "function"
                emit_symbol(node, name, qual or name, kind, parent)
                return
        elif sf.language == "rust":
            if ntype in ("impl_item", "trait_item"):
                tname = _node_text(node.child_by_field_name("type") or node.child_by_field_name("name"), src_bytes)
                tname = re.sub(r"<.*>", "", tname).strip()
                for ch in node.children:
                    walk(ch, node, [*scope, tname] if tname else scope)
                return
            if ntype == "function_item":
                name = _node_text(node.child_by_field_name("name"), src_bytes)
                qual = ".".join([*scope, name]) if scope else name
                emit_symbol(node, name, qual, "method" if scope else "function", parent)
                return
        elif sf.language == "go":
            if ntype == "function_declaration":
                name = _node_text(node.child_by_field_name("name"), src_bytes)
                emit_symbol(node, name, name, "function", parent)
                return
            if ntype == "method_declaration":
                name = _node_text(node.child_by_field_name("name"), src_bytes)
                recv = _node_text(node.child_by_field_name("receiver"), src_bytes)
                m = re.search(r"\*?([A-Za-z_][A-Za-z0-9_]*)\s*\)$", recv.strip())
                rname = m.group(1) if m else ""
                qual = f"{rname}.{name}" if rname else name
                emit_symbol(node, name, qual, "method", parent)
                return
        elif sf.language in ("js", "ts"):
            if ntype == "class_declaration":
                cname = _node_text(node.child_by_field_name("name"), src_bytes)
                for ch in node.children:
                    walk(ch, node, [*scope, cname] if cname else scope)
                return
            if ntype == "function_declaration":
                name = _node_text(node.child_by_field_name("name"), src_bytes)
                emit_symbol(node, name, name, "function", parent)
                return
            if ntype == "method_definition":
                name = _node_text(node.child_by_field_name("name"), src_bytes)
                qual = ".".join([*scope, name]) if scope else name
                kind = "class_init" if name == "constructor" else "method"
                emit_symbol(node, name, qual, kind, parent)
                return
            if ntype == "variable_declarator":
                name_node = node.child_by_field_name("name")
                val_node = node.child_by_field_name("value")
                if name_node is not None and val_node is not None and val_node.type in (
                    "arrow_function",
                    "function_expression",
                ):
                    name = _node_text(name_node, src_bytes)
                    exported = parent is not None and parent.parent is not None and (
                        parent.parent.type == "export_statement"
                    )
                    emit_symbol(val_node, name, name, "function", parent, force_exported=exported or None)
                    return

        for ch in node.children:
            walk(ch, node, scope)

    walk(root, None, [])
    # Attach trimmed source lines map only during snippet construction via caller
    _ = lines
    return symbols, raw_calls


def _build_helper_context(
    symbol: SymbolNode,
    callee_ids: list[str],
    symbols_by_id: dict[str, SymbolNode],
    snippets: list[UsageSnippet],
) -> str:
    sections: list[str] = []
    if symbol.imports:
        sections.append("# Imports\n" + "\n".join(symbol.imports[:20]))
    if callee_ids:
        callee_sigs = [
            f"- {symbols_by_id[cid].signature}"
            for cid in callee_ids[:3]
            if cid in symbols_by_id
        ]
        if callee_sigs:
            sections.append("# Direct Callees\n" + "\n".join(callee_sigs))
    if snippets:
        snip_blocks = [
            f"# Usage ({'test' if s.is_from_test else 'caller'}: {s.source_file}:{s.line})\n{s.snippet}"
            for s in snippets[:3]
        ]
        sections.append("\n\n".join(snip_blocks))
    return "\n\n".join(sections)[:_MAX_HELPER_CONTEXT_CHARS]


def build_ckg(src_dir: Path, files: list[SourceFile]) -> CodeKnowledgeGraph:
    """Build a static Code Knowledge Graph across all discovered source files."""
    graph = CodeKnowledgeGraph(src_dir=str(src_dir))
    file_lines_map: dict[str, list[str]] = {}
    all_raw_calls: list[tuple[str, str, int, bool]] = []

    for sf in files:
        try:
            src_bytes = Path(sf.abs_path).read_bytes()
        except OSError:
            continue
        file_lines_map[sf.rel_path] = src_bytes.decode("utf-8", errors="replace").splitlines()
        if sf.language == "kotlin":
            from fuzzer_llm.ingestion.kotlin_ckg import extract_kotlin_symbols

            syms, calls = extract_kotlin_symbols(sf, src_bytes.decode("utf-8", errors="replace"))
        elif sf.language == "swift":
            from fuzzer_llm.ingestion.swift_ckg import extract_swift_symbols

            syms, calls = extract_swift_symbols(sf, src_bytes.decode("utf-8", errors="replace"))
        else:
            parser = _get_parser(sf.language, sf.rel_path)
            tree = parser.parse(src_bytes)
            syms, calls = _extract_symbols_from_file(sf, src_bytes, tree.root_node)
        for sym in syms:
            graph.symbols[sym.target_id] = sym
        all_raw_calls.extend(calls)

    # Index symbols by bare name for edge & usage snippet resolution.
    by_name: dict[str, list[str]] = defaultdict(list)
    for tid, sym in graph.symbols.items():
        by_name[sym.name].append(tid)

    edges_set: set[tuple[str, str]] = set()
    outgoing: dict[str, list[str]] = defaultdict(list)
    snippets_by_target: dict[str, list[UsageSnippet]] = defaultdict(list)

    for caller_tid, callee_name, cline, is_test in all_raw_calls:
        caller_sym = graph.symbols.get(caller_tid)
        if caller_sym is None:
            continue
        targets = by_name.get(callee_name, [])
        for callee_tid in targets:
            if callee_tid == caller_tid:
                continue
            edge = (caller_tid, callee_tid)
            if edge not in edges_set:
                edges_set.add(edge)
                outgoing[caller_tid].append(callee_tid)
            lines = file_lines_map.get(caller_sym.file_path, [])
            snippet_text = _trim_snippet(lines, cline)
            if snippet_text:
                snippets_by_target[callee_tid].append(
                    UsageSnippet(
                        source_file=caller_sym.file_path,
                        caller_name=caller_sym.qualname,
                        line=cline,
                        is_from_test=is_test,
                        snippet=snippet_text,
                    )
                )

    graph.call_edges = sorted(edges_set)
    for tid, snips in snippets_by_target.items():
        ordered = sorted(snips, key=lambda s: (not s.is_from_test, s.source_file, s.line))
        graph.usage_snippets[tid] = ordered[:_MAX_SNIPPETS_PER_SYMBOL]

    for tid, sym in graph.symbols.items():
        graph.helper_context[tid] = _build_helper_context(
            sym,
            outgoing.get(tid, []),
            graph.symbols,
            graph.usage_snippets.get(tid, []),
        )

    return graph
