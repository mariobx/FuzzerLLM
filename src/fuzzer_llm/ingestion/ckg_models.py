"""Shared Pydantic models for the multi-language Code Knowledge Graph (CKG).

Extracted from ``ckg_builder`` to avoid circular imports between the main
tree-sitter builder and language-specific extractors (``kotlin_ckg``,
``swift_ckg``).
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from fuzzer_llm.ingestion.scanner import LanguageId

__all__ = [
    "CodeKnowledgeGraph",
    "ParameterInfo",
    "SymbolNode",
    "UsageSnippet",
]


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
    lsp_resolved: bool = False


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
    lsp_backend: str = ""