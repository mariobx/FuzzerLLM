"""Hybrid LSP call-edge disambiguation for the CKG ingestion pipeline.

This module resolves ambiguous call edges (those matching multiple candidate
symbols by name) by consulting a language server for each file.  When an LSP
client is available for a given source directory, it is used to determine the
precise callee for each call site, producing authoritative overrides that are
recorded on the :class:`CodeKnowledgeGraph`.
"""

from __future__ import annotations

import contextlib
import re
from collections import defaultdict
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING

from fuzzer_llm.ingestion.ckg_models import CodeKnowledgeGraph
from fuzzer_llm.ingestion.lsp_client import (
    LspClient,
    find_lsp_binary,
    resolve_call_target_via_lsp,
)

if TYPE_CHECKING:
    pass


def disambiguate_calls_via_lsp(
    graph: CodeKnowledgeGraph,
    src_dir: Path,
    all_raw_calls: list[tuple[str, str, int, bool]],
    by_name: dict[str, list[str]],
    file_lines_map: dict[str, list[str]],
    *,
    lsp_client_factory: Callable[[str, Path], LspClient | None] | None = None,
) -> dict[tuple[str, str, int], str]:
    """Resolve ambiguous call edges using per-language LSP clients.

    For each call whose callee name matches more than one symbol, the owning
    file is opened with the appropriate language server and the call target is
    resolved by position.  Successful resolutions are recorded as overrides so
    that downstream inference can rely on authoritative call edges.
    """

    overrides: dict[tuple[str, str, int], str] = {}
    clients: dict[str, LspClient] = {}
    opened_files: dict[str, set[str]] = defaultdict(set)

    def _get_client(lang: str) -> LspClient | None:
        existing = clients.get(lang)
        if existing is not None:
            return existing
        if lsp_client_factory is not None:
            client: LspClient | None = lsp_client_factory(lang, src_dir)
        else:
            cmd = find_lsp_binary(lang)
            client = LspClient(cmd, src_dir) if cmd else None
        if client is not None:
            with contextlib.suppress(Exception):
                client.initialize()
            graph.lsp_backend = client.cmd[0] if getattr(client, "cmd", None) else "lsp"
        clients[lang] = client
        return client

    try:
        for caller_tid, callee_name, cline, _is_test in all_raw_calls:
            if not (len(by_name.get(callee_name, [])) > 1):
                continue

            caller_sym = graph.symbols.get(caller_tid)
            if caller_sym is None:
                continue

            lines = file_lines_map.get(caller_sym.file_path) or file_lines_map.get(caller_sym.abs_path, [])
            if not lines:
                continue

            client = _get_client(caller_sym.language)
            if client is None:
                continue

            if caller_sym.abs_path not in opened_files[caller_sym.language]:
                with contextlib.suppress(Exception):
                    client.did_open(
                        caller_sym.abs_path,
                        "\n".join(lines),
                        caller_sym.language,
                    )
                opened_files[caller_sym.language].add(caller_sym.abs_path)

            line_text = lines[cline - 1] if 1 <= cline <= len(lines) else ""
            match = re.search(rf"\b{re.escape(callee_name)}\b", line_text)
            col = match.start() if match else 0

            resolved = resolve_call_target_via_lsp(
                client, caller_sym.abs_path, max(0, cline - 1), col, graph.symbols
            )

            if resolved is not None and resolved in graph.symbols and resolved != caller_tid:
                overrides[(caller_tid, callee_name, cline)] = resolved
                graph.symbols[resolved].lsp_resolved = True
                graph.symbols[caller_tid].lsp_resolved = True
    finally:
        for client in clients.values():
            with contextlib.suppress(Exception):
                client.close()

    return overrides