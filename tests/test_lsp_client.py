"""Deterministic offline tests for fuzzer_llm.ingestion.lsp_client and build_ckg(use_lsp=True).

A tiny inline fake JSON-RPC 2.0 LSP server (Content-Length framed over stdio)
stands in for a real language server, so no network or external binary is
needed.
"""

from __future__ import annotations

import shutil
import sys
import time
from pathlib import Path

import pytest

from fuzzer_llm.ingestion.ckg_builder import build_ckg
from fuzzer_llm.ingestion.ckg_models import CodeKnowledgeGraph, SymbolNode
from fuzzer_llm.ingestion.lsp_client import (
    LspClient,
    LspLocation,
    find_lsp_binary,
    path_to_uri,
    resolve_call_target_via_lsp,
)
from fuzzer_llm.ingestion.scanner import discover_source_files

FAKE_LSP_SERVER = r'''
import json
import os
import sys


def _read_message(stream):
    headers = {}
    while True:
        line = stream.readline()
        if not line:
            return None
        text = line.decode("ascii").strip()
        if not text:
            break
        key, _, value = text.partition(":")
        headers[key.strip().lower()] = value.strip()
    length = int(headers.get("content-length", "0"))
    body = stream.read(length)
    return json.loads(body.decode("utf-8"))


def _send(out, payload):
    body = json.dumps(payload).encode("utf-8")
    header = "Content-Length: %d\r\n\r\n" % len(body)
    out.write(header.encode("ascii") + body)
    out.flush()


def main():
    inp = sys.stdin.buffer
    out = sys.stdout.buffer
    target_uri = os.environ.get("FAKE_LSP_TARGET_URI", "file:///unknown")
    target_line = int(os.environ.get("FAKE_LSP_TARGET_LINE", "0"))
    while True:
        msg = _read_message(inp)
        if msg is None:
            return 0
        method = msg.get("method")
        msg_id = msg.get("id")
        if method == "exit":
            return 0
        if msg_id is None:
            continue
        if method == "initialize":
            result = {"capabilities": {"definitionProvider": True, "hoverProvider": True}}
        elif method == "textDocument/definition":
            position = {"line": target_line, "character": 0}
            result = {"uri": target_uri, "range": {"start": position, "end": position}}
        elif method == "textDocument/hover":
            result = {"contents": {"kind": "plaintext", "value": "int parse(int x)"}}
        elif method == "shutdown":
            result = None
        else:
            result = None
        _send(out, {"jsonrpc": "2.0", "id": msg_id, "result": result})


sys.exit(main())
'''

SILENT_SLEEPING_SERVER = "import time; time.sleep(60)"


def _fake_command() -> list[str]:
    return [sys.executable, "-c", FAKE_LSP_SERVER]


def _location_uri(location: LspLocation | list[LspLocation]) -> str:
    """Return the URI from a Location or a non-empty list of Locations."""
    if isinstance(location, list):
        assert location, "expected at least one definition location"
        location = location[0]
    assert isinstance(location, LspLocation)
    return location.uri


def _location_line(location: LspLocation | list[LspLocation]) -> int:
    if isinstance(location, list):
        assert location, "expected at least one definition location"
        location = location[0]
    assert isinstance(location, LspLocation)
    return location.line


@pytest.fixture
def c_project(tmp_path: Path) -> Path:
    src = tmp_path / "src"
    src.mkdir()
    (src / "mod_a.c").write_text("int parse(int x) {\n    return x + 1;\n}\n")
    (src / "mod_b.c").write_text("int parse(int x) {\n    return x * 2;\n}\n")
    (src / "main.c").write_text(
        "int parse(int x);\n\nint main(void) {\n    return parse(1);\n}\n"
    )
    return src


def test_initialize_did_open_definition_close(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "mod_b.c"
    target.write_text("int parse(int x) {\n    return x * 2;\n}\n")
    monkeypatch.setenv("FAKE_LSP_TARGET_URI", target.as_uri())
    monkeypatch.setenv("FAKE_LSP_TARGET_LINE", "7")

    client = LspClient(_fake_command(), tmp_path, timeout_sec=5.0)
    try:
        init_result = client.initialize()
        assert init_result is not None
        client.did_open(target, target.read_text(), "c")

        locations = client.definition(target, line=0, character=4)
        assert isinstance(locations, list)
        assert locations
        assert all(isinstance(location, LspLocation) for location in locations)
        assert _location_uri(locations) == target.as_uri()
        assert _location_line(locations) == 7
    finally:
        client.__exit__(None, None, None)


def test_path_to_uri_and_discovery_are_consistent(c_project: Path) -> None:
    main_c = c_project / "main.c"
    assert path_to_uri(main_c) == main_c.resolve().as_uri()

    found = discover_source_files(c_project)
    assert any("main.c" in str(p) for p in found)
    assert any("mod_a.c" in str(p) for p in found)
    assert any("mod_b.c" in str(p) for p in found)


def test_resolve_call_target_via_lsp_disambiguates_duplicate_parse(
    c_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod_b = c_project / "mod_b.c"
    monkeypatch.setenv("FAKE_LSP_TARGET_URI", mod_b.as_uri())
    monkeypatch.setenv("FAKE_LSP_TARGET_LINE", "0")

    base_graph = build_ckg(c_project, discover_source_files(c_project))
    symbols_dict = {
        target_id: symbol
        for target_id, symbol in base_graph.symbols.items()
        if "mod_a.c" in target_id or "mod_b.c" in target_id
    }
    assert all(isinstance(symbol, SymbolNode) for symbol in symbols_dict.values())
    assert any("mod_a.c" in target_id for target_id in symbols_dict)
    assert any("mod_b.c" in target_id for target_id in symbols_dict)

    main_c = c_project / "main.c"
    with LspClient(_fake_command(), c_project, timeout_sec=5.0) as client:
        client.initialize()
        client.did_open(main_c, main_c.read_text(), "c")
        resolved = resolve_call_target_via_lsp(
            client,
            main_c,
            3,
            11,
            symbols_dict,
        )

    assert resolved is not None
    assert "mod_b.c" in resolved


def test_build_ckg_with_lsp_resolves_parse_to_mod_b(
    c_project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod_b = c_project / "mod_b.c"
    monkeypatch.setenv("FAKE_LSP_TARGET_URI", mod_b.as_uri())
    monkeypatch.setenv("FAKE_LSP_TARGET_LINE", "0")

    def factory(lang: str, root: Path) -> LspClient:
        assert lang == "c"
        return LspClient(_fake_command(), root, timeout_sec=5.0)

    graph = build_ckg(
        c_project,
        discover_source_files(c_project),
        use_lsp=True,
        lsp_client_factory=factory,
    )
    assert isinstance(graph, CodeKnowledgeGraph)
    assert graph.symbols
    for symbol in graph.symbols.values():
        assert isinstance(symbol, SymbolNode)

    main_edges = [
        (caller_tid, callee_tid)
        for caller_tid, callee_tid in graph.call_edges
        if "main.c" in caller_tid
    ]
    mod_b_edges = [
        (caller_tid, callee_tid)
        for caller_tid, callee_tid in main_edges
        if "mod_b.c" in callee_tid
    ]

    assert mod_b_edges, "expected a call edge from main.c to parse in mod_b.c"
    assert not any("mod_a.c" in callee_tid for _, callee_tid in main_edges), (
        "main.c must not retain a call edge to parse in mod_a.c"
    )
    for _, callee_tid in mod_b_edges:
        assert graph.symbols[callee_tid].lsp_resolved is True


def test_find_lsp_binary_returns_none_when_not_on_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(shutil, "which", lambda *args, **kwargs: None)
    assert find_lsp_binary("c") is None


def test_timeout_terminates_silent_subprocess(tmp_path: Path) -> None:
    client = LspClient(
        [sys.executable, "-c", SILENT_SLEEPING_SERVER],
        tmp_path,
        timeout_sec=0.25,
    )
    start = time.monotonic()
    try:
        with pytest.raises((TimeoutError, RuntimeError, OSError)):
            client.initialize()
    finally:
        client.__exit__(None, None, None)
    elapsed = time.monotonic() - start
    assert elapsed < 5.0, f"LspClient hung for {elapsed:.2f}s"

    proc = client.process
    if proc is not None:
        assert proc.poll() is not None, "child LSP process was not terminated"