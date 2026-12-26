from __future__ import annotations

import contextlib
import json
import queue
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote, urlparse

from pydantic import BaseModel

if TYPE_CHECKING:
    from fuzzer_llm.ingestion.ckg_models import SymbolNode

DEFAULT_LSP_COMMANDS: dict[str, list[str]] = {
    "c": ["clangd", "--log=error"],
    "cpp": ["clangd", "--log=error"],
    "rust": ["rust-analyzer"],
    "go": ["gopls"],
    "python": ["pyright-langserver", "--stdio"],
    "ts": ["typescript-language-server", "--stdio"],
    "js": ["typescript-language-server", "--stdio"],
}


class LspLocation(BaseModel):
    uri: str
    path: str
    line: int
    character: int


def find_lsp_binary(language: str) -> list[str] | None:
    cmd = DEFAULT_LSP_COMMANDS.get(language.lower())
    if cmd is None:
        return None
    if shutil.which(cmd[0]) is None:
        return None
    return list(cmd)


def uri_to_path(uri: str) -> str:
    parsed = urlparse(uri)
    if parsed.scheme == "file":
        return unquote(parsed.path)
    return uri


def path_to_uri(path: str | Path) -> str:
    if str(path).startswith("file://"):
        return str(path)
    return Path(path).resolve().as_uri()


class LspClient:
    def __init__(
        self, cmd: list[str], root_dir: Path, *, timeout_sec: float = 5.0
    ) -> None:
        self._cmd = list(cmd)
        self.root_dir = Path(root_dir)
        self.timeout_sec = timeout_sec
        self._proc: subprocess.Popen[bytes] | None = None
        self._responses: queue.Queue[dict[str, Any]] = queue.Queue()
        self._next_id = 1
        self._lock = threading.Lock()
        self._reader_thread: threading.Thread | None = None
        self._timed_out: bool = False
        self._initialized = False

    @property
    def process(self) -> subprocess.Popen[bytes] | None:
        return self._proc

    @property
    def is_running(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def start(self) -> None:
        if self.is_running:
            return
        self._proc = subprocess.Popen(
            self._cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            cwd=str(self.root_dir) if self.root_dir.exists() else None,
        )
        self._reader_thread = threading.Thread(target=self._pump_stdout, daemon=True)
        self._reader_thread.start()

    def __enter__(self) -> LspClient:
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _pump_stdout(self) -> None:
        proc = self._proc
        if proc is None or proc.stdout is None:
            return
        stream = proc.stdout
        try:
            while True:
                headers: dict[str, str] = {}
                while True:
                    line = stream.readline()
                    if not line:
                        return
                    text = line.decode("utf-8", errors="replace").strip()
                    if not text:
                        break
                    if ":" in text:
                        k, v = text.split(":", 1)
                        headers[k.strip().lower()] = v.strip()
                length = int(headers.get("content-length", "0"))
                if length <= 0:
                    continue
                body = stream.read(length)
                if not body:
                    return
                try:
                    self._responses.put(json.loads(body.decode("utf-8")))
                except json.JSONDecodeError:
                    continue
        except (ValueError, OSError):
            return

    def _read_message(self, deadline: float) -> dict[str, Any] | None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            self._timed_out = True
            raise TimeoutError("LSP read timed out")
        try:
            msg = self._responses.get(timeout=remaining)
        except queue.Empty:
            self._timed_out = True
            raise TimeoutError("LSP read timed out") from None
        # Drain any queued notifications until a real response (with id) appears.
        while "id" not in msg:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._timed_out = True
                raise TimeoutError("LSP read timed out")
            try:
                msg = self._responses.get(timeout=remaining)
            except queue.Empty:
                self._timed_out = True
                raise TimeoutError("LSP read timed out") from None
        return msg

    def _write_message(self, payload: dict[str, Any]) -> None:
        if self._proc is None or self._proc.stdin is None:
            raise RuntimeError("LSP process not started")
        body = json.dumps(payload).encode("utf-8")
        header = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
        with self._lock:
            self._proc.stdin.write(header + body)
            self._proc.stdin.flush()

    def _send_request(
        self, method: str, params: dict[str, Any], *, timeout_sec: float | None = None
    ) -> dict[str, Any]:
        if self._proc is None:
            raise RuntimeError("LSP process not started")
        req_id = self._next_id
        self._next_id += 1
        self._write_message(
            {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
        )
        timeout = timeout_sec if timeout_sec is not None else self.timeout_sec
        deadline = time.monotonic() + timeout
        while True:
            msg = self._read_message(deadline)
            if msg is None:
                raise RuntimeError("LSP process terminated")
            if msg.get("id") == req_id:
                if "error" in msg:
                    raise RuntimeError(str(msg["error"]))
                return msg.get("result", {}) or {}

    def _send_notification(self, method: str, params: dict[str, Any]) -> None:
        self._write_message({"jsonrpc": "2.0", "method": method, "params": params})

    def initialize(self) -> dict[str, Any]:
        if self._proc is None:
            self.start()
        result = self._send_request(
            "initialize",
            {
                "processId": None,
                "rootUri": path_to_uri(self.root_dir),
                "capabilities": {
                    "textDocument": {
                        "definition": {"linkSupport": True},
                        "references": {"linkSupport": True},
                        "hover": {"contentFormat": ["markdown", "plaintext"]},
                    }
                },
            },
        )
        self._send_notification("initialized", {})
        self._initialized = True
        return result

    def did_open(
        self, path: str | Path, text: str, language_id: str = "c"
    ) -> None:
        self._send_notification(
            "textDocument/didOpen",
            {
                "textDocument": {
                    "uri": path_to_uri(path),
                    "languageId": language_id,
                    "version": 1,
                    "text": text,
                }
            },
        )

    @staticmethod
    def _extract_locations(result: Any) -> list[LspLocation]:
        if not result:
            return []
        items = result if isinstance(result, list) else [result]
        locations: list[LspLocation] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            if "targetUri" in item:
                uri = item.get("targetUri", "")
                rng = item.get("targetRange", {}) or {}
            else:
                uri = item.get("uri", "")
                rng = item.get("range", {}) or {}
            start = rng.get("start", {}) if isinstance(rng, dict) else {}
            locations.append(
                LspLocation(
                    uri=uri,
                    path=uri_to_path(uri),
                    line=int(start.get("line", 0)),
                    character=int(start.get("character", 0)),
                )
            )
        return locations

    def _location_request(
        self, method: str, path: str | Path, line: int, character: int
    ) -> list[LspLocation]:
        result = self._send_request(
            method,
            {
                "textDocument": {"uri": path_to_uri(path)},
                "position": {"line": line, "character": character},
            },
        )
        return self._extract_locations(result)

    def definition(
        self, path: str | Path, line: int, character: int
    ) -> list[LspLocation]:
        return self._location_request("textDocument/definition", path, line, character)

    def references(
        self, path: str | Path, line: int, character: int
    ) -> list[LspLocation]:
        result = self._send_request(
            "textDocument/references",
            {
                "textDocument": {"uri": path_to_uri(path)},
                "position": {"line": line, "character": character},
                "context": {"includeDeclaration": False},
            },
        )
        return self._extract_locations(result)

    def hover(self, path: str | Path, line: int, character: int) -> str:
        result = self._send_request(
            "textDocument/hover",
            {
                "textDocument": {"uri": path_to_uri(path)},
                "position": {"line": line, "character": character},
            },
        )
        if not isinstance(result, dict):
            return ""
        contents = result.get("contents")
        return self._extract_hover_text(contents)

    @classmethod
    def _extract_hover_text(cls, contents: Any) -> str:
        if isinstance(contents, str):
            return contents
        if isinstance(contents, dict):
            value = contents.get("value")
            return value if isinstance(value, str) else str(value or "")
        if isinstance(contents, list):
            parts = [cls._extract_hover_text(c) for c in contents]
            return "\n".join(p for p in parts if p)
        return ""

    def close(self) -> None:
        proc = self._proc
        if proc is None:
            return
        if (not self._timed_out) and proc.poll() is None and proc.stdin is not None:
            with contextlib.suppress(Exception):
                timeout = min(self.timeout_sec, 0.3)
                with contextlib.suppress(Exception):
                    self._send_request("shutdown", {}, timeout_sec=timeout)
                with contextlib.suppress(Exception):
                    self._send_notification("exit", {})
        with contextlib.suppress(Exception):
            if proc.stdin is not None:
                proc.stdin.close()
        if not self._timed_out:
            with contextlib.suppress(Exception):
                proc.wait(timeout=0.3)
        if proc.poll() is None:
            with contextlib.suppress(Exception):
                proc.terminate()
                proc.wait(timeout=0.3)
        if proc.poll() is None:
            with contextlib.suppress(Exception):
                proc.kill()
                proc.wait(timeout=1.0)
        if proc.poll() is not None:
            with contextlib.suppress(Exception):
                if proc.stdout is not None:
                    proc.stdout.close()
        if self._reader_thread is not None:
            with contextlib.suppress(Exception):
                self._reader_thread.join(timeout=0.3)
        self._proc = None


def resolve_call_target_via_lsp(
    client: LspClient,
    caller_path: str | Path,
    line: int,
    character: int,
    symbols: dict[str, SymbolNode],
) -> str | None:
    locations = client.definition(caller_path, line, character)
    for loc in locations:
        loc_line = loc.line + 1
        target_path = Path(loc.path).resolve()
        for target_id, sym in symbols.items():
            abs_path = getattr(sym, "abs_path", None) or getattr(sym, "file_path", None)
            if abs_path is None:
                continue
            try:
                sym_path = Path(abs_path).resolve()
            except (OSError, ValueError):
                continue
            if sym_path != target_path:
                continue
            if sym.start_line <= loc_line <= sym.end_line:
                return target_id
    return None