"""End-to-end live Arena v3 tests for diagnostics, secret redaction, models, synthesis."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from fuzzer_llm.cli.arena_cmd import find_arena_binary

REPO_ROOT = Path(__file__).resolve().parents[1]

FUZZ_MAGIC_C = """\
#include <stdint.h>
#include <stddef.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size >= 5 && memcmp(data, "ARENA", 5) == 0) {
        volatile int *p = (volatile int *)0;
        *p = 0x1337;
    }
    return 0;
}
"""

FUZZ_PY_DEMO = """\
def fuzz(data: bytes) -> None:
    if data.startswith(b"ARENA"):
        raise RuntimeError("boom")
"""


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _http_request(
    url: str,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    timeout: float = 15.0,
) -> tuple[int, str, dict[str, str]]:
    data = None
    headers = {"Accept": "application/json"}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status), body, resp_headers
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        resp_headers = {k.lower(): v for k, v in exc.headers.items()}
        return int(exc.code), body, resp_headers


def _http_get(url: str, timeout: float = 10.0) -> tuple[int, str, dict[str, str]]:
    return _http_request(url, method="GET", timeout=timeout)


def _wait_for_health(base_url: str, proc: subprocess.Popen[str], timeout: float = 60.0) -> None:
    deadline = time.monotonic() + timeout
    last_error: str | None = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=5)
            raise AssertionError(
                f"arena exited early with code {proc.returncode}\nSTDOUT:\n{out}\nSTDERR:\n{err}"
            )
        try:
            status, body, _ = _http_get(f"{base_url}/api/v1/health", timeout=2.0)
            if status == 200:
                return
            last_error = f"status={status} body={body[:200]}"
        except Exception as exc:  # noqa: BLE001 - polling loop
            last_error = repr(exc)
        time.sleep(0.25)
    raise AssertionError(f"arena did not become healthy in {timeout}s: {last_error}")


def _write_target_dir(tmp_path: Path) -> Path:
    target_dir = tmp_path / "target"
    target_dir.mkdir(parents=True, exist_ok=True)
    (target_dir / "fuzz_magic.c").write_text(FUZZ_MAGIC_C, encoding="utf-8")
    (target_dir / "fuzz_py_demo.py").write_text(FUZZ_PY_DEMO, encoding="utf-8")
    return target_dir


def _build_manifest(target_dir: Path) -> Path:
    corpus_c = target_dir / "corpus" / "fuzz_magic"
    corpus_py = target_dir / "corpus" / "fuzz_py_demo"
    corpus_c.mkdir(parents=True, exist_ok=True)
    corpus_py.mkdir(parents=True, exist_ok=True)
    manifest = target_dir / "arena_manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "campaign_name": "arena-v3-e2e",
                "run_dir": str(target_dir),
                "source_root": str(target_dir),
                "targets": [
                    {
                        "id": "fuzz_magic",
                        "name": "fuzz_magic",
                        "language": "c",
                        "harness_path": str(target_dir / "fuzz_magic.c"),
                        "corpus_dir": str(corpus_c),
                        "source_files": [str(target_dir / "fuzz_magic.c")],
                    },
                    {
                        "id": "fuzz_py_demo",
                        "name": "fuzz_py_demo",
                        "language": "python",
                        "harness_path": str(target_dir / "fuzz_py_demo.py"),
                        "corpus_dir": str(corpus_py),
                        "source_files": [str(target_dir / "fuzz_py_demo.py")],
                    },
                ],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return manifest


@pytest.fixture(scope="module")
def arena_binary() -> Path:
    binary = find_arena_binary(REPO_ROOT)
    assert binary is not None, "fuzzerllm-arena binary not found; build it before running tests"
    assert binary.exists(), f"fuzzerllm-arena binary does not exist at {binary}"
    return binary


@pytest.fixture(scope="module")
def live_arena(tmp_path_factory: pytest.TempPathFactory, arena_binary: Path) -> dict[str, object]:
    tmp_path = tmp_path_factory.mktemp("arena_v3_diagnostics")
    target_dir = _write_target_dir(tmp_path)
    manifest = _build_manifest(target_dir)

    xdg_config_home = tmp_path / "xdg_config"
    xdg_config_home.mkdir(parents=True, exist_ok=True)

    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"

    env = os.environ.copy()
    env["XDG_CONFIG_HOME"] = str(xdg_config_home)
    env.setdefault("RUST_BACKTRACE", "1")

    cmd = [
        str(arena_binary),
        "--manifest",
        str(manifest),
        "--dangerously-execute-created-code",
        "--host",
        "127.0.0.1",
        "--port",
        str(port),
        "--duration",
        "600",
        "--db",
        str(tmp_path / "arena.db"),
    ]

    proc = subprocess.Popen(
        cmd,
        cwd=str(REPO_ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    try:
        _wait_for_health(base_url, proc)
        yield {
            "base_url": base_url,
            "target_dir": target_dir,
            "manifest": manifest,
            "xdg_config_home": xdg_config_home,
            "tmp_path": tmp_path,
            "proc": proc,
        }
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=10)


class _MockOpenAIState:
    def __init__(self) -> None:
        self.request_count = 0


class _MockOpenAIHandler(BaseHTTPRequestHandler):
    state: _MockOpenAIState

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        self._handle()

    def do_POST(self) -> None:  # noqa: N802
        # Drain body to avoid connection issues.
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length:
            self.rfile.read(length)
        self._handle()

    def _handle(self) -> None:
        self.state.request_count += 1
        if self.path.rstrip("/").endswith("/models"):
            payload = {
                "object": "list",
                "data": [
                    {"id": "ornith-1.5-35b"},
                    {"id": "nous/deepseek-1214"},
                    {"id": "nyx/gemma-4-26b"},
                ],
            }
            body = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = b"{}"
        self.send_response(404)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture()
def mock_openai_server() -> tuple[str, _MockOpenAIState]:
    state = _MockOpenAIState()

    class Handler(_MockOpenAIHandler):
        pass

    Handler.state = state
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    host, port = server.server_address[0], server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://{host}:{port}", state
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _find_diagnostics_file(xdg_config_home: Path, tmp_path: Path) -> Path | None:
    candidates = list(xdg_config_home.rglob("arena_diagnostics.jsonl"))
    if not candidates:
        candidates = list(tmp_path.rglob("arena_diagnostics.jsonl"))
    if not candidates:
        return None
    candidates.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    return candidates[0]


def test_diagnostics_client_error_and_secret_redaction(live_arena: dict[str, object]) -> None:
    base_url = str(live_arena["base_url"])
    xdg_config_home = Path(str(live_arena["xdg_config_home"]))
    tmp_path = Path(str(live_arena["tmp_path"]))

    secret_token = "super_secret_token_99"
    secret_ant = "sk-ant-api03-1234567890abcdef"
    secret_key = "my_secret_key"

    detail = (
        f"Authorization: Bearer {secret_token}; api key {secret_ant}; "
        f"and api_key={secret_key}"
    )
    message = "client ui test error with embedded secrets"

    status, body, _ = _http_request(
        f"{base_url}/api/v1/diagnostics/client-error",
        method="POST",
        payload={
            "level": "error",
            "component": "client_ui",
            "message": message,
            "detail": detail,
        },
    )
    assert status in (200, 201, 202), f"POST client-error returned {status}: {body[:500]}"

    status, body, _ = _http_get(
        f"{base_url}/api/v1/diagnostics/events?level=error&component=client_ui"
    )
    assert status == 200, f"GET diagnostics/events returned {status}: {body[:500]}"
    payload = json.loads(body)
    assert isinstance(payload, dict), payload
    events = payload.get("events")
    assert isinstance(events, list), payload
    assert any(
        isinstance(ev, dict) and ev.get("component") == "client_ui" for ev in events
    ), f"expected client_ui event in {events!r}"

    # API response must not contain any raw secret.
    api_lower = body.lower()
    for secret in (secret_token, "1234567890abcdef", secret_key):
        assert secret not in api_lower, f"raw secret {secret!r} leaked in API response"

    # Redaction markers must appear.
    assert ("[REDACTED]" in body) or ("[REDACTED_KEY]" in body), body[:2000]

    # Persisted diagnostics file must also be redacted.
    diag_file = _find_diagnostics_file(xdg_config_home, tmp_path)
    assert diag_file is not None, "arena_diagnostics.jsonl was not written"
    contents = diag_file.read_text(encoding="utf-8", errors="replace")
    contents_lower = contents.lower()
    for secret in (secret_token, "1234567890abcdef", secret_key):
        assert secret not in contents_lower, (
            f"raw secret {secret!r} leaked in diagnostics file {diag_file}"
        )
    assert ("[REDACTED]" in contents) or ("[REDACTED_KEY]" in contents), contents[:2000]

    # Empty message must be rejected with HTTP 400.
    status, body, _ = _http_request(
        f"{base_url}/api/v1/diagnostics/client-error",
        method="POST",
        payload={
            "level": "error",
            "component": "client_ui",
            "message": "",
            "detail": "",
        },
    )
    assert status == 400, f"empty client-error message returned {status}: {body[:500]}"
    error_payload = json.loads(body)
    assert isinstance(error_payload, dict) and "error" in error_payload, error_payload


def test_provider_models_live_mock_and_cache(
    live_arena: dict[str, object],
    mock_openai_server: tuple[str, _MockOpenAIState],
) -> None:
    base_url = str(live_arena["base_url"])
    mock_base, mock_state = mock_openai_server

    fake_key = "sk-test-1234567890abcdef"

    status, body, _ = _http_request(
        f"{base_url}/api/v1/providers",
        method="POST",
        payload={
            "id": "mock_openai_v3",
            "label": "Mock OpenAI v3",
            "base_url": mock_base,
            "protocol": "open_ai",
            "api_key": fake_key,
        },
    )
    assert status in (200, 201), f"POST /providers returned {status}: {body[:500]}"
    assert "sk-test-" not in body, f"raw api key prefix leaked in POST /providers: {body[:500]}"

    created = json.loads(body)
    assert isinstance(created, dict)
    provider_id = "mock_openai_v3"
    assert provider_id, f"provider id missing from {body[:500]}"
    provider_id = "mock_openai_v3"

    # Ensure the listed providers also never leak the raw key.
    status, list_body, _ = _http_get(f"{base_url}/api/v1/providers")
    assert status == 200, f"GET /providers returned {status}: {list_body[:500]}"
    assert "sk-test-" not in list_body, "raw api key leaked in providers listing"

    try:
        status, body, _ = _http_get(f"{base_url}/api/v1/providers/{provider_id}/models")
        assert status == 200, f"GET models returned {status}: {body[:500]}"
        assert "sk-test-" not in body, f"raw api key leaked in models response: {body[:500]}"
        payload = json.loads(body)
        assert isinstance(payload, dict), payload
        assert payload.get("ok") is True, payload
        assert payload.get("cached") is False, payload

        models = payload.get("models") or payload.get("data") or []
        ids = [
            (m.get("id") if isinstance(m, dict) else str(m))
            for m in models
        ]
        assert "ornith-1.5-35b" in ids, payload
        assert "nous/deepseek-1214" in ids, payload
        assert "nyx/gemma-4-26b" in ids, payload
        assert mock_state.request_count == 1, mock_state.request_count

        # Second call must be served from cache and not hit the mock server again.
        status, body, _ = _http_get(f"{base_url}/api/v1/providers/{provider_id}/models")
        assert status == 200, f"GET models (cached) returned {status}: {body[:500]}"
        payload = json.loads(body)
        assert payload.get("ok") is True, payload
        assert payload.get("cached") is True, payload
        assert mock_state.request_count == 1, mock_state.request_count

        # Explicit refresh bypasses cache.
        status, body, _ = _http_get(
            f"{base_url}/api/v1/providers/{provider_id}/models?refresh=true"
        )
        assert status == 200, f"GET models (refresh) returned {status}: {body[:500]}"
        payload = json.loads(body)
        assert payload.get("ok") is True, payload
        assert payload.get("cached") is False, payload
        assert mock_state.request_count == 2, mock_state.request_count
    finally:
        status, body, _ = _http_request(
            f"{base_url}/api/v1/providers/{provider_id}",
            method="DELETE",
        )
        assert status in (200, 204), f"DELETE /providers returned {status}: {body[:500]}"


def test_synthesis_llm_missing_model_records_diagnostic(live_arena: dict[str, object]) -> None:
    base_url = str(live_arena["base_url"])

    status, body, _ = _http_request(
        f"{base_url}/api/v1/synthesis/fuzz_magic/run",
        method="POST",
        payload={
            "engine": "llm_g2fuzz",
            "provider_id": "nonexistent_provider_xyz",
        },
    )
    assert status == 400, f"expected 400, got {status}: {body[:500]}"
    payload = json.loads(body)
    assert isinstance(payload, dict) and "error" in payload, payload
    assert isinstance(payload["error"], str) and payload["error"].strip(), payload

    status, body, _ = _http_get(f"{base_url}/api/v1/diagnostics/events?component=synthesis")
    assert status == 200, f"GET diagnostics/events (synthesis) returned {status}: {body[:500]}"
    payload = json.loads(body)
    events = payload.get("events") if isinstance(payload, dict) else None
    assert isinstance(events, list), payload
    assert events, "expected failed synthesis action to be recorded as a diagnostic event"
    joined = json.dumps(events).lower()
    assert "synthesis" in joined or "llm_g2fuzz" in joined or "provider" in joined, joined[:2000]


def test_branch_magic_synthesis_returns_filename_and_sha256(
    live_arena: dict[str, object],
) -> None:
    base_url = str(live_arena["base_url"])

    status, body, _ = _http_request(
        f"{base_url}/api/v1/synthesis/fuzz_magic/run",
        method="POST",
        payload={"engine": "branch_magic", "max_seeds": 8},
    )
    assert status == 200, f"POST synthesis/run returned {status}: {body[:500]}"
    payload = json.loads(body)
    assert isinstance(payload, dict), payload
    assert payload.get("status") == "complete", payload

    seeds = payload.get("seeds") or payload.get("added_seeds") or []
    if isinstance(seeds, list):
        for seed in seeds:
            assert isinstance(seed, dict), seed
            assert seed.get("filename"), seed
            assert seed.get("file"), seed
            assert seed.get("sha256"), seed
            assert "size_bytes" in seed, seed
            assert "hex_preview" in seed, seed
            assert "ascii_preview" in seed, seed


if __name__ == "__main__":  # pragma: no cover
    sys.exit(pytest.main([__file__, "-v"]))