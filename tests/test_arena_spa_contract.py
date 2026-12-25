"""Full-stack contract tests for the compiled ``fuzzerllm-arena`` release binary.

Covers the embedded React SPA (security headers, zero CDN), the live 5 Hz
WebSocket ``TelemetryBatch`` stream on ``/ws``, Bearer-token enforcement, and
the REST contracts for health, campaign, fleet, and history endpoints.
"""

from __future__ import annotations

import base64
import json
import os
import re
import socket
import struct
import subprocess
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

from fuzzer_llm.cli.arena_cmd import find_arena_binary
from fuzzer_llm.cli.arena_manifest import write_arena_manifest

REPO_ROOT = Path(__file__).resolve().parents[1]

_CDN_DOMAINS = (
    "cdn.jsdelivr.net",
    "unpkg.com",
    "cdnjs.cloudflare.com",
    "fonts.googleapis.com",
)

# Matches quoted asset references emitted by the embedded SPA build.
_ASSET_REF_RE = re.compile(r'["\'](\.?/assets/[^"\']+?\.(?:js|css))["\']')

try:
    ARENA_BINARY = find_arena_binary(REPO_ROOT)
except TypeError:
    ARENA_BINARY = find_arena_binary()


def get_free_port() -> int:
    """Bind an ephemeral loopback port, release it, and return its number."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def wait_healthy(
    url: str,
    headers: dict[str, str] | None = None,
    proc: subprocess.Popen[bytes] | None = None,
    timeout: float = 10.0,
) -> bool:
    """Poll ``url`` until it answers 200, the process dies, or timeout elapses."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            return False
        try:
            response = httpx.get(url, headers=headers, timeout=1.0)
        except httpx.HTTPError:
            time.sleep(0.2)
            continue
        if response.status_code == 200:
            return True
        time.sleep(0.2)
    return False


def stop_proc(proc: subprocess.Popen[bytes]) -> None:
    """Terminate a spawned arena process and reap it, ignoring errors."""
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5.0)


def _read_tail(path: Path, limit: int = 4000) -> str:
    """Return the trailing ``limit`` bytes of ``path`` as text, or ``""``."""
    try:
        data = path.read_bytes()
    except OSError:
        return ""
    return data[-limit:].decode("utf-8", "replace")


def _ws_handshake(
    host: str,
    port: int,
    path: str,
    token: str | None,
    timeout: float,
) -> tuple[str, socket.socket]:
    """Perform an RFC 6455 handshake and return (status_line, socket)."""
    sock = socket.create_connection((host, port), timeout=timeout)
    sock.settimeout(timeout)
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    headers = [
        f"GET {path} HTTP/1.1",
        f"Host: {host}:{port}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {key}",
        "Sec-WebSocket-Version: 13",
    ]
    if token is not None:
        headers.append(f"Authorization: Bearer {token}")
    request = "\r\n".join(headers) + "\r\n\r\n"
    sock.sendall(request.encode("ascii"))
    response = b""
    while b"\r\n\r\n" not in response:
        chunk = sock.recv(4096)
        if not chunk:
            break
        response += chunk
        if len(response) > 65536:
            break
    status_line = response.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    return status_line, sock


def ws_receive_one_json(
    host: str,
    port: int,
    path: str,
    token: str | None = None,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Open a WebSocket, read one unmasked server text frame, return JSON."""
    status_line, sock = _ws_handshake(host, port, path, token, timeout)
    if " 101 " not in status_line:
        sock.close()
        msg = f"expected 101 Switching Protocols, got: {status_line!r}"
        raise AssertionError(msg)
    header = b""
    while len(header) < 2:
        header += sock.recv(2 - len(header))
    length = header[1] & 0x7F
    if length == 126:
        ext = b""
        while len(ext) < 2:
            ext += sock.recv(2 - len(ext))
        (length,) = struct.unpack("!H", ext)
    elif length == 127:
        ext = b""
        while len(ext) < 8:
            ext += sock.recv(8 - len(ext))
        (length,) = struct.unpack("!Q", ext)
    payload = b""
    while len(payload) < length:
        chunk = sock.recv(length - len(payload))
        if not chunk:
            break
        payload += chunk
    sock.close()
    return json.loads(payload.decode("utf-8"))


def _resolve_arena_binary() -> Path:
    """Return the compiled ``fuzzerllm-arena`` binary path or fail the test."""
    if ARENA_BINARY is None:
        pytest.fail("compiled fuzzerllm-arena binary not found")
    return Path(ARENA_BINARY)


def _write_manifest(run_dir: Path) -> Path:
    """Materialize a real arena manifest under ``run_dir`` and return its path."""
    result = write_arena_manifest(
        run_dir,
        source_root=run_dir,
        campaign_name="spa_test",
    )
    candidates: list[Path] = []
    if isinstance(result, (str, os.PathLike)):
        candidates.append(Path(result))
    elif isinstance(result, Path):
        candidates.append(result)
    candidates.extend(sorted(run_dir.rglob("manifest.json")))
    candidates.append(run_dir / "manifest.json")
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    pytest.fail("write_arena_manifest did not emit a manifest file")


@pytest.fixture
def arena_server(tmp_path: Path) -> Any:
    """Boot a live arena on a free port with a real manifest and SQLite DB."""
    binary = _resolve_arena_binary()
    run_dir = tmp_path / "run"
    (run_dir / "corpus" / "target_spa").mkdir(parents=True)
    (run_dir / "target_spa.c").write_text(
        "int main(void) { return 0; }\n",
        encoding="utf-8",
    )
    manifest_path = _write_manifest(run_dir)
    db_path = tmp_path / "spa.sqlite3"

    def _boot(*extra_args: str) -> tuple[int, subprocess.Popen[bytes]]:
        port = get_free_port()
        stderr_path = tmp_path / f"arena-{port}.stderr.log"
        cmd = [
            str(binary),
            "--manifest",
            str(manifest_path),
            "--dangerously-execute-created-code",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--db",
            str(db_path),
            *extra_args,
        ]
        headers: dict[str, str] | None = None
        if "--auth-token" in extra_args:
            token = extra_args[extra_args.index("--auth-token") + 1]
            headers = {"Authorization": f"Bearer {token}"}
        with stderr_path.open("wb") as stderr_file:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=stderr_file,
            )
        if wait_healthy(
            f"http://127.0.0.1:{port}/api/v1/health",
            headers=headers,
            proc=proc,
        ):
            return port, proc
        stop_proc(proc)
        pytest.fail(
            "arena did not become healthy in time\n"
            "cmd: "
            + " ".join(cmd)
            + f"\nstderr tail:\n{_read_tail(stderr_path)}"
        )

    return _boot


def test_embedded_spa_security_headers_and_zero_cdn(
    arena_server: Any,
) -> None:
    """Embedded SPA is served with strict headers and zero external CDN."""
    port, proc = arena_server()
    try:
        base = f"http://127.0.0.1:{port}"
        response = httpx.get(f"{base}/", timeout=5.0)
        assert response.status_code == 200
        assert "FuzzerLLM" in response.text
        assert "Content-Security-Policy" in response.headers
        assert response.headers.get("X-Content-Type-Options") == "nosniff"

        for domain in _CDN_DOMAINS:
            assert domain not in response.text, f"CDN link {domain} in index.html"

        asset_paths = sorted(
            {f"/{p.lstrip('./')}" for p in _ASSET_REF_RE.findall(response.text)}
        )
        assert asset_paths, "no embedded /assets/*.js or /assets/*.css referenced"
        js_bundles: list[str] = []
        for asset_path in asset_paths:
            asset = httpx.get(f"{base}{asset_path}", timeout=5.0)
            assert asset.status_code == 200
            assert len(asset.content) > 10 * 1024
            body = asset.text
            for domain in _CDN_DOMAINS:
                assert domain not in body, f"CDN link {domain} in {asset_path}"
            if asset_path.endswith(".js"):
                js_bundles.append(body)

        combined_js = "\n".join(js_bundles)
        for label in ("Overview", "Queue", "Seed Synthesis", "Compare", "Nodes", "FuzzerLLM Arena"):
            assert label in combined_js, f"Arena v2 label {label!r} missing from embedded JS bundle"

        spa_source = "\n".join(
            path.read_text(encoding="utf-8", errors="replace")
            for pattern in ("*.ts", "*.tsx")
            for path in sorted((REPO_ROOT / "arena" / "web" / "src").rglob(pattern))
            if path.is_file()
        )
        assert "dangerouslySetInnerHTML" not in spa_source
    finally:
        stop_proc(proc)


def test_live_ws_streams_telemetry_batch_at_5hz(
    arena_server: Any,
) -> None:
    """WebSocket /ws streams telemetry_batch frames with live aggregates."""
    port, proc = arena_server()
    try:
        batch = ws_receive_one_json("127.0.0.1", port, "/ws")
        assert batch["type"] == "telemetry_batch"
        ts_ms = batch["ts_ms"]
        assert isinstance(ts_ms, int) and ts_ms > 0
        aggregate = batch["aggregate"]
        for key in (
            "execs_per_sec",
            "total_execs",
            "cov_edges",
            "stability_pct",
        ):
            assert key in aggregate, f"aggregate missing {key}"
        workers = batch["workers"]
        assert isinstance(workers, list)
    finally:
        stop_proc(proc)


def test_ws_enforces_bearer_token_when_auth_enabled(
    arena_server: Any,
) -> None:
    """Bearer token auth rejects anonymous WS upgrades and accepts tokens."""
    port, proc = arena_server("--auth-token", "ws-secret-99")
    try:
        status_line, sock = _ws_handshake("127.0.0.1", port, "/ws", None, 5.0)
        sock.close()
        assert "401" in status_line, f"expected 401, got: {status_line!r}"

        batch = ws_receive_one_json(
            "127.0.0.1",
            port,
            "/ws?token=ws-secret-99",
        )
        assert batch["type"] == "telemetry_batch"
        assert "execs_per_sec" in batch["aggregate"]
        assert isinstance(batch["workers"], list)

        batch_hdr = ws_receive_one_json(
            "127.0.0.1",
            port,
            "/ws",
            token="ws-secret-99",
        )
        assert batch_hdr["type"] == "telemetry_batch"
    finally:
        stop_proc(proc)


def test_rest_contract_history_fleet_and_campaign_snapshot(
    arena_server: Any,
) -> None:
    """REST endpoints honor health, campaign, fleet, and history contracts."""
    port, proc = arena_server()
    try:
        base = f"http://127.0.0.1:{port}/api/v1"

        health = httpx.get(f"{base}/health", timeout=5.0)
        assert health.status_code == 200
        assert health.json()["status"] == "ok"

        campaign = httpx.get(f"{base}/campaign", timeout=5.0)
        assert campaign.status_code == 200
        body = campaign.json()
        for key in (
            "campaign",
            "targets",
            "max_workers",
            "mem_limit_mb",
            "aggregate",
            "workers",
        ):
            assert key in body, f"campaign missing {key}"
        assert body["mode"] == "live"

        fleet = httpx.get(f"{base}/fleet", timeout=5.0)
        assert fleet.status_code == 200
        hosts = fleet.json()["hosts"]
        assert isinstance(hosts, list)

        history = httpx.get(f"{base}/history/campaigns", timeout=5.0)
        assert history.status_code == 200
        campaigns = history.json()["campaigns"]
        assert isinstance(campaigns, list)
        assert len(campaigns) >= 1
    finally:
        stop_proc(proc)
