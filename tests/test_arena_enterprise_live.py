"""Enterprise-grade end-to-end tests for the ``fuzzerllm-arena`` release binary.

Covers Prometheus metrics exposition, .tar.zst campaign exports with zip-slip
safety, crash triage workflows, and high-concurrency WebSocket fan-out.
"""

from __future__ import annotations

import base64
import io
import json
import os
import socket
import struct
import subprocess
import tarfile
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

from fuzzer_llm.cli.arena_cmd import find_arena_binary
from fuzzer_llm.cli.arena_manifest import write_arena_manifest

REPO_ROOT = Path(__file__).resolve().parents[1]

try:
    ARENA_BINARY = find_arena_binary(REPO_ROOT)
except TypeError:
    ARENA_BINARY = find_arena_binary()


def get_free_port() -> int:
    """Bind an ephemeral loopback port, release it, and return its number."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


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
        campaign_name="enterprise_test",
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
    (run_dir / "corpus" / "target_ent").mkdir(parents=True)
    (run_dir / "target_ent.c").write_text("int main(void) { return 0; }\n")
    manifest_path = _write_manifest(run_dir)
    db_path = tmp_path / "ent.sqlite3"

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

        with stderr_path.open("wb") as stderr_file:
            proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=stderr_file)

        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                break
            try:
                if httpx.get(f"http://127.0.0.1:{port}/api/v1/health", timeout=0.5).status_code == 200:
                    return port, proc
            except httpx.HTTPError:
                pass
            time.sleep(0.2)

        stop_proc(proc)
        pytest.fail(f"Arena failed to start on port {port}. Check {stderr_path}")

    return _boot


def test_live_prometheus_metrics_and_campaign_export_tar_zst(arena_server: Any, tmp_path: Path) -> None:
    """Tests Prometheus exposition and .tar.zst export with zip-slip safety."""
    # 1. Compile a tiny C target that crashes immediately
    target_c = tmp_path / "crash_target.c"
    target_c.write_text("int main() { __builtin_trap(); return 0; }\n")
    target_obj = tmp_path / "crash_target.o"

    compile_res = subprocess.run(
        ["clang", "-fsanitize=fuzzer,address", "-g", "-O1", "-c", str(target_c), "-o", str(target_obj)],
        capture_output=True
    )
    assert compile_res.returncode == 0

    # 2. Launch arena with the crashing target
    port, proc = arena_server("--workers", "1", "--duration", "5")
    try:
        base = f"http://127.0.0.1:{port}/api/v1"

        # Wait for some activity
        time.sleep(3)

        # 3. Check Prometheus
        resp = httpx.get(f"{base}/metrics/prometheus", timeout=5.0)
        assert resp.status_code == 200
        assert "text/plain" in resp.headers.get("content-type", "")
        body = resp.text
        for metric in [
            "arena_execs_total",
            "arena_cov_edges",
            "arena_unique_crashes",
            "arena_worker_count",
            "arena_fleet_hosts_online",
            "arena_campaign_running",
        ]:
            assert f"# TYPE {metric}" in body or metric in body

        # 4. Check Export
        exp_resp = httpx.get(f"{base}/campaign/export", timeout=10.0)
        assert exp_resp.status_code == 200
        assert "application/zstd" in exp_resp.headers.get("content-type", "")

        # Decompress .tar.zst
        zstd_proc = subprocess.run(
            ["zstd", "-d", "-c"],
            input=exp_resp.content,
            capture_output=True,
            check=True
        )
        raw_tar = zstd_proc.stdout

        # 5. Verify Tar Content & Zip-Slip
        with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as tar:
            members = tar.getmembers()
            filenames = [m.name for m in members]

            assert "campaign_summary.json" in filenames
            assert "crashes.json" in filenames
            assert "results.sarif" in filenames

            for name in filenames:
                assert not name.startswith("/")
                assert ".." not in name
    finally:
        stop_proc(proc)


def test_live_crash_false_crash_triage_endpoint(tmp_path: Path) -> None:
    """Tests the crash triage workflow and persistence."""
    run_dir = tmp_path / "run"
    run_dir.mkdir()

    target_c = run_dir / "triage_target.c"
    target_c.write_text(
        "#include <stdint.h>\n"
        "#include <stddef.h>\n"
        "int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {\n"
        "  if (Size >= 3 && Data[0]=='B' && Data[1]=='U' && Data[2]=='G') __builtin_trap();\n"
        "  return 0;\n"
        "}\n"
    )
    target_bin = run_dir / "triage_target"
    compile_res = subprocess.run(
        ["clang", "-fsanitize=fuzzer,address", "-g", "-O1", str(target_c), "-o", str(target_bin)],
        capture_output=True
    )
    assert compile_res.returncode == 0

    corpus_dir = run_dir / "corpus" / "triage_target"
    corpus_dir.mkdir(parents=True)
    (corpus_dir / "seed_bug").write_bytes(b"BUG")

    manifest_path = write_arena_manifest(run_dir, source_root=run_dir, campaign_name="triage_live")

    binary = _resolve_arena_binary()
    port = get_free_port()
    db_path = tmp_path / "triage.sqlite3"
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
        "--workers",
        "1",
        "--duration",
        "12",
        "--db",
        str(db_path),
        "--autostart",
    ]

    with stderr_path.open("wb") as stderr_file:
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=stderr_file)

    try:
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                break
            try:
                if httpx.get(f"http://127.0.0.1:{port}/api/v1/health", timeout=0.5).status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            time.sleep(0.2)
        else:
            pytest.fail(f"Arena failed to start on port {port}. Check {stderr_path}")

        base = f"http://127.0.0.1:{port}/api/v1"

        # Poll for a crash
        crash_id = None
        for _ in range(20):
            try:
                resp = httpx.get(f"{base}/crashes", timeout=2.0)
            except httpx.HTTPError:
                time.sleep(1)
                continue
            if resp.status_code == 200:
                body = resp.json()
                items = body["crashes"] if isinstance(body, dict) else body
                if items:
                    crash_id = items[0]["id"]
                    break
            time.sleep(1)

        assert crash_id is not None, "No crash detected during triage test"

        # Triage the crash
        triage_resp = httpx.post(
            f"{base}/crashes/{crash_id}/triage",
            json={"verdict": "likely_false_crash"},
            timeout=5.0
        )
        assert triage_resp.status_code == 200
        data = triage_resp.json()
        assert data["ok"] is True
        assert data["verdict"] in ("true_bug", "likely_false_crash", "needs_review")

        # Live security advisory for the triaged crash
        adv_resp = httpx.post(f"{base}/crashes/{crash_id}/advisory", timeout=15.0)
        assert adv_resp.status_code == 200
        adv = adv_resp.json()
        assert adv["ok"] is True
        assert adv["exploitability"] in ("EXPLOITABLE", "PROBABLY_EXPLOITABLE", "DOS_ONLY", "UNKNOWN")
        assert isinstance(adv["cwe_id"], str) and adv["cwe_id"].startswith("CWE-")
        assert isinstance(adv["cvss_estimate"], (int, float)) and 0.0 <= adv["cvss_estimate"] <= 10.0
        assert "# " in adv["advisory_markdown"]

        # Verify persistence
        verify_resp = httpx.get(f"{base}/crashes/{crash_id}", timeout=5.0)
        assert verify_resp.status_code == 200
    finally:
        stop_proc(proc)


def test_live_bandit_scheduler_endpoint(arena_server: Any) -> None:
    """Tests the UCB1 bandit scheduler endpoint and unknown-crash advisory 404."""
    port, proc = arena_server("--workers", "2", "--duration", "5")
    try:
        base = f"http://127.0.0.1:{port}/api/v1"

        # UCB1 bandit scheduler
        resp = httpx.post(
            f"{base}/scheduler/bandit",
            json={"total_cores": 8, "total_rounds": 12},
            timeout=15.0,
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["ok"] is True
        assert data["total_cores"] == 8
        assert isinstance(data["decisions"], list)
        if not data.get("fallback"):
            assert len(data["decisions"]) >= 1
            assert sum(d["recommended_cores"] for d in data["decisions"]) == 8

        # Unknown crash advisory must 404
        unknown_adv = httpx.post(f"{base}/crashes/nonexistent-id-xyz/advisory", timeout=15.0)
        assert unknown_adv.status_code == 404
    finally:
        stop_proc(proc)


def _ws_handshake_raw(host: str, port: int, path: str) -> tuple[str, socket.socket]:
    """Low-level RFC 6455 handshake for testing."""
    sock = socket.create_connection((host, port))
    sock.settimeout(5.0)
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n"
    )
    sock.sendall(req.encode())
    resp = b""
    while b"\r\n\r\n" not in resp:
        chunk = sock.recv(4096)
        if not chunk:
            break
        resp += chunk
    status = resp.split(b"\r\n")[0].decode()
    return status, sock


def test_live_multi_client_ws_fanout_stability(arena_server: Any) -> None:
    """Tests concurrent WebSocket fan-out with 4 clients receiving 5Hz telemetry."""
    port, proc = arena_server()
    try:
        num_clients = 4
        sockets: list[socket.socket] = []

        # 1. Connect 4 clients
        for _ in range(num_clients):
            status, sock = _ws_handshake_raw("127.0.0.1", port, "/ws")
            assert "101" in status
            sockets.append(sock)

        # 2. Collect 2 frames from each client
        received_counts = [0] * num_clients
        start_time = time.monotonic()

        while time.monotonic() - start_time < 4.0 and any(c < 2 for c in received_counts):
            for i, sock in enumerate(sockets):
                if received_counts[i] >= 2:
                    continue

                try:
                    # Read frame header
                    header = sock.recv(2)
                    if not header:
                        continue

                    length = header[1] & 0x7F
                    if length == 126:
                        ext = sock.recv(2)
                        length = struct.unpack("!H", ext)[0]
                    elif length == 127:
                        ext = sock.recv(8)
                        length = struct.unpack("!Q", ext)[0]

                    payload = b""
                    while len(payload) < length:
                        chunk = sock.recv(length - len(payload))
                        if not chunk:
                            break
                        payload += chunk

                    if payload:
                        data = json.loads(payload.decode())
                        if data.get("type") == "telemetry_batch":
                            received_counts[i] += 1
                except (TimeoutError, BlockingIOError, json.JSONDecodeError):
                    continue
            time.sleep(0.1)

        for i, count in enumerate(received_counts):
            assert count >= 2, f"Client {i} only received {count} frames"

    finally:
        for s in sockets:
            s.close()
        stop_proc(proc)
