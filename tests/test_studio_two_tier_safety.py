"""E2E tests for studio two-tier safety (M442 + M443 + M446 + M447)."""

from __future__ import annotations

import json
import socket
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from collections.abc import Generator


def _find_arena_bin() -> Path:
    """Locate the fuzzerllm-arena binary."""
    root = Path(__file__).resolve().parent.parent
    for cfg in ("release", "debug"):
        candidate = root / "arena" / "target" / cfg / "fuzzerllm-arena"
        if candidate.is_file():
            return candidate
    pytest.skip("fuzzerllm-arena binary not found; skipping E2E tests")


def _free_port() -> int:
    """Return a free ephemeral localhost port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_for_health(base_url: str, timeout: float = 8.0) -> None:
    """Wait until the health endpoint returns 200."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"{base_url}/api/v1/health") as resp:
                if resp.status == 200:
                    return
        except OSError:
            pass
        time.sleep(0.25)
    raise RuntimeError("studio server did not start within timeout")


@pytest.fixture()
def studio_server(tmp_path: Path) -> Generator[str]:
    """Launch the studio server without --dangerously-execute-created-code."""
    bin_path = _find_arena_bin()
    port = _free_port()
    db_path = tmp_path / "studio.db"
    proc = subprocess.Popen(
        [
            str(bin_path),
            "--studio",
            "--host", "127.0.0.1",
            "--port", str(port),
            "--db", str(db_path),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    base_url = f"http://127.0.0.1:{port}"
    try:
        _wait_for_health(base_url)
        yield base_url
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def _get(base_url: str, path: str) -> tuple[int, dict]:
    req = urllib.request.Request(f"{base_url}{path}")
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        body = json.loads(exc.read()) if exc.fp else {}
        return exc.code, body


def _post(base_url: str, path: str, payload: dict) -> tuple[int, dict]:
    data = json.dumps(payload).encode()
    req = urllib.request.Request(
        f"{base_url}{path}", data=data,
        headers={"Content-Type": "application/json"}, method="POST",
    )
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        body = json.loads(exc.read()) if exc.fp else {}
        return exc.code, body


def test_health_exec_disabled(studio_server: str) -> None:
    """GET /api/v1/health returns 200 with exec_enabled False."""
    status, body = _get(studio_server, "/api/v1/health")
    assert status == 200
    assert body["exec_enabled"] is False


def test_studio_state_create_mode(studio_server: str) -> None:
    """GET /api/v1/studio/state returns 200 with mode 'create'."""
    status, body = _get(studio_server, "/api/v1/studio/state")
    assert status == 200
    assert body["mode"] == "create"
    assert body["exec_enabled"] is False


def test_campaign_start_forbidden(studio_server: str) -> None:
    """POST /api/v1/campaign/start returns 403."""
    status, body = _post(studio_server, "/api/v1/campaign/start", {})
    assert status == 403
    assert body["exec_enabled"] is False


def test_crash_replay_forbidden(studio_server: str) -> None:
    """POST /api/v1/crashes/fake-id/replay returns 403."""
    status, _ = _post(studio_server, "/api/v1/crashes/fake-id/replay", {})
    assert status == 403


def test_run_load_path_traversal_rejected(studio_server: str) -> None:
    """POST /api/v1/studio/runs/load with traversal path returns 400."""
    status, _ = _post(
        studio_server, "/api/v1/studio/runs/load", {"path": "../../etc/passwd"}
    )
    assert status == 400


def test_studio_runs_list(studio_server: str) -> None:
    """GET /api/v1/studio/runs returns 200 with a runs list."""
    status, body = _get(studio_server, "/api/v1/studio/runs")
    assert status == 200
    assert isinstance(body["runs"], list)


def test_studio_handoff(studio_server: str) -> None:
    """POST /api/v1/studio/handoff succeeds with valid harness."""
    payload = {
        "target_id": "demo_t1",
        "language": "c",
        "harness_code": (
            "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long s) {"
            " return 0; }"
        ),
    }
    status, body = _post(studio_server, "/api/v1/studio/handoff", payload)
    assert status == 200
    assert body["ok"] is True


def test_improve_from_arena(studio_server: str) -> None:
    """POST /api/v1/studio/improve-from-arena returns guidance."""
    status, body = _post(
        studio_server, "/api/v1/studio/improve-from-arena", {"target_id": "demo_t1"}
    )
    assert status == 200
    assert body["ok"] is True
    assert body["guidance"]