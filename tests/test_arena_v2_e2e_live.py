"""End-to-end live Arena v2 test suite.

Spawns the real ``fuzzerllm-arena`` binary against a temporary target directory
and exercises the critical Arena v2 HTTP endpoints and embedded SPA assets.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from fuzzer_llm.cli.arena_cmd import find_arena_binary

REPO_ROOT = Path(__file__).resolve().parents[1]

FUZZ_MAGIC_C = """\
#include <stdint.h>
#include <stddef.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size >= 5 && memcmp(data, "ARENA", 5) == 0) {
        /* Deliberate crash to exercise the crash path. */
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


def _http_get(url: str, timeout: float = 10.0) -> tuple[int, str, dict[str, str]]:
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status), body, headers
    except urllib.error.HTTPError as exc:  # pragma: no cover - surfaced in assertions
        body = exc.read().decode("utf-8", errors="replace")
        headers = {k.lower(): v for k, v in exc.headers.items()}
        return int(exc.code), body, headers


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
                "campaign_name": "arena-v2-e2e",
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
    tmp_path = tmp_path_factory.mktemp("arena_v2_e2e")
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


def test_spa_root_served_without_external_cdn(live_arena: dict[str, object]) -> None:
    base_url = str(live_arena["base_url"])
    status, body, headers = _http_get(f"{base_url}/")
    assert status == 200, f"GET / returned {status}: {body[:500]}"
    assert "text/html" in headers.get("content-type", ""), headers
    assert '<div id="root"' in body, "SPA root mount point missing"
    assert "https://fonts.googleapis.com" not in body, "external Google Fonts link found"
    assert "cdn.jsdelivr.net" not in body, "external CDN link found"
    assert "unpkg.com" not in body, "external CDN link found"
    assert "cdnjs.cloudflare.com" not in body, "external CDN link found"


def test_health_endpoint(live_arena: dict[str, object]) -> None:
    base_url = str(live_arena["base_url"])
    status, body, _ = _http_get(f"{base_url}/api/v1/health")
    assert status == 200, f"GET /api/v1/health returned {status}: {body[:500]}"
    payload = json.loads(body)
    assert isinstance(payload, dict)


def test_campaign_endpoint(live_arena: dict[str, object]) -> None:
    base_url = str(live_arena["base_url"])
    status, body, _ = _http_get(f"{base_url}/api/v1/campaign")
    assert status == 200, f"GET /api/v1/campaign returned {status}: {body[:500]}"
    payload = json.loads(body)
    assert isinstance(payload, dict)
    assert "campaign" in payload, payload
    assert isinstance(payload["campaign"], dict), payload["campaign"]
    assert "state" in payload["campaign"], payload["campaign"]
    assert "targets" in payload, payload


def test_queue_endpoint(live_arena: dict[str, object]) -> None:
    base_url = str(live_arena["base_url"])
    status, body, _ = _http_get(f"{base_url}/api/v1/queue")
    assert status == 200, f"GET /api/v1/queue returned {status}: {body[:500]}"
    payload = json.loads(body)
    assert isinstance(payload, dict)
    assert "sources" in payload, payload
    assert "items" in payload, payload
    assert "policy" in payload, payload


def test_fs_browse_endpoint(live_arena: dict[str, object]) -> None:
    base_url = str(live_arena["base_url"])
    target_dir = Path(str(live_arena["target_dir"]))
    url = f"{base_url}/api/v1/fs/browse?path={urllib.request.quote(str(target_dir))}"
    status, body, _ = _http_get(url)
    assert status == 200, f"GET /api/v1/fs/browse returned {status}: {body[:500]}"
    payload = json.loads(body)
    assert isinstance(payload, dict)
    entries = payload.get("entries") or payload.get("directories") or payload.get("items")
    assert entries is not None, payload
    assert isinstance(entries, list), entries


def test_providers_endpoint(live_arena: dict[str, object]) -> None:
    base_url = str(live_arena["base_url"])
    status, body, _ = _http_get(f"{base_url}/api/v1/providers")
    assert status == 200, f"GET /api/v1/providers returned {status}: {body[:500]}"
    payload = json.loads(body)
    assert isinstance(payload, dict)
    providers = payload.get("providers")
    assert isinstance(providers, list) and len(providers) >= 10, (
        f"expected >= 10 providers, got {providers!r}"
    )
    lowered = body.lower()
    for marker in ("sk-", "sk-ant-", "gsk_", "bearer "):
        assert marker not in lowered, f"raw secret marker {marker!r} leaked in providers response"


def test_synthesis_recommend_endpoint(live_arena: dict[str, object]) -> None:
    base_url = str(live_arena["base_url"])
    status, body, _ = _http_get(f"{base_url}/api/v1/synthesis/fuzz_magic/recommend")
    assert status == 200, f"GET /api/v1/synthesis/<id>/recommend returned {status}: {body[:500]}"
    payload = json.loads(body)
    assert isinstance(payload, dict)
    assert "recommended_engine" in payload, payload
    assert "reason" in payload, payload


def test_synthesis_history_endpoint(live_arena: dict[str, object]) -> None:
    base_url = str(live_arena["base_url"])
    status, body, _ = _http_get(f"{base_url}/api/v1/synthesis/history")
    assert status == 200, f"GET /api/v1/synthesis/history returned {status}: {body[:500]}"
    payload = json.loads(body)
    assert isinstance(payload, (dict, list)), payload


def test_metrics_prometheus_endpoint(live_arena: dict[str, object]) -> None:
    base_url = str(live_arena["base_url"])
    status, body, headers = _http_get(f"{base_url}/api/v1/metrics/prometheus")
    assert status == 200, f"GET /api/v1/metrics/prometheus returned {status}: {body[:500]}"
    assert "text/plain" in headers.get("content-type", ""), headers
    assert body.strip(), "prometheus metrics body is empty"


if __name__ == "__main__":  # pragma: no cover
    sys.exit(pytest.main([__file__, "-v"]))
