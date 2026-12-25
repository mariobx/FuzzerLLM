from __future__ import annotations

import json
import socket
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from fuzzer_llm.cli.arena_cmd import find_arena_binary

HEALTH_URL = "/api/v1/health"
BROWSE_URL = "/api/v1/fs/browse"
QUEUE_URL = "/api/v1/queue"
SOURCES_URL = "/api/v1/queue/sources"
POLICY_URL = "/api/v1/queue/policy"
ITEM_URL = "/api/v1/queue/items"


def _free_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


def _request(
    method: str,
    url: str,
    payload: dict[str, Any] | None = None,
) -> tuple[int, Any]:
    data: bytes | None = None
    headers: dict[str, str] = {}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            body = resp.read()
            status = resp.status
    except urllib.error.HTTPError as exc:
        body = exc.read()
        status = exc.code
    decoded: Any = body
    if body:
        try:
            decoded = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            decoded = body.decode("utf-8", errors="replace")
    return status, decoded


def _wait_for_health(base_url: str, proc: subprocess.Popen[bytes]) -> None:
    deadline = time.monotonic() + 20.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError("arena server exited before becoming healthy")
        try:
            status, _ = _request("GET", f"{base_url}{HEALTH_URL}")
        except (urllib.error.URLError, ConnectionError):
            time.sleep(0.25)
            continue
        if status == 200:
            return
        time.sleep(0.25)
    raise RuntimeError("arena server did not become healthy within timeout")


@pytest.fixture()
def arena_server(tmp_path: Path):
    binary = find_arena_binary()
    assert binary is not None and Path(binary).exists(), "arena binary not found"

    seed_dir = tmp_path / "initial_target"
    seed_dir.mkdir(parents=True, exist_ok=True)
    seed_harness = seed_dir / "fuzz_init.c"
    seed_harness.write_text(
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n"
        "    (void)data;\n"
        "    (void)size;\n"
        "    return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    corpus_dir = tmp_path / "corpus" / "fuzz_init"
    corpus_dir.mkdir(parents=True, exist_ok=True)

    manifest = {
        "schema_version": 1,
        "campaign_name": "queue_live_test",
        "run_dir": str(tmp_path),
        "source_root": str(seed_dir),
        "targets": [
            {
                "id": "fuzz_init",
                "name": "fuzz_init",
                "language": "c",
                "harness_path": str(seed_harness),
                "corpus_dir": str(corpus_dir),
                "source_files": [str(seed_harness)],
            }
        ],
    }
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    cmd = [
        str(binary),
        "--manifest",
        str(manifest_path),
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
    proc = subprocess.Popen(  # noqa: PLW1510
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    try:
        _wait_for_health(base_url, proc)
        yield base_url, tmp_path
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


def test_fs_browse_lists_subdirectories_and_blocks_traversal(
    arena_server: tuple[str, Path],
) -> None:
    base_url, _ = arena_server
    root = Path(__file__).parent.parent / "browse_root"
    root.mkdir(parents=True, exist_ok=True)
    (root / "alpha").mkdir(exist_ok=True)
    (root / "beta").mkdir(exist_ok=True)

    status, body = _request(
        "GET",
        f"{base_url}{BROWSE_URL}?path={root}",
    )
    assert status == 200
    assert isinstance(body, dict)
    entries = body.get("entries") or body.get("items") or body.get("names")
    names: set[str] = set()
    if isinstance(entries, list):
        for entry in entries:
            if isinstance(entry, dict):
                name = entry.get("name")
                if name is not None:
                    names.add(str(name))
            else:
                names.add(str(entry))
    elif isinstance(entries, dict):
        names = set(str(key) for key in entries)
    assert {"alpha", "beta"}.issubset(names)

    escaped = f"{root}/../../../../../../../etc"
    status, _ = _request("GET", f"{base_url}{BROWSE_URL}?path={escaped}")
    assert status in (400, 403)


def test_queue_source_registration_policy_patch_and_delete(
    arena_server: tuple[str, Path],
) -> None:
    base_url, tmp_path = arena_server
    harness_dir = tmp_path / "harnesses"
    harness_dir.mkdir(parents=True, exist_ok=True)
    (harness_dir / "fuzz_c_harness.c").write_text(
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n"
        "    (void)data;\n"
        "    (void)size;\n"
        "    return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    (harness_dir / "fuzz_py_harness.py").write_text(
        "import atheris\n\n\n"
        "def TestOneInput(data):\n"
        "    pass\n\n\n"
        "atheris.Setup(sys.argv, TestOneInput)\n"
        "atheris.Fuzz()\n",
        encoding="utf-8",
    )

    status, source_body = _request(
        "POST",
        f"{base_url}{SOURCES_URL}",
        {"path": str(harness_dir), "label": "live-test"},
    )
    assert status == 200
    assert isinstance(source_body, dict)
    source_id = source_body["id"]

    status, queue_body = _request("GET", f"{base_url}{QUEUE_URL}")
    assert status == 200
    assert isinstance(queue_body, dict)
    sources = queue_body.get("sources") or []
    items = queue_body.get("items") or []
    assert any(
        isinstance(source, dict) and source.get("id") == source_id
        for source in sources
    )
    assert len(items) >= 2

    status, _ = _request(
        "PUT",
        f"{base_url}{POLICY_URL}",
        {"mode": "ucb1_adaptive", "build_concurrency": 2},
    )
    assert status == 200

    status, queue_body = _request("GET", f"{base_url}{QUEUE_URL}")
    assert status == 200
    policy = queue_body.get("policy") or {}
    assert policy.get("mode") == "ucb1_adaptive"
    assert policy.get("build_concurrency") == 2

    item_id = items[0]["id"]
    status, _ = _request(
        "PATCH",
        f"{base_url}{ITEM_URL}/{item_id}",
        {"priority": 5, "enabled": False},
    )
    assert status == 200

    status, queue_body = _request("GET", f"{base_url}{QUEUE_URL}")
    assert status == 200
    items = queue_body.get("items") or []
    target = next((it for it in items if it.get("id") == item_id), None)
    assert target is not None
    assert target.get("priority") == 5
    assert target.get("enabled") is False

    status, _ = _request(
        "DELETE",
        f"{base_url}{SOURCES_URL}/{source_id}",
    )
    assert status == 200

    status, queue_body = _request("GET", f"{base_url}{QUEUE_URL}")
    assert status == 200
    sources = queue_body.get("sources") or []
    items = queue_body.get("items") or []
    assert not any(
        isinstance(source, dict) and source.get("id") == source_id
        for source in sources
    )
    assert all(item.get("source_id") != source_id for item in items)
