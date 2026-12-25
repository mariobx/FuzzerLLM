"""Live API tests for Arena v2 BYOK providers and 4-engine seed synthesis (M385)."""

from __future__ import annotations

import json
import os
import socket
import stat
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from fuzzer_llm.cli.arena_cmd import find_arena_binary

OFFICIAL_PROVIDER_PRESETS = {
    "openai",
    "anthropic",
    "gemini",
    "openrouter",
    "nous",
    "kimi",
    "deepseek",
    "murmur",
    "colab",
    "custom",
}

VALID_SYNTHESIS_ENGINES = {
    "branch_magic",
    "concolic_crc32",
    "grammar_infill",
    "llm_g2fuzz",
}

SECRET_KEY = "sk-super-secret-leak-check-9999"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _http_request(
    method: str,
    url: str,
    *,
    payload: dict[str, Any] | None = None,
    timeout: float = 10.0,
) -> tuple[int, str]:
    data: bytes | None = None
    headers: dict[str, str] = {"Accept": "application/json"}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return int(response.status), response.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        return int(exc.code), body


def _wait_for_server(base_url: str, proc: subprocess.Popen[bytes], timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            stdout, stderr = proc.communicate(timeout=5)
            raise AssertionError(
                "fuzzerllm-arena exited before becoming ready.\n"
                f"returncode={proc.returncode}\n"
                f"stdout={stdout.decode('utf-8', errors='replace')}\n"
                f"stderr={stderr.decode('utf-8', errors='replace')}"
            )
        try:
            status, _ = _http_request("GET", f"{base_url}/api/v1/providers", timeout=2.0)
            if status in (200, 401, 403):
                return
        except Exception as exc:  # noqa: BLE001 - polling loop
            last_error = exc
        time.sleep(0.25)
    raise AssertionError(f"fuzzerllm-arena did not become ready within {timeout}s: {last_error}")


@pytest.fixture(scope="module")
def arena_server(tmp_path_factory: pytest.TempPathFactory) -> Any:
    binary = find_arena_binary()
    assert binary is not None, "fuzzerllm-arena binary not found; build it before running tests"
    assert binary.exists(), f"fuzzerllm-arena binary does not exist: {binary}"

    tmp_root = tmp_path_factory.mktemp("arena_v2_byok")
    xdg_config_home = tmp_root / "xdg_config"
    xdg_config_home.mkdir(parents=True, exist_ok=True)
    target_dir = tmp_root / "target"
    target_dir.mkdir(parents=True, exist_ok=True)

    harness_path = target_dir / "fuzz_magic.c"
    harness_path.write_text(
        "#include <stddef.h>\n"
        "#include <string.h>\n"
        "\n"
        "int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size) {\n"
        '    if (size >= 4 && memcmp(data, "FUZZ", 4) == 0) {\n'
        "        return 1;\n"
        "    }\n"
        "    return 0;\n"
        "}\n",
        encoding="utf-8",
    )

    corpus_dir = tmp_root / "corpus" / "fuzz_magic"
    corpus_dir.mkdir(parents=True, exist_ok=True)

    manifest_path = tmp_root / "manifest.json"
    manifest_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "campaign_name": "byok_synth_test",
                "run_dir": str(tmp_root),
                "source_root": str(target_dir),
                "targets": [
                    {
                        "id": "fuzz_magic",
                        "name": "fuzz_magic",
                        "language": "c",
                        "harness_path": str(harness_path),
                        "corpus_dir": str(corpus_dir),
                        "source_files": [str(harness_path)],
                    }
                ],
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"

    env = os.environ.copy()
    env["XDG_CONFIG_HOME"] = str(xdg_config_home)
    env.pop("FUZZERLLM_ARENA_TOKEN", None)

    proc = subprocess.Popen(
        [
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
            str(tmp_root / "arena.db"),
        ],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    try:
        _wait_for_server(base_url, proc)
        yield {
            "base_url": base_url,
            "xdg_config_home": xdg_config_home,
            "target_dir": target_dir,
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


def _target_id(arena_server: dict[str, Any]) -> str:
    status, body = _http_request("GET", f"{arena_server['base_url']}/api/v1/campaign")
    assert status == 200, f"GET /api/v1/campaign failed: {status} {body}"
    data = json.loads(body)
    assert isinstance(data, dict), f"unexpected campaign payload: {data}"
    targets = data.get("targets")
    assert isinstance(targets, list) and targets, f"no targets registered: {data}"
    first = targets[0]
    assert isinstance(first, dict), f"unexpected target entry: {first}"
    target_id = first.get("id")
    assert isinstance(target_id, str) and target_id, f"missing target id: {first}"
    return target_id


def test_provider_presets_listed(arena_server: dict[str, Any]) -> None:
    status, body = _http_request("GET", f"{arena_server['base_url']}/api/v1/providers")
    assert status == 200, f"GET /api/v1/providers failed: {status} {body}"
    data = json.loads(body)
    providers = data.get("providers", data) if isinstance(data, dict) else data
    assert isinstance(providers, list), f"unexpected providers payload: {data}"

    names: set[str] = set()
    for item in providers:
        if isinstance(item, str):
            names.add(item)
        elif isinstance(item, dict):
            for key in ("id", "name", "provider", "preset"):
                value = item.get(key)
                if isinstance(value, str) and value:
                    names.add(value)
                    break

    missing = OFFICIAL_PROVIDER_PRESETS - names
    assert not missing, f"missing official provider presets: {sorted(missing)}; got {sorted(names)}"


def test_byok_secret_never_leaks_and_permissions(arena_server: dict[str, Any]) -> None:
    base_url = arena_server["base_url"]

    status, body = _http_request(
        "POST",
        f"{base_url}/api/v1/providers",
        payload={
            "id": "openai",
            "label": "OpenAI",
            "base_url": "https://api.openai.com/v1",
            "protocol": "openai",
            "api_key": SECRET_KEY,
        },
    )
    assert status in (200, 201), f"POST /api/v1/providers failed: {status} {body}"
    assert SECRET_KEY not in body, "secret leaked in POST /api/v1/providers response body"

    status, body = _http_request("GET", f"{base_url}/api/v1/providers")
    assert status == 200, f"GET /api/v1/providers failed: {status} {body}"
    assert SECRET_KEY not in body, "secret leaked in GET /api/v1/providers raw JSON"

    data = json.loads(body)
    providers = data.get("providers", data) if isinstance(data, dict) else data
    assert isinstance(providers, list), f"unexpected providers payload: {data}"

    openai_entry: dict[str, Any] | None = None
    for item in providers:
        if isinstance(item, dict) and (
            item.get("id") == "openai"
            or item.get("name") == "openai"
            or item.get("provider") == "openai"
            or item.get("preset") == "openai"
        ):
            openai_entry = item
            break
    assert openai_entry is not None, f"openai provider entry not found: {providers}"
    assert openai_entry.get("configured") is True, f"openai not configured: {openai_entry}"
    assert openai_entry.get("key_detected") is True, f"key not detected: {openai_entry}"
    key_hint = openai_entry.get("key_hint")
    assert isinstance(key_hint, str) and key_hint, f"missing key_hint: {openai_entry}"
    assert SECRET_KEY not in key_hint, "full secret exposed in key_hint"

    secrets_env = Path(arena_server["xdg_config_home"]) / "fuzzerllm" / "secrets.env"
    assert secrets_env.exists(), f"secrets.env not created at {secrets_env}"
    if os.name == "posix":
        mode = stat.S_IMODE(secrets_env.stat().st_mode)
        assert mode == 0o600, f"secrets.env permissions are {oct(mode)}, expected 0o600"


def test_byok_rejects_file_scheme_base_url(arena_server: dict[str, Any]) -> None:
    base_url = arena_server["base_url"]
    status, body = _http_request(
        "POST",
        f"{base_url}/api/v1/providers",
        payload={
            "id": "bad_local",
            "label": "Bad Local",
            "base_url": "file:///etc/passwd",
            "protocol": "openai",
            "api_key": "sk-test-not-a-real-key",
        },
    )
    assert status == 400, f"expected 400 for file:// base_url, got {status}: {body}"


def test_byok_delete_provider(arena_server: dict[str, Any]) -> None:
    base_url = arena_server["base_url"]
    status, body = _http_request("DELETE", f"{base_url}/api/v1/providers/openai")
    assert status in (200, 204), f"DELETE /api/v1/providers/openai failed: {status} {body}"

    status, body = _http_request("GET", f"{base_url}/api/v1/providers")
    assert status == 200, f"GET /api/v1/providers failed: {status} {body}"
    assert SECRET_KEY not in body, "secret leaked after delete"
    data = json.loads(body)
    providers = data.get("providers", data) if isinstance(data, dict) else data
    for item in providers:
        if isinstance(item, dict) and (
            item.get("id") == "openai"
            or item.get("name") == "openai"
            or item.get("provider") == "openai"
            or item.get("preset") == "openai"
        ):
            assert item.get("configured") is not True, f"openai still configured: {item}"


def test_synthesis_recommend(arena_server: dict[str, Any]) -> None:
    base_url = arena_server["base_url"]
    target_id = _target_id(arena_server)
    status, body = _http_request(
        "GET", f"{base_url}/api/v1/synthesis/{target_id}/recommend"
    )
    assert status == 200, f"GET recommend failed: {status} {body}"
    data = json.loads(body)
    assert isinstance(data, dict), f"unexpected recommend payload: {data}"
    engine = data.get("recommended_engine")
    assert engine in VALID_SYNTHESIS_ENGINES, f"invalid recommended_engine: {engine!r}"
    reason = data.get("reason")
    assert isinstance(reason, str) and reason.strip(), f"empty reason: {data}"


def test_synthesis_run_and_history(arena_server: dict[str, Any]) -> None:
    base_url = arena_server["base_url"]
    target_id = _target_id(arena_server)

    status, body = _http_request(
        "POST",
        f"{base_url}/api/v1/synthesis/{target_id}/run",
        payload={"engine": "branch_magic", "max_seeds": 8},
    )
    assert status in (200, 201, 202), f"POST synthesis run failed: {status} {body}"

    status, body = _http_request("GET", f"{base_url}/api/v1/synthesis/history")
    assert status == 200, f"GET synthesis history failed: {status} {body}"
    data = json.loads(body)
    if isinstance(data, dict):
        history = data.get("history")
        if history is None:
            history = data.get("runs")
        if history is None:
            history = data
    else:
        history = data
    assert isinstance(history, list), f"unexpected history payload: {data}"
    assert history, "synthesis history is empty after run"

    found = False
    for entry in history:
        if (
            isinstance(entry, dict)
            and entry.get("engine") == "branch_magic"
            and (
                entry.get("target_id") in (None, target_id)
                or entry.get("target") in (None, target_id)
            )
        ):
            found = True
            break
    assert found, f"branch_magic run for target {target_id} not found in history: {history}"
