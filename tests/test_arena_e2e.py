import base64
import contextlib
import os
import shutil
import signal
import socket
import subprocess
import time
from pathlib import Path

import httpx
import pytest
import typer

from fuzzer_llm.cli.arena_cmd import find_arena_binary, launch_arena_process
from fuzzer_llm.cli.arena_manifest import write_arena_manifest


def get_free_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def is_binary_available() -> bool:
    return find_arena_binary() is not None and shutil.which("bwrap") is not None


pytestmark = pytest.mark.skipif(
    not is_binary_available(), reason="arena binary or bwrap not found"
)


def make_dummy_manifest(
    tmp_path: Path, campaign_name: str = "e2e_test"
) -> tuple[Path, Path]:
    run_dir = tmp_path / "run"
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "test_target.c").write_text("int main(void) { return 0; }\n")
    corpus_dir = run_dir / "corpus" / "test_target"
    corpus_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = write_arena_manifest(
        run_dir, source_root=run_dir, campaign_name=campaign_name
    )
    return manifest_path, run_dir


def wait_healthy(
    url: str,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
) -> None:
    deadline = time.time() + timeout
    last_exc: Exception | None = None
    while time.time() < deadline:
        try:
            resp = httpx.get(f"{url}/api/v1/health", timeout=1.0, headers=headers)
            if resp.status_code == 200 and resp.json().get("status") == "ok":
                return
        except Exception as exc:  # noqa: BLE001
            last_exc = exc
        time.sleep(0.25)
    raise RuntimeError(f"Arena did not become healthy: {last_exc}")


@pytest.fixture
def arena_bin() -> str:
    bin_path = find_arena_binary()
    assert bin_path is not None
    return str(bin_path)


def test_arena_binary_refuses_live_without_danger_flag(
    arena_bin: str, tmp_path: Path
) -> None:
    manifest_path, _ = make_dummy_manifest(tmp_path)

    result = subprocess.run(
        [arena_bin, "--manifest", str(manifest_path)],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 2
    assert "dangerously-execute-created-code" in result.stderr

    with pytest.raises(typer.BadParameter):
        launch_arena_process(
            manifest_path,
            dangerously_execute_created_code=False,
            dry_run=True,
        )


def test_arena_non_loopback_enforces_auth_token(
    arena_bin: str, tmp_path: Path
) -> None:
    manifest_path, _ = make_dummy_manifest(tmp_path)
    port = get_free_port()
    token = "test-secret-token-e2e"

    cmd = [
        "--manifest",
        str(manifest_path),
        "--dangerously-execute-created-code",
        "--host",
        "0.0.0.0",
        "--port",
        str(port),
        "--auth-token",
        token,
        "--db",
        str(tmp_path / "auth.sqlite3"),
    ]
    proc = subprocess.Popen(
        [arena_bin, *cmd], stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )

    try:
        url = f"http://127.0.0.1:{port}"
        wait_healthy(url)

        resp = httpx.get(f"{url}/api/v1/campaign", timeout=5)
        assert resp.status_code == 401

        headers = {"Authorization": f"Bearer {token}"}
        resp = httpx.get(f"{url}/api/v1/campaign", timeout=5, headers=headers)
        assert resp.status_code == 200
        body = resp.json()
        assert "targets" in body
        assert body.get("mode") == "live"

        resp = httpx.get(url, timeout=5, headers=headers)
        assert resp.status_code == 200
        assert "FuzzerLLM" in resp.text
        assert "Content-Security-Policy" in resp.headers

        assert resp.headers["Content-Security-Policy"]
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def test_arena_live_bwrap_c_libfuzzer_telemetry_crash_replay(
    arena_bin: str, tmp_path: Path
) -> None:
    if shutil.which("clang") is None:
        pytest.skip("clang not found for C harness compilation")

    run_dir = tmp_path / "run"
    run_dir.mkdir(parents=True, exist_ok=True)
    c_src = run_dir / "fuzz_bug.c"
    c_src.write_text(
        "#include <stdint.h>\n"
        "#include <stddef.h>\n"
        "#include <string.h>\n"
        "\n"
        "int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {\n"
        "    if (Size >= 3 && Data[0] == 'B' && Data[1] == 'U' && Data[2] == 'G') {\n"
        "        *(volatile int *)0 = 1;\n"
        "    }\n"
        "    return 0;\n"
        "}\n"
    )
    obj_bin = run_dir / "fuzz_bug_asan"
    compile_cmd = [
        "clang",
        "-fsanitize=fuzzer,address",
        "-g",
        "-O1",
        str(c_src),
        "-o",
        str(obj_bin),
    ]
    subprocess.run(compile_cmd, check=True)

    corpus_dir = run_dir / "corpus" / "fuzz_bug"
    corpus_dir.mkdir(parents=True, exist_ok=True)
    (corpus_dir / "seed").write_bytes(b"BUX\n")

    manifest_path = write_arena_manifest(
        run_dir, source_root=run_dir, campaign_name="crash_test"
    )
    db_path = tmp_path / "crash.sqlite3"

    port = get_free_port()
    cmd = [
        "--manifest",
        str(manifest_path),
        "--dangerously-execute-created-code",
        "--host",
        "127.0.0.1",
        "--port",
        str(port),
        "--duration",
        "12",
        "--workers",
        "1",
        "--autostart",
        "--db",
        str(db_path),
    ]
    proc = subprocess.Popen(
        [arena_bin, *cmd], stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )

    crash_id: str | None = None
    try:
        url = f"http://127.0.0.1:{port}"
        wait_healthy(url)

        deadline = time.time() + 12.0
        while time.time() < deadline:
            try:
                crash_resp = httpx.get(f"{url}/api/v1/crashes", timeout=2.0)
                if crash_resp.status_code == 200:
                    crashes = crash_resp.json().get("crashes", [])
                    if crashes:
                        camp_resp = httpx.get(f"{url}/api/v1/campaign", timeout=2.0)
                        total_execs = 0
                        if camp_resp.status_code == 200:
                            camp = camp_resp.json()
                            total_execs = camp.get("total_execs", 0) or 0
                            agg = camp.get("aggregate") or {}
                            total_execs = total_execs or agg.get("total_execs", 0) or 0
                        if total_execs > 0:
                            crash_id = crashes[0]["id"]
                            break
            except Exception:  # noqa: BLE001
                pass
            time.sleep(0.5)

        assert crash_id is not None, "No crash captured"

        hex_resp = httpx.get(
            f"{url}/api/v1/crashes/{crash_id}/hex", timeout=5.0
        )
        assert hex_resp.status_code == 200
        assert hex_resp.json().get("hex_rows")

        replay_resp = httpx.post(
            f"{url}/api/v1/crashes/{crash_id}/replay", timeout=10.0
        )
        assert replay_resp.status_code == 200
        assert replay_resp.json().get("reproduced", 0) >= 1

        sarif_resp = httpx.get(
            f"{url}/api/v1/crashes/{crash_id}/sarif", timeout=5.0
        )
        assert sarif_resp.status_code == 200
        assert sarif_resp.json().get("version") == "2.1.0"
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)

        with contextlib.suppress(Exception):
            pids = subprocess.check_output(["pgrep", "-f", "fuzz_bug_asan"]).split()
            for pid in pids:
                with contextlib.suppress(Exception):
                    os.kill(int(pid), signal.SIGKILL)

    port2 = get_free_port()
    replay_cmd = [
        "--replay",
        str(db_path),
        "--host",
        "127.0.0.1",
        "--port",
        str(port2),
    ]
    proc_replay = subprocess.Popen(
        [arena_bin, *replay_cmd],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    try:
        url2 = f"http://127.0.0.1:{port2}"
        wait_healthy(url2)

        resp = httpx.get(f"{url2}/api/v1/history/campaigns", timeout=5.0)
        assert resp.status_code == 200
        names = [c.get("name") or c.get("campaign_name") for c in resp.json().get("campaigns", [])]
        assert "crash_test" in names

        resp = httpx.post(f"{url2}/api/v1/campaign/start", timeout=5.0)
        assert resp.status_code == 403
    finally:
        proc_replay.terminate()
        try:
            proc_replay.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc_replay.kill()
            proc_replay.wait(timeout=5)


def test_arena_live_corpus_inject_and_dict_edit(
    arena_bin: str, tmp_path: Path
) -> None:
    manifest_path, run_dir = make_dummy_manifest(tmp_path)
    port = get_free_port()
    target = "test_target"

    cmd = [
        "--manifest",
        str(manifest_path),
        "--dangerously-execute-created-code",
        "--host",
        "127.0.0.1",
        "--port",
        str(port),
        "--db",
        str(tmp_path / "corpus.sqlite3"),
    ]
    proc = subprocess.Popen(
        [arena_bin, *cmd], stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )

    try:
        url = f"http://127.0.0.1:{port}"
        wait_healthy(url)

        content_b64 = base64.b64encode(b"seed_data").decode()
        inject_resp = httpx.post(
            f"{url}/api/v1/corpus/{target}/inject",
            json={"filename": "seed_custom.bin", "content_b64": content_b64},
            timeout=5.0,
        )
        assert inject_resp.status_code == 200
        assert inject_resp.json().get("ok") is True

        corpus_resp = httpx.get(f"{url}/api/v1/corpus/{target}", timeout=5.0)
        assert corpus_resp.status_code == 200
        corpus = corpus_resp.json()
        assert corpus.get("total", 0) >= 1
        seeds = corpus.get("seeds", [])
        assert any(s.get("filename") == "seed_custom.bin" for s in seeds)

        dict_content = 'tok1="MAGIC"\n"HELLO"\n'
        dict_resp = httpx.put(
            f"{url}/api/v1/dict/{target}",
            json={"content": dict_content},
            timeout=5.0,
        )
        assert dict_resp.status_code == 200
        assert dict_resp.json().get("saved") is True

        get_dict_resp = httpx.get(f"{url}/api/v1/dict/{target}", timeout=5.0)
        assert get_dict_resp.status_code == 200
        assert "MAGIC" in get_dict_resp.json().get("content", "")

        bad_dict_resp = httpx.put(
            f"{url}/api/v1/dict/{target}",
            json={"content": "invalid unquoted syntax!!!"},
            timeout=5.0,
        )
        assert bad_dict_resp.status_code == 400
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
