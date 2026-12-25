import base64
import shutil
import socket
import subprocess
import time
import zlib
from pathlib import Path

import httpx
import pytest

from fuzzer_llm.cli.arena_bridge import handle_bridge_request
from fuzzer_llm.cli.arena_cmd import find_arena_binary
from fuzzer_llm.cli.arena_manifest import write_arena_manifest
from fuzzer_llm.verification.g2fuzz_generator import run_g2fuzz_boost


def get_free_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def is_binary_available() -> bool:
    return (
        find_arena_binary() is not None
        and shutil.which("bwrap") is not None
        and shutil.which("clang") is not None
    )


pytestmark = pytest.mark.skipif(
    not is_binary_available(), reason="arena binary, bwrap or clang not found"
)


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


def _terminate(proc: subprocess.Popen[bytes]) -> None:
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def test_closed_loop_g2fuzz_breaks_magic_crc_blocker_in_arena(tmp_path: Path) -> None:
    arena_bin = find_arena_binary()
    assert arena_bin is not None

    run_dir = tmp_path / "run"
    run_dir.mkdir()

    crc = zlib.crc32(b"G2FZ2026") & 0xFFFFFFFF
    c_source = run_dir / "fuzz_crc_proto.c"
    c_source.write_text(
        "#include <stdint.h>\n"
        "#include <stddef.h>\n"
        "#include <string.h>\n"
        "\n"
        "int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {\n"
        '    const char *magic = "G2FZ2026";\n'
        "    if (Size >= 8 && memcmp(Data, magic, 8) == 0) {\n"
        "        uint32_t got = 0;\n"
        "        memcpy(&got, Data + 8, 4);\n"
        f"        if (got == {crc}u || got == __builtin_bswap32({crc}u)) {{\n"
        "            *(volatile int *)0 = 1;\n"
        "        }\n"
        "    }\n"
        "    return 0;\n"
        "}\n"
    )

    obj_bin = run_dir / "fuzz_crc_proto_asan"
    compile_cmd = [
        "clang",
        "-fsanitize=fuzzer,address",
        "-g",
        "-O1",
        str(c_source),
        "-o",
        str(obj_bin),
    ]
    subprocess.run(compile_cmd, check=True)

    corpus_dir = run_dir / "corpus" / "fuzz_crc_proto"
    corpus_dir.mkdir(parents=True, exist_ok=True)
    (corpus_dir / "seed").write_bytes(b"hello world\n")

    manifest_path = write_arena_manifest(
        run_dir, source_root=run_dir, campaign_name="g2fuzz_loop"
    )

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
        "--db",
        str(tmp_path / "g2.sqlite3"),
    ]
    proc = subprocess.Popen(
        [arena_bin, *cmd], stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )

    crash_id: str | None = None
    try:
        url = f"http://127.0.0.1:{port}"
        wait_healthy(url)

        res = run_g2fuzz_boost(
            "fuzz_crc_proto",
            tmp_path / "g2_out",
            blockers=[
                {
                    "reason": 'magic header "G2FZ2026" crc32',
                    "literals": ["G2FZ2026"],
                }
            ],
            dangerously_execute_created_code=True,
            max_seeds=24,
        )
        assert res.ok is True
        assert res.unique_seeds_added >= 5

        for s in res.seeds:
            inject_resp = httpx.post(
                f"{url}/api/v1/corpus/fuzz_crc_proto/inject",
                json={
                    "filename": s.filename,
                    "content_b64": base64.b64encode(Path(s.path).read_bytes()).decode(),
                },
                timeout=5.0,
            )
            assert inject_resp.status_code == 200

        start_resp = httpx.post(
            f"{url}/api/v1/campaign/start",
            json={"duration_secs": 10, "workers": 1},
            timeout=5.0,
        )
        assert start_resp.status_code == 200

        deadline = time.time() + 12.0
        while time.time() < deadline:
            try:
                crash_resp = httpx.get(f"{url}/api/v1/crashes", timeout=2.0)
                if crash_resp.status_code == 200:
                    crashes = crash_resp.json().get("crashes", [])
                    if crashes:
                        crash_id = crashes[0]["id"]
                        break
            except Exception:  # noqa: BLE001
                pass
            time.sleep(0.5)

        assert crash_id is not None, "No crash captured"
    finally:
        _terminate(proc)


def test_arena_bridge_g2fuzz_seeds_and_evolve_actions(tmp_path: Path) -> None:
    corpus_dir = tmp_path / "c1"
    corpus_dir.mkdir(parents=True, exist_ok=True)

    res = handle_bridge_request(
        {
            "action": "ai_boost",
            "target_id": "t1",
            "mode": "seeds",
            "corpus_dir": str(corpus_dir),
            "uncovered_blockers": [{"literals": ["MAGIC99"]}],
            "dangerously_execute": True,
        }
    )
    assert res.get("ok") is True
    assert len(res.get("seeds_added", [])) >= 3

    res_no_exec = handle_bridge_request(
        {
            "action": "ai_boost",
            "target_id": "t1",
            "mode": "seeds",
            "corpus_dir": str(corpus_dir),
            "uncovered_blockers": [{"literals": ["MAGIC99"]}],
        }
    )
    assert res_no_exec.get("ok") is False
