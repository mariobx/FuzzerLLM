import base64
import shutil
import socket
import subprocess
import time
from pathlib import Path

import httpx
import pytest

from fuzzer_llm.cli.arena_cmd import find_arena_binary
from fuzzer_llm.cli.arena_manifest import write_arena_manifest


def get_free_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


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


def test_arena_live_cpp_libfuzzer_bwrap(tmp_path: Path) -> None:
    if shutil.which("clang++") is None:
        pytest.skip("clang++ not found for C++ harness compilation")

    arena_bin = find_arena_binary()
    assert arena_bin is not None

    run_dir = tmp_path / "run"
    run_dir.mkdir(parents=True, exist_ok=True)
    c_src = run_dir / "fuzz_cpp_codec.cpp"
    c_src.write_text(
        "#include <stdint.h>\n"
        "#include <stddef.h>\n"
        "\n"
        "extern \"C\" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n"
        "    if (size >= 4 &&\n"
        "        data[0] == 'C' &&\n"
        "        data[1] == 'P' &&\n"
        "        data[2] == 'P' &&\n"
        "        data[3] == '!') {\n"
        "        *(volatile int *)0 = 1;\n"
        "    }\n"
        "    return 0;\n"
        "}\n"
    )
    obj_bin = run_dir / "fuzz_cpp_codec_asan"
    compile_cmd = [
        "clang++",
        "-fsanitize=fuzzer,address",
        "-g",
        "-O1",
        str(c_src),
        "-o",
        str(obj_bin),
    ]
    subprocess.run(compile_cmd, check=True)

    corpus_dir = run_dir / "corpus" / "fuzz_cpp_codec"
    corpus_dir.mkdir(parents=True, exist_ok=True)
    (corpus_dir / "init.bin").write_bytes(b"CPP?")

    manifest_path = write_arena_manifest(
        run_dir, source_root=run_dir, campaign_name="cpp_crash_test"
    )
    db_path = tmp_path / "cpp.sqlite3"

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
    finally:
        _terminate(proc)


def test_arena_live_python_target_bwrap(tmp_path: Path) -> None:
    if shutil.which("python3") is None:
        pytest.skip("python3 not found for Python harness compilation")

    arena_bin = find_arena_binary()
    assert arena_bin is not None

    run_dir = tmp_path / "run"
    run_dir.mkdir(parents=True, exist_ok=True)
    py_src = run_dir / "fuzz_py_parser.py"
    py_src.write_text(
        "def fuzz(data: bytes) -> int:\n"
        "    if b'PY!' in data:\n"
        "        raise ValueError('boom')\n"
        "    return len(data)\n"
    )
    corpus_dir = run_dir / "corpus" / "fuzz_py_parser"
    corpus_dir.mkdir(parents=True, exist_ok=True)

    manifest_path = write_arena_manifest(
        run_dir, source_root=run_dir, campaign_name="py_target_test"
    )
    db_path = tmp_path / "py.sqlite3"

    port = get_free_port()
    cmd = [
        "--manifest",
        str(manifest_path),
        "--dangerously-execute-created-code",
        "--host",
        "127.0.0.1",
        "--port",
        str(port),
        "--db",
        str(db_path),
    ]
    proc = subprocess.Popen(
        [arena_bin, *cmd], stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )

    try:
        url = f"http://127.0.0.1:{port}"
        wait_healthy(url)

        camp_resp = httpx.get(f"{url}/api/v1/campaign", timeout=5.0)
        assert camp_resp.status_code == 200
        camp = camp_resp.json()
        targets = camp.get("targets", [])
        assert any(
            t.get("name") == "fuzz_py_parser" and t.get("language") == "python"
            for t in targets
        )
    finally:
        _terminate(proc)


def test_arena_live_go_target_manifest_and_boot(tmp_path: Path) -> None:
    if shutil.which("go") is None:
        pytest.skip("go not found for Go harness compilation")

    arena_bin = find_arena_binary()
    assert arena_bin is not None

    run_dir = tmp_path / "run"
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "go.mod").write_text("module fuzz-go-test\n\ngo 1.21\n")
    go_src = run_dir / "fuzz_go_test.go"
    go_src.write_text(
        "package fuzzgotest\n"
        "\n"
        "import \"testing\"\n"
        "\n"
        "func FuzzParse(f *testing.F) {\n"
        "    f.Add([]byte(\"hello\"))\n"
        "    f.Fuzz(func(t *testing.T, data []byte) {\n"
        "        _ = len(data)\n"
        "    })\n"
        "}\n"
    )
    corpus_dir = run_dir / "corpus" / "fuzz_go_test"
    corpus_dir.mkdir(parents=True, exist_ok=True)

    manifest_path = write_arena_manifest(
        run_dir, source_root=run_dir, campaign_name="go_target_test"
    )
    db_path = tmp_path / "go.sqlite3"

    port = get_free_port()
    cmd = [
        "--manifest",
        str(manifest_path),
        "--dangerously-execute-created-code",
        "--host",
        "127.0.0.1",
        "--port",
        str(port),
        "--db",
        str(db_path),
    ]
    proc = subprocess.Popen(
        [arena_bin, *cmd], stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )

    try:
        url = f"http://127.0.0.1:{port}"
        wait_healthy(url)

        camp_resp = httpx.get(f"{url}/api/v1/campaign", timeout=5.0)
        assert camp_resp.status_code == 200
        camp = camp_resp.json()
        targets = camp.get("targets", [])
        assert any(t.get("language") == "go" for t in targets)

        start_resp = httpx.post(f"{url}/api/v1/campaign/start", timeout=5.0)
        assert start_resp.status_code == 200

        stop_resp = httpx.post(f"{url}/api/v1/campaign/stop", timeout=5.0)
        assert stop_resp.status_code == 200
    finally:
        _terminate(proc)


def test_arena_live_js_target_manifest_and_boot(tmp_path: Path) -> None:
    if shutil.which("node") is None:
        pytest.skip("node not found for JS harness compilation")

    arena_bin = find_arena_binary()
    assert arena_bin is not None

    run_dir = tmp_path / "run"
    run_dir.mkdir(parents=True, exist_ok=True)
    js_src = run_dir / "fuzz_js_parser.js"
    js_src.write_text(
        "module.exports.fuzz = function(data) {\n"
        "    if (data.includes('JS!')) {\n"
        "        throw new Error('boom');\n"
        "    }\n"
        "    return data.length;\n"
        "};\n"
    )
    corpus_dir = run_dir / "corpus" / "fuzz_js_parser"
    corpus_dir.mkdir(parents=True, exist_ok=True)

    manifest_path = write_arena_manifest(
        run_dir, source_root=run_dir, campaign_name="js_target_test"
    )
    db_path = tmp_path / "js.sqlite3"

    port = get_free_port()
    cmd = [
        "--manifest",
        str(manifest_path),
        "--dangerously-execute-created-code",
        "--host",
        "127.0.0.1",
        "--port",
        str(port),
        "--db",
        str(db_path),
    ]
    proc = subprocess.Popen(
        [arena_bin, *cmd], stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )

    try:
        url = f"http://127.0.0.1:{port}"
        wait_healthy(url)

        camp_resp = httpx.get(f"{url}/api/v1/campaign", timeout=5.0)
        assert camp_resp.status_code == 200
        camp = camp_resp.json()
        targets = camp.get("targets", [])
        assert any(t.get("language") == "js" for t in targets)

        content_b64 = base64.b64encode(b"JS_SEED").decode()
        inject_resp = httpx.post(
            f"{url}/api/v1/corpus/fuzz_js_parser/inject",
            json={"filename": "s1.bin", "content_b64": content_b64},
            timeout=5.0,
        )
        assert inject_resp.status_code == 200

        dict_resp = httpx.put(
            f"{url}/api/v1/dict/fuzz_js_parser",
            json={"content": "\"JS!\"\n"},
            timeout=5.0,
        )
        assert dict_resp.status_code == 200
    finally:
        _terminate(proc)
