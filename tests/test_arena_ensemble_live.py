import base64
import contextlib
import json
import os
import shutil
import signal
import socket
import sqlite3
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


def is_binary_available() -> bool:
    return find_arena_binary() is not None and shutil.which("bwrap") is not None


pytestmark = pytest.mark.skipif(
    not is_binary_available(), reason="arena binary or bwrap not found"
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


@pytest.fixture
def arena_bin() -> str:
    bin_path = find_arena_binary()
    assert bin_path is not None
    return str(bin_path)


def _compile_lane(
    src: Path,
    out: Path,
    flags: list[str],
) -> None:
    cmd = ["clang", *flags, str(src), "-o", str(out)]
    subprocess.run(cmd, check=True)


def _write_ensemble_target(run_dir: Path) -> Path:
    src = run_dir / "ensemble_target.c"
    src.write_text(
        "#include <stdint.h>\n"
        "#include <stddef.h>\n"
        "#include <string.h>\n"
        "\n"
        "int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {\n"
        "    if (Size >= 4 && Data[0] == 'A' && Data[1] == 'S' && Data[2] == 'N' && Data[3] == '!') {\n"
        "        char buf[4];\n"
        "        memcpy(buf, Data, 32);\n"
        "    }\n"
        "    if (Size >= 4 && Data[0] == 'U' && Data[1] == 'B' && Data[2] == 'S' && Data[3] == '!') {\n"
        "        int x = 1;\n"
        "        int s = 35;\n"
        "        volatile int y = x << s;\n"
        "        (void)y;\n"
        "    }\n"
        "    return 0;\n"
        "}\n"
    )
    return src


def _seed_corpus(corpus_dir: Path) -> None:
    corpus_dir.mkdir(parents=True, exist_ok=True)
    (corpus_dir / "seed_as").write_bytes(b"AS")
    (corpus_dir / "seed_ub").write_bytes(b"UB")


def _write_ensemble_manifest(
    run_dir: Path,
    fuzz_asan: Path,
    fuzz_ubsan: Path,
    campaign_name: str,
) -> Path:
    corpus_dir = run_dir / "corpus" / "ensemble_target"
    _seed_corpus(corpus_dir)
    manifest_path = write_arena_manifest(
        run_dir, source_root=run_dir, campaign_name=campaign_name
    )
    data = json.loads(manifest_path.read_text())
    for target in data.get("targets", []):
        if target.get("id") == "ensemble_target":
            target["lanes"] = [
                {
                    "id": "asan",
                    "engine": "libfuzzer",
                    "binary_path": str(fuzz_asan),
                    "extra_args": [],
                },
                {
                    "id": "ubsan",
                    "engine": "libfuzzer",
                    "binary_path": str(fuzz_ubsan),
                    "extra_args": [],
                },
            ]
    manifest_path.write_text(json.dumps(data, indent=2))
    return manifest_path


def _extract_lane_ids(lanes: list) -> set[str]:
    ids: set[str] = set()
    for lane in lanes:
        if isinstance(lane, dict):
            lane_id = lane.get("id")
            if lane_id:
                ids.add(str(lane_id))
        elif isinstance(lane, str):
            ids.add(lane)
    return ids


def test_live_dual_lane_asan_and_ubsan_ensemble_in_bwrap(
    arena_bin: str, tmp_path: Path
) -> None:
    if shutil.which("clang") is None:
        pytest.skip("clang not found for C harness compilation")

    run_dir = tmp_path / "run"
    run_dir.mkdir(parents=True, exist_ok=True)
    src = _write_ensemble_target(run_dir)

    fuzz_asan = run_dir / "fuzz_asan"
    fuzz_ubsan = run_dir / "fuzz_ubsan"
    _compile_lane(src, fuzz_asan, ["-fsanitize=fuzzer,address", "-g", "-O1"])
    _compile_lane(
        src,
        fuzz_ubsan,
        ["-fsanitize=fuzzer,undefined", "-fno-sanitize-recover=all", "-g", "-O1"],
    )

    manifest_path = _write_ensemble_manifest(
        run_dir, fuzz_asan, fuzz_ubsan, "ensemble_live"
    )
    db_path = tmp_path / "ensemble.sqlite3"
    port = get_free_port()

    cmd = [
        "--manifest",
        str(manifest_path),
        "--dangerously-execute-created-code",
        "--host",
        "127.0.0.1",
        "--port",
        str(port),
        "--workers",
        "2",
        "--duration",
        "15",
        "--db",
        str(db_path),
        "--autostart",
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
        assert targets, "no targets in campaign"
        lane_ids = _extract_lane_ids(targets[0].get("lanes", []))
        assert "asan" in lane_ids, f"asan lane missing: {lane_ids}"
        assert "ubsan" in lane_ids, f"ubsan lane missing: {lane_ids}"

        deadline = time.time() + 12.0
        crash_found = False
        while time.time() < deadline:
            try:
                crash_resp = httpx.get(f"{url}/api/v1/crashes", timeout=2.0)
                if crash_resp.status_code == 200:
                    crashes = crash_resp.json().get("crashes", [])
                    if crashes:
                        crash_found = True
                        break
            except Exception:  # noqa: BLE001
                pass
            time.sleep(0.5)

        assert crash_found, "No crash captured within 12s"

        camp_resp2 = httpx.get(f"{url}/api/v1/campaign", timeout=5.0)
        assert camp_resp2.status_code == 200
        camp2 = camp_resp2.json()
        total_execs = camp2.get("total_execs", 0) or 0
        agg = camp2.get("aggregate") or {}
        total_execs = total_execs or agg.get("total_execs", 0) or 0
        assert total_execs > 0, "total_execs is zero"
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)

        with contextlib.suppress(Exception):
            pids = subprocess.check_output(["pgrep", "-f", "fuzz_asan"]).split()
            for pid in pids:
                with contextlib.suppress(Exception):
                    os.kill(int(pid), signal.SIGKILL)
        with contextlib.suppress(Exception):
            pids = subprocess.check_output(["pgrep", "-f", "fuzz_ubsan"]).split()
            for pid in pids:
                with contextlib.suppress(Exception):
                    os.kill(int(pid), signal.SIGKILL)

    assert db_path.exists(), "SQLite DB not created"
    conn = sqlite3.connect(str(db_path))
    try:
        rows = conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        table_names = {r[0] for r in rows}
        assert "campaigns" in table_names or "campaign" in table_names, f"no campaign table: {table_names}"
        crash_tables = [t for t in table_names if "crash" in t.lower()]
        assert crash_tables, f"no crash table found: {table_names}"
        crash_count = conn.execute(f"SELECT COUNT(*) FROM {crash_tables[0]}").fetchone()[0]
        assert crash_count >= 1, f"expected >=1 crash row, got {crash_count}"
    finally:
        conn.close()


def test_live_ensemble_corpus_seed_injection_syncs(
    arena_bin: str, tmp_path: Path
) -> None:
    if shutil.which("clang") is None:
        pytest.skip("clang not found for C harness compilation")

    run_dir = tmp_path / "run"
    run_dir.mkdir(parents=True, exist_ok=True)
    src = _write_ensemble_target(run_dir)

    fuzz_asan = run_dir / "fuzz_asan"
    fuzz_ubsan = run_dir / "fuzz_ubsan"
    _compile_lane(src, fuzz_asan, ["-fsanitize=fuzzer,address", "-g", "-O1"])
    _compile_lane(
        src,
        fuzz_ubsan,
        ["-fsanitize=fuzzer,undefined", "-fno-sanitize-recover=all", "-g", "-O1"],
    )

    manifest_path = _write_ensemble_manifest(
        run_dir, fuzz_asan, fuzz_ubsan, "ensemble_inject"
    )
    db_path = tmp_path / "inject.sqlite3"
    port = get_free_port()

    cmd = [
        "--manifest",
        str(manifest_path),
        "--dangerously-execute-created-code",
        "--host",
        "127.0.0.1",
        "--port",
        str(port),
        "--workers",
        "2",
        "--duration",
        "15",
        "--db",
        str(db_path),
        "--autostart",
    ]
    proc = subprocess.Popen(
        [arena_bin, *cmd], stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )

    try:
        url = f"http://127.0.0.1:{port}"
        wait_healthy(url)

        content_b64 = base64.b64encode(b"SHARED_SEED").decode()
        inject_resp = httpx.post(
            f"{url}/api/v1/corpus/ensemble_target/inject",
            json={"filename": "shared_seed.bin", "content_b64": content_b64},
            timeout=5.0,
        )
        assert inject_resp.status_code == 200
        assert inject_resp.json().get("ok") is True

        corpus_dir = run_dir / "corpus" / "ensemble_target"
        seed_file = corpus_dir / "shared_seed.bin"
        assert seed_file.exists(), "injected seed not persisted on disk"
        assert seed_file.read_bytes() == b"SHARED_SEED"
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)

        with contextlib.suppress(Exception):
            pids = subprocess.check_output(["pgrep", "-f", "fuzz_asan"]).split()
            for pid in pids:
                with contextlib.suppress(Exception):
                    os.kill(int(pid), signal.SIGKILL)
        with contextlib.suppress(Exception):
            pids = subprocess.check_output(["pgrep", "-f", "fuzz_ubsan"]).split()
            for pid in pids:
                with contextlib.suppress(Exception):
                    os.kill(int(pid), signal.SIGKILL)
