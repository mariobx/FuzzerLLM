"""Live release-binary proof for Wave 24 Arena SOTA routes.

Exercises the compiled ``fuzzerllm-arena`` binary against a real ASan
C heap-buffer-overflow target with a diverse corpus (including a
duplicate seed) inside a zero-network ``bwrap`` sandbox, verifying the
SOTA API routes end-to-end.
"""

from __future__ import annotations

import json
import socket
import subprocess
import time
from pathlib import Path

import httpx
import pytest

from fuzzer_llm.cli.arena_cmd import find_arena_binary
from fuzzer_llm.cli.arena_manifest import write_arena_manifest

REPO_ROOT = Path(__file__).resolve().parents[1]

try:
    ARENA_BINARY = find_arena_binary(REPO_ROOT)
except TypeError:
    ARENA_BINARY = find_arena_binary()

OVERFLOW_TARGET_C = """\
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    if (Size >= 4 && memcmp(Data, "OVFL", 4) == 0) {
        char *buf = (char *)malloc(4);
        if (!buf) return 0;
        memcpy(buf, Data, Size + 16);
        volatile char c = buf[0];
        (void)c;
        free(buf);
    }
    return 0;
}
"""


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
        campaign_name="sota_routes_live",
    )
    candidates: list[Path] = []
    if isinstance(result, (str, Path)):
        candidates.append(Path(result))
    candidates.extend(sorted(run_dir.rglob("manifest.json")))
    candidates.append(run_dir / "manifest.json")
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    pytest.fail("write_arena_manifest did not emit a manifest file")


def _wait_for_health(port: int, proc: subprocess.Popen[bytes], stderr_path: Path) -> None:
    """Poll the health endpoint until the arena is ready or the deadline expires."""
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            break
        try:
            if httpx.get(f"http://127.0.0.1:{port}/api/v1/health", timeout=0.5).status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(0.2)
    pytest.fail(f"Arena failed to start on port {port}. Check {stderr_path}")


def _poll_for_crash(base: str, proc: subprocess.Popen[bytes]) -> str:
    """Poll the crashes endpoint up to 20 s and return the first crash id."""
    for _ in range(20):
        if proc.poll() is not None:
            break
        try:
            resp = httpx.get(f"{base}/crashes", timeout=2.0)
        except httpx.HTTPError:
            time.sleep(1.0)
            continue
        if resp.status_code == 200:
            body = resp.json()
            items = body["crashes"] if isinstance(body, dict) else body
            if items:
                return items[0]["id"]
        time.sleep(1.0)
    pytest.fail("No crash detected during SOTA routes live test")


def _poll_for_energy(base: str, target_id: str, proc: subprocess.Popen[bytes]) -> dict:
    """Poll the energy endpoint until it reports at least 3 seeds or deadline expires."""
    deadline = time.monotonic() + 20.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            break
        try:
            resp = httpx.get(f"{base}/corpus/{target_id}/energy", timeout=2.0)
        except httpx.HTTPError:
            time.sleep(1.0)
            continue
        if resp.status_code == 200:
            rank = resp.json()
            if rank.get("ok") and rank.get("total_seeds", 0) >= 3:
                return rank
        time.sleep(1.0)
    pytest.fail("Energy endpoint never reported >= 3 seeds")


def test_live_sota_routes_end_to_end(tmp_path: Path) -> None:
    """Live E2E proof of Wave 24 SOTA API routes on a real ASan target."""
    binary = _resolve_arena_binary()
    run_dir = tmp_path / "run"
    run_dir.mkdir()

    # 1. Write and compile the ASan heap-buffer-overflow target.
    target_c = run_dir / "overflow_target.c"
    target_c.write_text(OVERFLOW_TARGET_C)
    target_bin = run_dir / "overflow_target"
    compile_res = subprocess.run(
        ["clang", "-fsanitize=fuzzer,address", "-g", "-O0", str(target_c), "-o", str(target_bin)],
        capture_output=True,
    )
    assert compile_res.returncode == 0, f"clang failed: {compile_res.stderr.decode(errors='replace')}"

    # 2. Create the corpus with three diverse seeds (one duplicate).
    corpus_dir = run_dir / "corpus" / "overflow_target"
    corpus_dir.mkdir(parents=True)
    (corpus_dir / "seed_trigger.bin").write_bytes(b"OVFL_TRIGGER_PAYLOAD_1234")
    (corpus_dir / "seed_small.bin").write_bytes(b"hi")
    (corpus_dir / "seed_dup.bin").write_bytes(b"hi")

    # 3. Write the manifest and read the target id.
    manifest_path = _write_manifest(run_dir)
    manifest = json.loads(manifest_path.read_text())
    target_id = manifest["targets"][0]["id"]

    # 4. Boot the arena on a free ephemeral loopback port.
    port = get_free_port()
    db_path = tmp_path / "sota.sqlite3"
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
        "15",
        "--db",
        str(db_path),
        "--autostart",
    ]

    with stderr_path.open("wb") as stderr_file:
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=stderr_file)

    try:
        _wait_for_health(port, proc, stderr_path)
        base = f"http://127.0.0.1:{port}/api/v1"
        crash_id = _poll_for_crash(base, proc)

        # 5. Live Root-Cause Analysis.
        rca_resp = httpx.post(f"{base}/crashes/{crash_id}/root-cause", timeout=15.0)
        assert rca_resp.status_code == 200
        rca = rca_resp.json()
        assert rca["ok"] is True
        assert "fallback" not in rca
        assert isinstance(rca["category"], str) and len(rca["category"]) > 0
        assert isinstance(rca["confidence"], (int, float)) and rca["confidence"] > 0.0
        assert isinstance(rca["explanation"], str) and len(rca["explanation"]) > 10
        assert isinstance(rca["suggested_guard"], str)
        assert isinstance(rca["unified_diff_hint"], str)

        # 6. Live Security Advisory.
        adv_resp = httpx.post(f"{base}/crashes/{crash_id}/advisory", timeout=15.0)
        assert adv_resp.status_code == 200
        adv = adv_resp.json()
        assert adv["ok"] is True
        assert "fallback" not in adv
        assert adv["cwe_id"].startswith("CWE-")
        assert "# " in adv["advisory_markdown"]

        # 7. Live Entropic Seed Energy Ranking (poll until seeds are indexed).
        rank = _poll_for_energy(base, target_id, proc)
        assert rank["ok"] is True
        assert "fallback" not in rank
        assert rank["total_seeds"] >= 3
        assert rank["unique_seeds"] >= 2
        assert rank["duplicate_seeds"] >= 1
        assert isinstance(rank["entries"], list) and len(rank["entries"]) >= 3
        for entry in rank["entries"]:
            assert "energy_score" in entry
            assert entry["tier"] in ("HOT", "WARM", "COLD", "PRUNE")

        # 8. Live UCB1 Bandit Scheduler.
        bandit_resp = httpx.post(
            f"{base}/scheduler/bandit",
            json={"total_cores": 4},
            timeout=15.0,
        )
        assert bandit_resp.status_code == 200
        bandit = bandit_resp.json()
        assert bandit["ok"] is True

        # 9. Live Zero-Fallback Branch-Seed Extraction.
        bs_resp = httpx.post(
            f"{base}/corpus/{target_id}/branch-seeds",
            json={"max_seeds": 16},
            timeout=15.0,
        )
        assert bs_resp.status_code == 200
        bs = bs_resp.json()
        assert bs["ok"] is True
        assert "fallback" not in bs
        assert bs["constraints_found"] >= 1
        assert bs["seeds_written"] >= 1
        assert len(bs["seed_filenames"]) == bs["seeds_written"]

        # 10. Negative 404 safety checks.
        missing_rca = httpx.post(
            f"{base}/crashes/nonexistent-crash-id-999/root-cause",
            timeout=10.0,
        )
        assert missing_rca.status_code == 404

        missing_energy = httpx.get(
            f"{base}/corpus/nonexistent-target-id-999/energy",
            timeout=10.0,
        )
        assert missing_energy.status_code == 404

        missing_branch_seeds = httpx.post(
            f"{base}/corpus/nonexistent-target-id-999/branch-seeds",
            json={},
            timeout=5.0,
        )
        assert missing_branch_seeds.status_code == 404
    finally:
        stop_proc(proc)
