"""Live integration tests for Arena v3 global scope and coverage features.

Spawns the real ``fuzzerllm-arena`` binary on an ephemeral port against a
temporary multi-target manifest and exercises the all-targets coverage,
all-targets corpus, per-target telemetry, crash capabilities, local host
auto-registration, and campaign history stats endpoints.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

import pytest

from fuzzer_llm.cli.arena_cmd import find_arena_binary

REPO_ROOT = Path(__file__).resolve().parents[1]

# A real Python source file with multiple branches plus an Atheris-compatible
# ``TestOneInput`` harness.  Used to exercise per-target Python coverage.
FUZZ_PY_ALPHA = """\
def classify(data: bytes) -> str:
    if not data:
        return "empty"
    if data.startswith(b"ALPHA"):
        if len(data) > 5:
            return "long-alpha"
        return "short-alpha"
    if data.startswith(b"BETA"):
        return "beta"
    return "other"


def TestOneInput(data: bytes) -> None:
    classify(data)
"""

FUZZ_PY_BETA = """\
def classify(data: bytes) -> str:
    if not data:
        return "empty"
    if data.startswith(b"ALPHA"):
        if len(data) > 5:
            return "long-alpha"
        return "short-alpha"
    if data.startswith(b"BETA"):
        return "beta"
    return "other"


def TestOneInput(data: bytes) -> None:
    classify(data)
"""


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _http_get(url: str, timeout: float = 20.0) -> tuple[int, str, dict[str, str]]:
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


def _http_post(
    url: str,
    payload: dict[str, object] | None = None,
    timeout: float = 60.0,
) -> tuple[int, str, dict[str, str]]:
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    headers_in = {"Content-Type": "application/json"} if payload is not None else {}
    req = urllib.request.Request(url, data=data, method="POST", headers=headers_in)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            headers_out = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status), body, headers_out
    except urllib.error.HTTPError as exc:  # pragma: no cover - surfaced in assertions
        body = exc.read().decode("utf-8", errors="replace")
        headers_out = {k.lower(): v for k, v in exc.headers.items()}
        return int(exc.code), body, headers_out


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


def _write_seeds(corpus_dir: Path, seeds: list[bytes]) -> None:
    corpus_dir.mkdir(parents=True, exist_ok=True)
    for idx, seed in enumerate(seeds):
        (corpus_dir / f"seed_{idx:02d}").write_bytes(seed)


def _write_targets(tmp_path: Path) -> dict[str, object]:
    target_dir = tmp_path / "target"
    target_dir.mkdir(parents=True, exist_ok=True)

    alpha_src = target_dir / "fuzz_py_alpha.py"
    beta_src = target_dir / "fuzz_py_beta.py"
    alpha_src.write_text(FUZZ_PY_ALPHA, encoding="utf-8")
    beta_src.write_text(FUZZ_PY_BETA, encoding="utf-8")

    corpus_alpha = target_dir / "corpus" / "fuzz_py_alpha"
    corpus_beta = target_dir / "corpus" / "fuzz_py_beta"
    _write_seeds(corpus_alpha, [b"ALPHA", b"BETA"])
    _write_seeds(corpus_beta, [b"ALPHA", b"BETAX", b"empty"])

    manifest = target_dir / "arena_manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "campaign_name": "arena-v3-e2e",
                "run_dir": str(target_dir),
                "source_root": str(target_dir),
                "targets": [
                    {
                        "id": "fuzz_py_alpha",
                        "name": "fuzz_py_alpha",
                        "language": "python",
                        "harness_path": str(alpha_src),
                        "corpus_dir": str(corpus_alpha),
                        "source_files": [str(alpha_src)],
                    },
                    {
                        "id": "fuzz_py_beta",
                        "name": "fuzz_py_beta",
                        "language": "python",
                        "harness_path": str(beta_src),
                        "corpus_dir": str(corpus_beta),
                        "source_files": [str(beta_src)],
                    },
                ],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return {
        "target_dir": target_dir,
        "manifest": manifest,
        "alpha_src": alpha_src,
        "beta_src": beta_src,
        "target_ids": ["fuzz_py_alpha", "fuzz_py_beta"],
    }


@pytest.fixture(scope="module")
def arena_binary() -> Path:
    binary = find_arena_binary(REPO_ROOT)
    assert binary is not None, "fuzzerllm-arena binary not found; build it before running tests"
    assert binary.exists(), f"fuzzerllm-arena binary does not exist at {binary}"
    return binary


@pytest.fixture(scope="module")
def live_arena(tmp_path_factory: pytest.TempPathFactory, arena_binary: Path) -> dict[str, object]:
    tmp_path = tmp_path_factory.mktemp("arena_v3_e2e")
    layout = _write_targets(tmp_path)
    target_dir = layout["target_dir"]
    manifest = layout["manifest"]

    xdg_config_home = tmp_path / "xdg_config"
    xdg_config_home.mkdir(parents=True, exist_ok=True)

    db_path = tmp_path / "arena.db"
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
        str(db_path),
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
            "db_path": db_path,
            "target_ids": layout["target_ids"],
        }
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=10)


def test_local_host_auto_registered_in_fleet(live_arena: dict[str, object]) -> None:
    base_url = str(live_arena["base_url"])
    status, body, _ = _http_get(f"{base_url}/api/v1/fleet")
    assert status == 200, f"GET /api/v1/fleet returned {status}: {body[:500]}"
    payload = json.loads(body)
    assert isinstance(payload, dict), payload
    hosts = payload.get("hosts")
    assert isinstance(hosts, list), payload
    local = next((h for h in hosts if isinstance(h, dict) and h.get("host_id") == "local"), None)
    assert local is not None, f"no local host registered in fleet: {hosts!r}"
    assert local.get("online") is True, local
    caps = local.get("capabilities")
    assert isinstance(caps, dict), local
    assert int(caps.get("num_cpus", 0)) >= 1, caps
    assert isinstance(caps.get("has_bwrap"), bool), caps
    assert int(local.get("max_workers", 0)) >= 1, local


def test_all_targets_coverage_and_single_target_python_coverage(
    live_arena: dict[str, object],
) -> None:
    base_url = str(live_arena["base_url"])
    alpha_id = str(live_arena["target_ids"][0])

    status, body, _ = _http_get(f"{base_url}/api/v1/coverage")
    assert status == 200, f"GET /api/v1/coverage returned {status}: {body[:500]}"
    payload = json.loads(body)
    assert isinstance(payload, dict), payload
    targets = payload.get("targets")
    assert isinstance(targets, list), payload
    assert len(targets) == 2, targets
    for entry in targets:
        assert isinstance(entry, dict), entry
        for key in ("target_id", "name", "language", "line_coverage_pct", "blocker_count"):
            assert key in entry, f"coverage entry missing {key!r}: {entry!r}"

    status, body, _ = _http_post(f"{base_url}/api/v1/coverage/{alpha_id}/refresh")
    assert status == 200, (
        f"POST /api/v1/coverage/{alpha_id}/refresh returned {status}: {body[:500]}"
    )
    refreshed = json.loads(body)
    assert isinstance(refreshed, dict), refreshed
    files = refreshed.get("files")
    assert isinstance(files, list) and files, f"coverage refresh produced no files: {refreshed!r}"

    # Each file entry should expose real source lines with ``text``.
    saw_text = False
    for file_entry in files:
        if not isinstance(file_entry, dict):
            continue
        lines = file_entry.get("lines")
        if isinstance(lines, list):
            for line in lines:
                if isinstance(line, dict) and isinstance(line.get("text"), str) and line["text"]:
                    saw_text = True
                    break
        if saw_text:
            break
    assert saw_text, f"coverage report lines missing real source text: {files!r}"

    if shutil.which("bwrap") and shutil.which("python3"):
        assert float(refreshed.get("total_covered_lines", 0)) > 0, refreshed
        assert float(refreshed.get("line_coverage_pct", 0)) > 0, refreshed

    status, body, _ = _http_get(f"{base_url}/api/v1/coverage/{alpha_id}")
    assert status == 200, f"GET /api/v1/coverage/{alpha_id} returned {status}: {body[:500]}"
    single = json.loads(body)
    assert isinstance(single, dict), single
    assert single.get("target_id") == refreshed.get("target_id", alpha_id) or (
        single.get("target_id") == alpha_id
    ), single
    assert single.get("line_coverage_pct") == refreshed.get("line_coverage_pct"), (
        single,
        refreshed,
    )


def test_all_targets_corpus_tagged_by_target(live_arena: dict[str, object]) -> None:
    base_url = str(live_arena["base_url"])
    status, body, _ = _http_get(f"{base_url}/api/v1/corpus")
    assert status == 200, f"GET /api/v1/corpus returned {status}: {body[:500]}"
    payload = json.loads(body)
    assert isinstance(payload, dict), payload
    assert payload.get("total") == 5, payload
    assert payload.get("target_count") == 2, payload
    seeds = payload.get("seeds") or payload.get("items") or payload.get("entries")
    assert isinstance(seeds, list) and len(seeds) == 5, payload
    for seed in seeds:
        assert isinstance(seed, dict), seed
        assert "target_id" in seed, seed
        assert "language" in seed, seed


def test_per_target_telemetry_endpoint(live_arena: dict[str, object]) -> None:
    base_url = str(live_arena["base_url"])
    target_id = str(live_arena["target_ids"][0])
    status, body, _ = _http_get(f"{base_url}/api/v1/telemetry/targets/{target_id}")
    assert status == 200, (
        f"GET /api/v1/telemetry/targets/{target_id} returned {status}: {body[:500]}"
    )
    payload = json.loads(body)
    assert isinstance(payload, dict), payload
    assert payload.get("target_id") == target_id, payload
    points = payload.get("points")
    assert isinstance(points, list), payload


def _insert_crash_row(db_path: Path, target_id: str) -> str:
    """Insert a deterministic crash record into the campaign SQLite DB."""
    crash_id = uuid.uuid4().hex
    conn = sqlite3.connect(str(db_path))
    try:
        cur = conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
        tables = {row[0] for row in cur.fetchall()}
        crash_tables = {t for t in tables if "crash" in t.lower()}
        assert crash_tables, f"no crash table found in {tables!r}"
        table = sorted(crash_tables)[0]

        cur.execute(f"PRAGMA table_info({table})")
        columns = [(row[1], row[2], row[4]) for row in cur.fetchall()]
        col_names = [c[0] for c in columns]

        row: dict[str, object] = {}
        for name, col_type, default in columns:
            lower = name.lower()
            ctype = (col_type or "").lower()
            if lower in ("id", "crash_id"):
                row[name] = crash_id
            elif lower == "target_id":
                row[name] = target_id
            elif lower in ("file", "path", "artifact_path", "crash_path"):
                row[name] = f"/tmp/{crash_id}.bin"
            elif lower in ("input", "input_path", "input_sha256", "sha256", "hash"):
                row[name] = crash_id
            elif lower in ("kind", "crash_kind", "type"):
                row[name] = "crash"
            elif lower in ("size", "input_size"):
                row[name] = 4
            elif "time" in lower or "ts" in lower:
                if ctype in ("integer", "real"):
                    row[name] = int(time.time())
                else:
                    row[name] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            elif ctype in ("integer", "int"):
                row[name] = 0
            elif ctype in ("real", "double", "float"):
                row[name] = 0.0
            elif default is None:
                row[name] = ""

        names = list(row.keys())
        placeholders = ",".join("?" for _ in names)
        cur.execute(
            f"INSERT INTO {table} ({','.join(names)}) VALUES ({placeholders})",
            [row[n] for n in names],
        )
        conn.commit()
        assert "id" in col_names or "crash_id" in col_names
    finally:
        conn.close()
    return crash_id


def test_crash_capabilities_and_git_bisect_precheck(live_arena: dict[str, object]) -> None:
    base_url = str(live_arena["base_url"])
    db_path = Path(str(live_arena["db_path"]))
    target_id = str(live_arena["target_ids"][0])

    crash_id = _insert_crash_row(db_path, target_id)

    status, body, _ = _http_get(f"{base_url}/api/v1/crashes/{crash_id}")
    assert status == 200, f"GET /api/v1/crashes/{crash_id} returned {status}: {body[:500]}"
    crash = json.loads(body)
    assert isinstance(crash, dict), crash
    caps = crash.get("capabilities")
    assert isinstance(caps, dict), f"crash response missing capabilities: {crash!r}"
    assert caps.get("can_bisect") is False, caps
    reason = caps.get("bisect_unavailable_reason")
    assert isinstance(reason, str) and reason, caps

    status, body, _ = _http_post(f"{base_url}/api/v1/crashes/{crash_id}/bisect", {})
    assert status == 400, (
        f"POST /api/v1/crashes/{crash_id}/bisect returned {status} (expected 400): {body[:500]}"
    )
    err = json.loads(body)
    assert isinstance(err, dict), err
    message = err.get("error") or err.get("detail") or err.get("message") or ""
    assert "git" in str(message).lower() or "bisect" in str(message).lower(), err


def test_history_campaigns_live_stats_enrichment(live_arena: dict[str, object]) -> None:
    base_url = str(live_arena["base_url"])
    status, body, _ = _http_get(f"{base_url}/api/v1/history/campaigns")
    assert status == 200, f"GET /api/v1/history/campaigns returned {status}: {body[:500]}"
    payload = json.loads(body)
    assert isinstance(payload, (dict, list)), payload
    campaigns = payload.get("campaigns") if isinstance(payload, dict) else payload
    assert isinstance(campaigns, list) and campaigns, f"no campaigns in history: {payload!r}"
    for entry in campaigns:
        assert isinstance(entry, dict), entry
        for key in ("total_execs", "cov_edges", "unique_crashes", "state"):
            assert key in entry, f"history campaign missing {key!r}: {entry!r}"


if __name__ == "__main__":  # pragma: no cover
    sys.exit(pytest.main([__file__, "-v"]))