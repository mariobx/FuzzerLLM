import contextlib
import json
import os
import signal
import socket
import subprocess
import time
from pathlib import Path

import httpx
import pytest


def find_binary(name: str) -> Path | None:
    """Locate binary in release or debug directories."""
    base_dir = Path("arena/target")
    for build_type in ["release", "debug"]:
        path = base_dir / build_type / name
        if path.exists():
            return path
    return None


@pytest.fixture(scope="module")
def binaries():
    hub = find_binary("fuzzerllm-arena")
    agent = find_binary("arena-agent")
    if not hub or not agent:
        pytest.skip(f"Binaries not found. Hub: {hub}, Agent: {agent}")
    return hub, agent


def get_free_port() -> int:
    """Find a free port using a socket."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class ProcessManager:
    def __init__(self):
        self.procs: list[subprocess.Popen] = []

    def start(self, args: list[str], env: dict[str, str] | None = None) -> subprocess.Popen:
        current_env = os.environ.copy()
        if env is not None:
            current_env.update(env)
        proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=current_env)
        self.procs.append(proc)
        return proc

    def cleanup(self):
        for proc in self.procs:
            if proc.poll() is None:
                with contextlib.suppress(ProcessLookupError):
                    os.kill(proc.pid, signal.SIGKILL)
                proc.wait()


def test_agent_refuses_without_danger_flag_and_token(binaries):
    _, agent_bin = binaries
    pm = ProcessManager()

    try:
        # 1. Without danger flag
        p1 = pm.start([str(agent_bin), "--hub", "ws://127.0.0.1:9999/ws/agent", "--token", "tok"])
        p1.wait(timeout=10)
        assert p1.returncode == 2

        # 2. Without token (ensure FUZZERLLM_ARENA_TOKEN is cleared)
        env_no_token = {k: v for k, v in os.environ.items() if k != "FUZZERLLM_ARENA_TOKEN"}
        p2 = pm.start(
            [str(agent_bin), "--hub", "ws://127.0.0.1:9999/ws/agent", "--dangerously-execute-created-code"],
            env=env_no_token,
        )
        p2.wait(timeout=10)
        assert p2.returncode == 2
    finally:
        pm.cleanup()


def test_hub_and_two_agents_register_and_failover(binaries, tmp_path):
    hub_bin, agent_bin = binaries
    pm = ProcessManager()

    # Setup dummy files
    dummy_c = tmp_path / "dummy.c"
    dummy_c.write_text("int main() { return 0; }")
    corpus_dir = tmp_path / "corpus"
    corpus_dir.mkdir()

    manifest_data = {
        "schema_version": 1,
        "campaign_name": "dist_test",
        "source_root": str(tmp_path),
        "run_dir": str(tmp_path),
        "targets": [
            {
                "id": "t1",
                "name": "t1",
                "language": "c",
                "harness_path": str(dummy_c),
                "binary_path": None,
                "corpus_dir": str(corpus_dir),
                "dict_path": None,
                "source_files": [],
                "lanes": [
                    {
                        "id": "default",
                        "engine": "lib_fuzzer",
                        "sanitizer": "none",
                        "binary_path": None,
                        "extra_args": [],
                    }
                ],
                "static_reachability": None,
                "static_blockers": [],
            }
        ],
    }
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(manifest_data))

    token = "dist-test-token"
    port = get_free_port()
    hub_url = f"http://127.0.0.1:{port}"
    ws_url = f"ws://127.0.0.1:{port}/ws/agent"
    headers = {"Authorization": f"Bearer {token}"}
    db_path = tmp_path / "hub.sqlite3"

    try:
        # Start Hub
        pm.start(
            [
                str(hub_bin),
                "--manifest",
                str(manifest_path.absolute()),
                "--dangerously-execute-created-code",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--auth-token",
                token,
                "--db",
                str(db_path),
            ]
        )

        # Poll Health
        with httpx.Client() as client:
            healthy = False
            for _ in range(10):
                try:
                    resp = client.get(f"{hub_url}/api/v1/health", headers=headers)
                    if resp.status_code == 200:
                        healthy = True
                        break
                except httpx.RequestError:
                    pass
                time.sleep(1)
            assert healthy, "Hub failed to become healthy"

            # Start Agent A
            pm.start(
                [
                    str(agent_bin),
                    "--hub",
                    ws_url,
                    "--host-id",
                    "agent-a",
                    "--token",
                    token,
                    "--dangerously-execute-created-code",
                ]
            )

            # Start Agent B
            proc_b = pm.start(
                [
                    str(agent_bin),
                    "--hub",
                    ws_url,
                    "--host-id",
                    "agent-b",
                    "--token",
                    token,
                    "--dangerously-execute-created-code",
                ]
            )

            # Poll for registration
            registered = False
            for _ in range(20):
                try:
                    resp = client.get(f"{hub_url}/api/v1/fleet", headers=headers)
                    if resp.status_code == 200:
                        fleet = resp.json()
                        hosts = fleet.get("hosts", [])
                        # Check if both agents are online and have capabilities
                        a_online = any(
                            h["host_id"] == "agent-a"
                            and h["online"]
                            and h.get("capabilities", {}).get("num_cpus", 0) >= 1
                            for h in hosts
                        )
                        b_online = any(
                            h["host_id"] == "agent-b"
                            and h["online"]
                            and h.get("capabilities", {}).get("num_cpus", 0) >= 1
                            for h in hosts
                        )
                        if a_online and b_online:
                            registered = True
                            break
                except (httpx.RequestError, KeyError):
                    pass
                time.sleep(1)

            assert registered, "Agents failed to register with online status and capabilities"

            # Kill Agent B
            os.kill(proc_b.pid, signal.SIGKILL)
            proc_b.wait()

            # Verify Failover
            failover_detected = False
            for _ in range(15):
                try:
                    resp = client.get(f"{hub_url}/api/v1/fleet", headers=headers)
                    if resp.status_code == 200:
                        hosts = {h["host_id"]: h for h in resp.json().get("hosts", [])}
                        if (
                            hosts.get("agent-b", {}).get("online") is False
                            and hosts.get("agent-a", {}).get("online") is True
                        ):
                            failover_detected = True
                            break
                except (httpx.RequestError, KeyError):
                    pass
                time.sleep(1)

            assert failover_detected, "Hub did not mark agent-b as offline or agent-a as still online"

            # Verify Hub Health
            health_resp = client.get(f"{hub_url}/api/v1/health", headers=headers)
            assert health_resp.status_code == 200

    finally:
        pm.cleanup()
