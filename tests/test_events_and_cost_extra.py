"""Extra coverage for pipeline events, cost tracker, visualizer server, ingestion."""
import asyncio
import socket
import urllib.request
from pathlib import Path
from types import SimpleNamespace

from aiohttp.test_utils import TestClient, TestServer

from atheris_llm.cost_tracker import PipelineCostTracker
from atheris_llm.pipeline_events import (
    PipelineEvent,
    PipelineEventBus,
    find_events_jsonl,
    find_harness_py,
    find_trajectory,
    find_triage_report,
    resolve_target_dir_from_trajectory,
)
from atheris_llm.target_ingestion.smell_filter import is_smelly
from atheris_llm.target_ingestion.target_discovery import resolve_source_repo
from atheris_llm.visualizer.server import create_app, run_visualizer_in_background


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_event_bus_subscribe_emit_unsubscribe():
    bus = PipelineEventBus()
    received = []
    cb = lambda event: received.append(event)
    bus.subscribe(cb)
    bus.emit("stage_done", target_id="t1", slug="s1", stage="1a", payload={"ok": True})
    assert len(received) == 1
    assert isinstance(received[0], PipelineEvent)
    bus.unsubscribe(cb)
    bus.emit("stage_done", target_id="t2", slug="s2", stage="1b", payload={"ok": False})
    assert len(received) == 1


def test_resolve_target_dir_from_trajectory():
    nested = Path("/tmp/x/target/metadata/x_trajectory.json")
    assert resolve_target_dir_from_trajectory(nested) == Path("/tmp/x/target")
    flat = Path("/tmp/x/flat/x_trajectory.json")
    assert resolve_target_dir_from_trajectory(flat) == Path("/tmp/x/flat")


def test_find_helpers(tmp_path):
    target = tmp_path / "target"
    assert find_trajectory(target) is None
    assert find_events_jsonl(target) is None
    assert find_harness_py(target) is None
    assert find_triage_report(target) is None

    meta = target / "metadata"
    meta.mkdir(parents=True)
    traj = meta / "x_trajectory.json"
    traj.write_text("{}")
    events = meta / "events.jsonl"
    events.write_text("{}\n")
    harness = target / "harness" / "atheris_harness.py"
    harness.parent.mkdir(parents=True)
    harness.write_text("# harness\n")
    triage = target / "crashes" / "triage_report.json"
    triage.parent.mkdir(parents=True)
    triage.write_text("{}")

    assert find_trajectory(target) == traj
    assert find_events_jsonl(target) == events
    assert find_harness_py(target) == harness
    assert find_triage_report(target) == triage


def test_cost_tracker_unknown_model(monkeypatch):
    

    def _boom(*args, **kwargs):
        raise RuntimeError("unknown model")

    monkeypatch.setattr("litellm.completion_cost", _boom)
    tracker = PipelineCostTracker()
    tracker.reset_target("t1")
    call = SimpleNamespace(usage=SimpleNamespace(prompt_tokens=10, completion_tokens=20))
    tracker.record_llm_call(call, role="synth", model_name="openai/custom", stage="synthesize")
    summary = tracker.get_target_summary()
    assert summary["calls"] == 1
    assert summary["total_tokens"] == 30
    assert summary["cost_usd"] == 0.0
    assert tracker.get_batch_summary()["total_tokens"] == 30


def test_visualizer_background_server(tmp_path):
    port = _free_port()
    thread, handle = run_visualizer_in_background(tmp_path, host="127.0.0.1", port=port)
    try:
        url = f"http://127.0.0.1:{port}/api/tabs"
        resp = urllib.request.urlopen(url, timeout=3)
        assert resp.status == 200
        body = resp.read()
        assert isinstance(body, bytes)
    finally:
        handle.stop()
        thread.join(timeout=3)
    assert not thread.is_alive()


def test_visualizer_tab_and_artifact_errors(tmp_path):
    app = create_app(tmp_path)

    async def _run():
        async with TestClient(TestServer(app)) as client:
            resp = await client.get("/api/tab/notanint")
            assert resp.status == 400
            resp = await client.get("/api/artifact")
            assert resp.status == 400

    asyncio.run(_run())


def test_smell_filter_thresholds():
    assert is_smelly("def f():\n    return 1\n", threshold=65.0) is False
    assert is_smelly("def broken(:\n", threshold=65.0) is False


def test_resolve_source_repo(tmp_path):
    assert resolve_source_repo(tmp_path, None) == tmp_path.resolve()