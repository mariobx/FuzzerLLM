"""E2E tests: visualizer aiohttp server + `fuzz` CLI flag matrix.

Server tests drive `create_app(run_dir)` through `aiohttp.test_utils.TestClient`
inside `asyncio.run(...)` (no pytest-asyncio plugin required). CLI tests use
`typer.testing.CliRunner` with COLUMNS=200 / NO_COLOR=1. No external network
calls are made; the test server binds an ephemeral localhost port only.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

from aiohttp.test_utils import TestClient, TestServer
from typer.testing import CliRunner

from fuzzer_llm.pipeline_events import GLOBAL_EVENT_BUS
from fuzzer_llm.visualizer.server import create_app

CLI_ENV = {"COLUMNS": "200", "NO_COLOR": "1"}


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def _write_index(run_root: Path, n_runs: int = 500) -> None:
    """Write a synthetic metadata_index.json with n_runs runs and filtered items."""
    runs = [
        {
            "target_id": f"t{i:04d}",
            "slug": f"slug_{i:04d}",
            "quality_tier": "A" if i % 3 == 0 else None,
            "strategy": "llm" if i % 2 == 0 else "heuristic",
            "cov_edges": i * 7,
            "has_target_bug": i % 25 == 0,
        }
        for i in range(n_runs)
    ]
    filtered = [
        {
            "target_id": f"t{i:04d}",
            "file_path": f"src/module_{i:03d}.py",
            "reason": "needs triage" if i % 7 == 0 else "candidate",
        }
        for i in range(n_runs)
    ]
    run_root.mkdir(parents=True, exist_ok=True)
    payload = {"runs": runs, "filtered_targets": filtered}
    (run_root / "metadata_index.json").write_text(json.dumps(payload), encoding="utf-8")


def _emit_on_bus(event: dict[str, Any]) -> None:
    GLOBAL_EVENT_BUS.emit(str(event.get("type", "event")), payload=event)


async def _read_sse_data_line(reader: Any, timeout: float) -> str:
    """Read SSE lines until a `data:` payload line arrives (keepalives skipped)."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while True:
        remaining = deadline - loop.time()
        if remaining <= 0:
            raise AssertionError("no SSE data line arrived before timeout")
        line = await asyncio.wait_for(reader.readline(), timeout=remaining)
        if not line:
            raise AssertionError("SSE stream closed before any data line")
        text = line.decode("utf-8").rstrip("\r\n")
        if text.startswith("data: "):
            return text[len("data: ") :]


def _cli_app():
    from fuzzer_llm.cli.app import app

    return app


def _invoke_cli(args: list[str]):
    runner = CliRunner()
    return runner.invoke(_cli_app(), args, env=dict(CLI_ENV))


def _combined_output(result: Any) -> str:
    """Result text across click versions that capture stderr separately or not."""
    try:
        return result.output + result.stderr
    except (AttributeError, ValueError):
        return result.output


# --------------------------------------------------------------------------- #
# /api/tabs + /api/filtered pagination & search (500 synthetic targets)
# --------------------------------------------------------------------------- #


def test_tabs_lists_all_500_synthetic_runs(tmp_path) -> None:
    run_root = tmp_path / "run"
    _write_index(run_root)
    asyncio.run(_tabs_check(run_root))


async def _tabs_check(run_root: Path) -> None:
    async with TestClient(TestServer(create_app(run_root))) as client, (
        client.session.get(client.make_url("/api/tabs"))
    ) as resp:
        assert resp.status == 200
        tabs = await resp.json()
    assert isinstance(tabs, list)
    assert len(tabs) == 500
    assert tabs[0]["index"] == 1
    assert tabs[0]["target_id"] == "t0000"
    assert tabs[499]["index"] == 500
    assert tabs[499]["target_id"] == "t0499"


def test_filtered_pagination_pages_1_to_5(tmp_path) -> None:
    run_root = tmp_path / "run"
    _write_index(run_root)
    asyncio.run(_filtered_pagination_check(run_root))


async def _filtered_pagination_check(run_root: Path) -> None:
    async with TestClient(TestServer(create_app(run_root))) as client:
        for page in range(1, 6):
            params = {"page": str(page), "page_size": "100"}
            async with client.session.get(
                client.make_url("/api/filtered"), params=params
            ) as resp:
                assert resp.status == 200
                body = await resp.json()
            assert body["page"] == page
            assert body["page_size"] == 100
            assert body["total"] == 500
            items = body["items"]
            assert len(items) == 100
            expected = [f"t{(page - 1) * 100 + i:04d}" for i in range(100)]
            assert [item["target_id"] for item in items] == expected
        # A page past the end is empty but still reports the true total.
        async with client.session.get(
            client.make_url("/api/filtered"), params={"page": "6", "page_size": "100"}
        ) as resp:
            body = await resp.json()
        assert body["items"] == []
        assert body["total"] == 500


def test_filtered_substring_search(tmp_path) -> None:
    run_root = tmp_path / "run"
    _write_index(run_root)
    asyncio.run(_filtered_search_check(run_root))


async def _filtered_search_check(run_root: Path) -> None:
    async with TestClient(TestServer(create_app(run_root))) as client, client.session.get(
        client.make_url("/api/filtered"), params={"q": "needs triage", "page_size": "500"}
    ) as resp:
        assert resp.status == 200
        body = await resp.json()
    expected_total = len(range(0, 500, 7))  # 72 reasons carry "needs triage"
    assert body["total"] == expected_total
    assert len(body["items"]) == expected_total
    assert all("needs triage" in item["reason"].lower() for item in body["items"])
    # Search is case-insensitive and matches any of target_id/file_path/reason.
    async with TestClient(TestServer(create_app(run_root))) as client, client.session.get(
        client.make_url("/api/filtered"), params={"q": "T0042"}
    ) as resp:
        assert resp.status == 200
        body = await resp.json()
    assert body["total"] == 1
    assert body["items"][0]["target_id"] == "t0042"


def test_missing_metadata_index_is_graceful(tmp_path) -> None:
    run_root = tmp_path / "empty_run"
    run_root.mkdir()
    asyncio.run(_missing_index_check(run_root))


async def _missing_index_check(run_root: Path) -> None:
    async with TestClient(TestServer(create_app(run_root))) as client:
        async with client.session.get(client.make_url("/api/tabs")) as resp:
            assert resp.status == 200
            assert await resp.json() == []
        async with client.session.get(client.make_url("/api/filtered")) as resp:
            assert resp.status == 200
            body = await resp.json()
    assert body["total"] == 0
    assert body["items"] == []


# --------------------------------------------------------------------------- #
# Live SSE delivery on /api/events via GLOBAL_EVENT_BUS
# --------------------------------------------------------------------------- #


def test_sse_events_stream_delivery(tmp_path) -> None:
    run_root = tmp_path / "run"
    run_root.mkdir()
    asyncio.run(_sse_delivery_check(run_root))


async def _sse_delivery_check(run_root: Path) -> None:
    async with TestClient(TestServer(create_app(run_root))) as client, (
        client.session.get(client.make_url("/api/events"))
    ) as resp:
        assert resp.status == 200
        assert resp.headers.get("Content-Type", "").startswith("text/event-stream")
        # Give the handler time to subscribe before publishing.
        await asyncio.sleep(0.5)
        _emit_on_bus({"type": "e2e-sse-ping", "seq": 1})
        payload = await _read_sse_data_line(resp.content, timeout=15.0)
        assert "e2e-sse-ping" in payload
        assert "seq" in payload
        # Leaving the context manager closes the stream cleanly.


# --------------------------------------------------------------------------- #
# Path-traversal attack matrix on /api/artifact -> all 403
# --------------------------------------------------------------------------- #


def test_artifact_path_traversal_matrix_returns_403(tmp_path) -> None:
    run_root = tmp_path / "run_root"
    run_root.mkdir()
    (run_root / "ok.txt").write_text("inside-ok", encoding="utf-8")
    outside_file = tmp_path / "outside_secret.txt"
    outside_file.write_text("secret", encoding="utf-8")
    (run_root / "escape.txt").symlink_to(outside_file)
    (run_root / "linkdir").symlink_to(tmp_path)
    asyncio.run(_traversal_matrix_check(run_root, outside_file))


async def _traversal_matrix_check(run_root: Path, outside_file: Path) -> None:
    attacks = [
        "../outside_secret.txt",  # plain dot-dot
        "%2e%2e/outside_secret.txt",  # URL-encoded dot-dot (double-decoded server-side)
        str(outside_file),  # absolute path outside the run root
        "/etc/passwd",  # absolute system path
        "escape.txt",  # file symlink escaping the run root
        "linkdir/outside_secret.txt",  # directory symlink escaping the run root
    ]
    async with TestClient(TestServer(create_app(run_root))) as client:
        for attack in attacks:
            async with client.session.get(
                client.make_url("/api/artifact"), params={"path": attack}
            ) as resp:
                status = resp.status
                await resp.read()
            assert status == 403, f"expected 403 for attack {attack!r}, got {status}"
        # Sanity: legitimate in-root paths still work and missing params 400.
        async with client.session.get(
            client.make_url("/api/artifact"), params={"path": "ok.txt"}
        ) as resp:
            assert resp.status == 200
            text = await resp.text()
        assert text == "inside-ok"
        async with client.session.get(client.make_url("/api/artifact")) as resp:
            assert resp.status == 400
            await resp.read()


# --------------------------------------------------------------------------- #
# Malformed events.jsonl + missing triage_report.json handled gracefully
# --------------------------------------------------------------------------- #


def test_tab_tolerates_malformed_events_and_missing_triage(tmp_path) -> None:
    run_root = tmp_path / "run"
    slug = "demo_slug"
    meta_dir = run_root / slug / "metadata"
    meta_dir.mkdir(parents=True)
    (meta_dir / "events.jsonl").write_text(
        "\n".join(
            [
                json.dumps({"type": "ok", "n": 1}),
                '{"broken": ',  # malformed JSON line -> skipped
                "",  # blank line -> skipped
                json.dumps([1, 2, 3]),  # valid JSON but not a dict -> skipped
                json.dumps({"type": "ok2", "n": 2}),
            ]
        ),
        encoding="utf-8",
    )
    # Deliberately NO triage_report.json, NO trajectory, NO harness file.
    index = {
        "runs": [
            {
                "target_id": "t0000",
                "slug": slug,
                "quality_tier": None,
                "strategy": "llm",
                "cov_edges": 3,
                "has_target_bug": False,
            }
        ],
        "filtered_targets": [],
    }
    (run_root / "metadata_index.json").write_text(json.dumps(index), encoding="utf-8")
    asyncio.run(_tab_tolerant_check(run_root))


async def _tab_tolerant_check(run_root: Path) -> None:
    async with TestClient(TestServer(create_app(run_root))) as client, (
        client.session.get(client.make_url("/api/tab/1"))
    ) as resp:
        assert resp.status == 200
        body = await resp.json()
    assert body["index"] == 1
    assert body["summary"]["target_id"] == "t0000"
    assert body["events"] == [{"type": "ok", "n": 1}, {"type": "ok2", "n": 2}]
    assert body["triage_report"] is None
    assert body["trajectory"] is None
    assert body["harness"] is None


# --------------------------------------------------------------------------- #
# CLI flag matrix via typer.testing.CliRunner
# --------------------------------------------------------------------------- #


def test_cli_help_lists_expected_flags() -> None:
    result = _invoke_cli(["fuzz", "--help"])
    assert result.exit_code == 0
    output = result.output
    for flag in (
        "--src-dir",
        "--url",
        "--heuristic-triage",
        "--visualize",
        "--no-visualize",
        "--max-cost-usd",
        "--max-batch-cost-usd",
        "--port",
        "--resume",
        "--keep-alive",
        "--api-base",
        "--api-key",
    ):
        assert flag in output, f"missing flag {flag} in fuzz --help output"


def test_cli_mutually_exclusive_source_args_fail_cleanly(tmp_path) -> None:
    # Neither --src-dir nor --url.
    result = _invoke_cli(["fuzz"])
    assert result.exit_code == 2
    assert "pass exactly one of --src-dir or --url" in _combined_output(result)
    # Both at once -> same clean error, before any pipeline/network work.
    result = _invoke_cli(
        [
            "fuzz",
            "--src-dir",
            str(tmp_path),
            "--url",
            "https://example.invalid/repo.git",
        ]
    )
    assert result.exit_code == 2
    assert "pass exactly one of --src-dir or --url" in _combined_output(result)


def test_cli_heuristic_triage_flag_parses_without_running_pipeline() -> None:
    # Dry check: the flag parses and the command still fails cleanly at arg
    # validation (no source given), proving --heuristic-triage is accepted.
    result = _invoke_cli(["fuzz", "--heuristic-triage"])
    assert result.exit_code == 2
    assert "pass exactly one of --src-dir or --url" in _combined_output(result)