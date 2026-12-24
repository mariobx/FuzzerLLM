"""Tests for the aiohttp visualizer server (M10): routing, filtering, and traversal safety."""

from __future__ import annotations

import asyncio
import csv
import json
import os
from pathlib import Path

from aiohttp.test_utils import TestClient, TestServer

from fuzzer_llm.visualizer.server import create_app

SLUG = "demo_slug"


def _build_run_dir(root: Path) -> Path:
    """Create a synthetic run directory with all artifacts the server reads."""
    run_dir = root / "run"
    target_dir = run_dir / SLUG
    (target_dir / "harness").mkdir(parents=True)
    (target_dir / "metadata").mkdir()

    runs = [
        {
            "target_id": "target-a",
            "slug": SLUG,
            "quality_tier": "gold",
            "strategy": "greedy",
            "cov_edges": 123,
            "has_target_bug": True,
        }
    ]
    filtered = [
        {
            "target_id": "target-a",
            "file_path": "src/a.c",
            "reason": "unreachable code",
        },
        {
            "target_id": "target-b",
            "file_path": "src/b.c",
            "reason": "duplicate entry",
        },
    ]
    (run_dir / "metadata_index.json").write_text(
        json.dumps({"runs": runs, "filtered_targets": filtered}), encoding="utf-8"
    )

    with (run_dir / "pipeline_runs.csv").open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=["run_id", "target_id"])
        writer.writeheader()
        writer.writerow({"run_id": "r1", "target_id": "target-a"})

    (target_dir / "harness" / "atheris_harness.py").write_text(
        "def llvm_fuzztest_main():\n    pass\n", encoding="utf-8"
    )
    (target_dir / "metadata" / f"{SLUG}_trajectory.json").write_text(
        json.dumps({"steps": [1, 2, 3]}), encoding="utf-8"
    )

    # One valid JSONL line plus one malformed line that must be skipped leniently.
    lines = [json.dumps({"type": "start", "seq": 1}), "{not valid json"]
    (target_dir / "metadata" / "events.jsonl").write_text(
        "\n".join(lines) + "\n", encoding="utf-8"
    )

    os.symlink("/etc/hosts", run_dir / "escape_link")
    return run_dir


def _get(run_dir: Path, url: str) -> tuple[int, str]:
    """Issue one GET through a live TestClient; return (status, body text)."""

    async def main() -> tuple[int, str]:
        async with TestClient(TestServer(create_app(run_dir))) as client:
            resp = await client.get(url)
            return resp.status, await resp.text()

    return asyncio.run(main())


def test_index_serves_html_with_tab_bar(tmp_path: Path) -> None:
    run_dir = _build_run_dir(tmp_path)
    status, body = _get(run_dir, "/")
    assert status == 200
    assert "tab-bar" in body


def test_static_assets_are_served(tmp_path: Path) -> None:
    run_dir = _build_run_dir(tmp_path)
    for url in ("/static/app.js", "/static/styles.css"):
        status, _body = _get(run_dir, url)
        assert status == 200, url


def test_api_tabs_returns_compact_summaries(tmp_path: Path) -> None:
    run_dir = _build_run_dir(tmp_path)
    status, body = _get(run_dir, "/api/tabs")
    assert status == 200
    tabs = json.loads(body)
    assert len(tabs) == 1
    assert tabs[0]["index"] == 1
    assert tabs[0]["slug"] == SLUG
    assert tabs[0]["target_id"] == "target-a"


def test_api_tab_returns_bundle_with_lenient_events(tmp_path: Path) -> None:
    run_dir = _build_run_dir(tmp_path)
    status, body = _get(run_dir, "/api/tab/1")
    assert status == 200
    bundle = json.loads(body)
    assert bundle["index"] == 1
    assert bundle["summary"]["slug"] == SLUG
    assert bundle["harness"] is not None
    # Malformed JSONL line must be skipped without crashing the endpoint.
    assert len(bundle["events"]) == 1
    assert bundle["events"][0]["type"] == "start"


def test_api_tab_out_of_bounds_is_404(tmp_path: Path) -> None:
    run_dir = _build_run_dir(tmp_path)
    status, _body = _get(run_dir, "/api/tab/2")
    assert status == 404


def test_api_filtered_paginates_and_filters(tmp_path: Path) -> None:
    run_dir = _build_run_dir(tmp_path)

    status, body = _get(run_dir, "/api/filtered?page=1&page_size=10")
    assert status == 200
    payload = json.loads(body)
    assert payload["page"] == 1
    assert payload["page_size"] == 10
    assert payload["total"] == 2
    assert len(payload["items"]) == 2

    status, body = _get(run_dir, "/api/filtered?page=1&page_size=10&q=target-b")
    assert status == 200
    payload = json.loads(body)
    assert payload["total"] == 1
    assert payload["items"][0]["target_id"] == "target-b"


def test_api_csv_returns_rows(tmp_path: Path) -> None:
    run_dir = _build_run_dir(tmp_path)
    status, body = _get(run_dir, "/api/csv")
    assert status == 200
    payload = json.loads(body)
    assert payload["total"] == 1
    assert payload["rows"][0]["run_id"] == "r1"


def test_artifact_dotdot_traversal_is_403(tmp_path: Path) -> None:
    run_dir = _build_run_dir(tmp_path)
    status, _body = _get(run_dir, "/api/artifact?path=../../etc/passwd")
    assert status == 403


def test_artifact_url_encoded_traversal_is_403(tmp_path: Path) -> None:
    run_dir = _build_run_dir(tmp_path)
    status, _body = _get(run_dir, "/api/artifact?path=%2e%2e%2fetc%2fpasswd")
    assert status == 403


def test_artifact_symlink_escape_is_403(tmp_path: Path) -> None:
    run_dir = _build_run_dir(tmp_path)
    status, _body = _get(run_dir, "/api/artifact?path=escape_link")
    assert status == 403


def test_artifact_valid_file_is_200(tmp_path: Path) -> None:
    run_dir = _build_run_dir(tmp_path)
    status, body = _get(run_dir, "/api/artifact?path=metadata_index.json")
    assert status == 200
    assert "filtered_targets" in body


def test_artifact_missing_file_is_404(tmp_path: Path) -> None:
    run_dir = _build_run_dir(tmp_path)
    status, _body = _get(run_dir, "/api/artifact?path=nope/missing.txt")
    assert status == 404


def test_static_dotdot_escape_is_403_or_404(tmp_path: Path) -> None:
    run_dir = _build_run_dir(tmp_path)
    status, _body = _get(run_dir, "/static/../server.py")
    assert status in (403, 404)


def test_api_ranking_and_multilang_bundle_fields(tmp_path: Path) -> None:
    run_dir = _build_run_dir(tmp_path)
    status, body = _get(run_dir, "/api/ranking")
    assert status == 200
    assert json.loads(body) == {"targets": [], "total": 0}

    (run_dir / "target_ranking.json").write_text(
        json.dumps([{"target_id": "c:a.c:f:1", "language": "c", "priority_score": 88.5}]),
        encoding="utf-8",
    )
    status, body = _get(run_dir, "/api/ranking")
    assert status == 200
    ranking = json.loads(body)
    assert ranking["total"] == 1
    assert ranking["targets"][0]["priority_score"] == 88.5

    (run_dir / SLUG / "harness" / "build.sh").write_text("#!/bin/sh\necho build\n", encoding="utf-8")
    (run_dir / SLUG / "harness" / "run.sh").write_text("#!/bin/sh\necho run\n", encoding="utf-8")
    status, body = _get(run_dir, "/api/tab/1")
    assert status == 200
    tab = json.loads(body)
    assert "echo build" in tab["build_sh"]
    assert "echo run" in tab["run_sh"]


def test_cli_fuzz_all_targets_and_limit_mutually_exclusive(tmp_path: Path) -> None:
    from typer.testing import CliRunner

    from fuzzer_llm.cli.app import app

    src = tmp_path / "src"
    src.mkdir()
    result = CliRunner().invoke(
        app,
        ["fuzz", "--src-dir", str(src), "--all-targets", "--limit", "2"],
        env={"COLUMNS": "200", "NO_COLOR": "1"},
    )
    assert result.exit_code == 2
    assert "mutually exclusive" in result.output