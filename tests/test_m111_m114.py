from __future__ import annotations

import asyncio
import json
from pathlib import Path

from aiohttp.test_utils import TestClient, TestServer

from fuzzer_llm.visualizer.server import create_app


def test_api_compliance_aggregates_projects(tmp_path: Path):
    proj_a = tmp_path / "proj_a"
    proj_a.mkdir()
    (proj_a / "oss_fuzz_compliance.json").write_text(json.dumps({"compliant": True, "issues": []}))

    proj_b = tmp_path / "proj_b" / "reports"
    proj_b.mkdir(parents=True)
    (proj_b / "oss_fuzz_compliance.json").write_text(json.dumps({"compliant": False, "issues": [{"code": "X"}]}))

    async def _run():
        app = create_app(tmp_path)
        async with TestServer(app) as server, TestClient(server) as client:
            resp = await client.get("/api/compliance")
            assert resp.status == 200
            data = await resp.json()
            assert data["total"] == 2
            assert data["compliant_count"] == 1
            assert "proj_a" in data["projects"]
            assert "proj_b" in data["projects"]

    asyncio.run(_run())

def test_api_summary_returns_json_and_empty_default(tmp_path: Path):
    async def _run():
        app = create_app(tmp_path)
        async with TestServer(app) as server, TestClient(server) as client:
            # Empty dir
            resp = await client.get("/api/summary")
            assert resp.status == 200
            assert await resp.json() == {}

            # With data
            (tmp_path / "run_summary.json").write_text(json.dumps({"languages": ["c", "kotlin"], "targets_total": 4}))
            resp = await client.get("/api/summary")
            assert resp.status == 200
            assert await resp.json() == {"languages": ["c", "kotlin"], "targets_total": 4}

    asyncio.run(_run())

def test_api_artifact_intact_and_blocks_traversal(tmp_path: Path):
    artifact = tmp_path / "a.txt"
    artifact.write_text("hello")

    async def _run():
        app = create_app(tmp_path)
        async with TestServer(app) as server, TestClient(server) as client:
            # Intact
            resp = await client.get("/api/artifact", params={"path": "a.txt"})
            assert resp.status == 200
            assert await resp.text() == "hello"

            # Traversal
            resp = await client.get("/api/artifact", params={"path": "../etc/passwd"})
            assert resp.status == 403

    asyncio.run(_run())

def test_insights_js_served_and_no_innerhtml(tmp_path: Path):
    js_path = Path("src/fuzzer_llm/visualizer/static/insights.js")
    assert js_path.exists(), f"{js_path} not found"
    
    content = js_path.read_text()
    assert ".innerHTML" not in content, "insights.js should not use .innerHTML"

    async def _run():
        app = create_app(tmp_path)
        async with TestServer(app) as server, TestClient(server) as client:
            # Check JS served
            resp = await client.get("/static/insights.js")
            assert resp.status == 200
            
            # Check index contains links
            resp = await client.get("/")
            html = await resp.text()
            assert "insights.js" in html
            assert "compliance-badge" in html

    asyncio.run(_run())

def test_server_resolves_kotlin_and_swift_harnesses(tmp_path: Path):
    server_file = Path("src/fuzzer_llm/visualizer/server.py")
    assert server_file.exists(), f"{server_file} not found"
    
    content = server_file.read_text()
    assert "FuzzTarget.kt" in content
    assert "FuzzTarget.swift" in content
