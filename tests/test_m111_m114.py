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

            # Fallback from metadata_index.json when run_summary.json is absent
            (tmp_path / "metadata_index.json").write_text(
                json.dumps(
                    {
                        "runs": [
                            {
                                "target_id": "t1",
                                "slug": "t1",
                                "language": "kotlin",
                                "quality_tier": "GOLD",
                                "quality_score": 90.0,
                                "oracle_mode": "invariant",
                            },
                            {
                                "target_id": "t2",
                                "slug": "t2",
                                "language": "swift",
                                "quality_tier": "SILVER",
                                "quality_score": 70.0,
                            },
                        ]
                    }
                )
            )
            resp = await client.get("/api/summary")
            assert resp.status == 200
            fallback = await resp.json()
            assert fallback["total_targets"] == 2
            assert fallback["tiers"]["GOLD"] == 1
            assert fallback["tiers"]["SILVER"] == 1
            assert fallback["languages"] == ["kotlin", "swift"]
            assert fallback["avg_quality_score"] == 80.0
            assert fallback["oracle_mode"] == "invariant"

            # Explicit run_summary.json wins
            (tmp_path / "run_summary.json").write_text(json.dumps({"languages": ["c", "kotlin"], "targets_total": 4}))
            resp = await client.get("/api/summary")
            assert resp.status == 200
            assert await resp.json() == {"languages": ["c", "kotlin"], "targets_total": 4}

    asyncio.run(_run())


def test_api_tabs_and_tab_detail_fields(tmp_path: Path):
    slug = "kt_target"
    tdir = tmp_path / slug
    (tdir / "reports").mkdir(parents=True)
    (tdir / "FuzzTarget.kt").write_text("object FuzzTarget {}")
    (tdir / "reports" / "cost_summary.json").write_text(json.dumps({"total_cost_usd": 0.12}))
    (tdir / "reports" / "repair_history.json").write_text(json.dumps([{"attempt": 1, "ok": True}]))
    (tdir / "reports" / "static_checks.json").write_text(json.dumps({"overall_status": "CLEAN"}))
    (tmp_path / "metadata_index.json").write_text(
        json.dumps(
            {
                "runs": [
                    {
                        "target_id": "kt:url",
                        "slug": slug,
                        "language": "kotlin",
                        "quality_tier": "GOLD",
                        "tier_reasons": ["clean static checks"],
                        "quality_score": 92.0,
                        "static_status": "CLEAN",
                    }
                ]
            }
        )
    )

    async def _run():
        app = create_app(tmp_path)
        async with TestServer(app) as server, TestClient(server) as client:
            tabs_resp = await client.get("/api/tabs")
            assert tabs_resp.status == 200
            tabs = await tabs_resp.json()
            assert len(tabs) == 1
            assert tabs[0]["language"] == "kotlin"

            # Tab index is 1-based; 0 is out of bounds (404)
            bad_resp = await client.get("/api/tab/0")
            assert bad_resp.status == 404

            tab_resp = await client.get("/api/tab/1")
            assert tab_resp.status == 200
            detail = await tab_resp.json()
            assert detail["cost_summary"] == {"total_cost_usd": 0.12}
            assert detail["tier_reasons"] == ["clean static checks"]
            assert detail["repair_history"] == [{"attempt": 1, "ok": True}]
            assert isinstance(detail["stages"], dict)
            assert detail["stages"]["3"]["status"] == "done"
            assert detail["harness"] == "object FuzzTarget {}"

    asyncio.run(_run())


def test_api_compliance_missing_run_dir(tmp_path: Path):
    missing = tmp_path / "does_not_exist"

    async def _run():
        app = create_app(missing)
        async with TestServer(app) as server, TestClient(server) as client:
            resp = await client.get("/api/compliance")
            assert resp.status == 200
            assert await resp.json() == {"projects": {}, "compliant_count": 0, "total": 0}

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

            # Null byte injection (URL-encoded)
            resp = await client.get("/api/artifact?path=a.txt%00.json")
            assert resp.status == 403

    asyncio.run(_run())


def test_insights_js_served_and_no_dom_sinks(tmp_path: Path):
    static_dir = Path("src/fuzzer_llm/visualizer/static")
    for js_file in sorted(static_dir.glob("*.js")):
        content = js_file.read_text(encoding="utf-8")
        assert ".innerHTML" not in content, f"{js_file.name} must not use .innerHTML"
        assert ".outerHTML" not in content, f"{js_file.name} must not use .outerHTML"
        assert "document.write" not in content, f"{js_file.name} must not use document.write"

    async def _run():
        app = create_app(tmp_path)
        async with TestServer(app) as server, TestClient(server) as client:
            resp = await client.get("/static/insights.js")
            assert resp.status == 200

            resp = await client.get("/")
            html = await resp.text()
            assert "insights.js" in html
            assert "compliance-badge" in html

    asyncio.run(_run())


def test_server_resolves_kotlin_and_swift_harnesses(tmp_path: Path):
    (tmp_path / "kt_t").mkdir()
    (tmp_path / "kt_t" / "FuzzTarget.kt").write_text("// kotlin harness")
    (tmp_path / "sw_t").mkdir()
    (tmp_path / "sw_t" / "FuzzTarget.swift").write_text("// swift harness")
    (tmp_path / "metadata_index.json").write_text(
        json.dumps(
            {
                "runs": [
                    {"target_id": "kt", "slug": "kt_t", "language": "kotlin"},
                    {"target_id": "sw", "slug": "sw_t", "language": "swift"},
                ]
            }
        )
    )

    async def _run():
        app = create_app(tmp_path)
        async with TestServer(app) as server, TestClient(server) as client:
            kt_resp = await client.get("/api/tab/1")
            assert kt_resp.status == 200
            assert (await kt_resp.json())["harness"] == "// kotlin harness"

            sw_resp = await client.get("/api/tab/2")
            assert sw_resp.status == 200
            assert (await sw_resp.json())["harness"] == "// swift harness"

    asyncio.run(_run())
