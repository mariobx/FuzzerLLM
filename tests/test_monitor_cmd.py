"""Tests for fuzzer_llm.cli.monitor_cmd (M265 headless monitor)."""

from __future__ import annotations

import json
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import typer
from typer.testing import CliRunner

from fuzzer_llm.cli.monitor_cmd import (
    fetch_monitor_snapshot,
    monitor_command,
    render_monitor_text,
)

runner = CliRunner()


def _make_sqlite_db(db_path: Path) -> None:
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.execute(
        "CREATE TABLE campaigns (id INTEGER PRIMARY KEY, name TEXT NOT NULL)"
    )
    cur.execute(
        "CREATE TABLE telemetry_snapshots ("
        " id INTEGER PRIMARY KEY,"
        " campaign_id INTEGER NOT NULL,"
        " cov_edges INTEGER NOT NULL,"
        " total_execs INTEGER NOT NULL,"
        " execs_per_sec REAL NOT NULL)"
    )
    cur.execute(
        "CREATE TABLE crashes ("
        " id INTEGER PRIMARY KEY,"
        " campaign_id INTEGER NOT NULL,"
        " signal TEXT NOT NULL,"
        " crash_type TEXT NOT NULL,"
        " first_seen TEXT NOT NULL)"
    )
    cur.execute("INSERT INTO campaigns (name) VALUES ('arena')")
    cur.execute(
        "INSERT INTO telemetry_snapshots (campaign_id, cov_edges, total_execs, execs_per_sec)"
        " VALUES (1, 420, 99000, 1250.5)"
    )
    cur.execute(
        "INSERT INTO crashes (campaign_id, signal, crash_type, first_seen)"
        " VALUES (1, 'sig1', 'heap-buffer-overflow', '2024-01-01T00:00:00Z')"
    )
    conn.commit()
    conn.close()


def test_monitor_sqlite_snapshot_and_render(tmp_path: Path) -> None:
    db_path = tmp_path / "arena.db"
    _make_sqlite_db(db_path)

    snap = fetch_monitor_snapshot(str(db_path))
    assert snap["source_type"] == "sqlite"
    assert snap["cov_edges"] == 420
    assert snap["unique_crashes"] == 1

    txt = render_monitor_text(snap)
    assert "420" in txt
    assert "heap-buffer-overflow" in txt


def test_monitor_cli_once_json_and_missing_file(tmp_path: Path) -> None:
    db_path = tmp_path / "arena.db"
    _make_sqlite_db(db_path)

    wrapper = typer.Typer()
    wrapper.command()(monitor_command)
    result = runner.invoke(wrapper, [str(db_path), "--once", "--json"])
    assert result.exit_code == 0
    payload = json.loads(result.output)
    assert payload["source_type"] == "sqlite"

    missing = tmp_path / "nope.db"
    result2 = runner.invoke(wrapper, [str(missing), "--once", "--json"])
    assert result2.exit_code == 2


def test_monitor_live_http_mocked_server() -> None:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: object) -> None:
            return

        def do_GET(self) -> None:  # noqa: N802
            if self.headers.get("Authorization") != "Bearer secret123":
                self.send_response(401)
                self.end_headers()
                return
            if self.path == "/api/v1/health":
                body = {"status": "ok"}
            elif self.path == "/api/v1/campaign":
                body = {
                    "cov_edges": 420,
                    "total_execs": 99000,
                    "execs_per_sec": 1250.5,
                }
            elif self.path == "/api/v1/crashes":
                body = [
                    {
                        "signal": "sig1",
                        "crash_type": "heap-buffer-overflow",
                        "first_seen": "2024-01-01T00:00:00Z",
                    }
                ]
            else:
                self.send_response(404)
                self.end_headers()
                return
            data = json.dumps(body).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        snap = fetch_monitor_snapshot(f"http://127.0.0.1:{port}", token="secret123")
        assert snap["source_type"] == "live_http"
        assert snap["cov_edges"] == 420
        assert snap["total_execs"] == 99000
        assert snap["execs_per_sec"] == 1250.5
        assert snap["unique_crashes"] == 1
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)
