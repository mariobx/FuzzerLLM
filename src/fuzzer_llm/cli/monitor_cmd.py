"""Headless terminal arena monitor & SQLite inspector (M265).

Read-only: zero untrusted target execution.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any

import httpx
import typer

from fuzzer_llm.verification.ci_regression_gate import load_metrics_from_sqlite

ARG_SOURCE: str = typer.Argument(..., help="Arena server URL or local SQLite DB path.")
OPT_TOKEN: str | None = typer.Option(None, "--token", help="Bearer token for authenticated Arena API.")
OPT_ONCE: bool = typer.Option(True, "--once/--watch", help="Fetch once and exit (default) or loop until Ctrl-C.")
OPT_INTERVAL: float = typer.Option(5.0, "--interval", help="Polling interval in seconds for --watch mode.")
OPT_JSON: bool = typer.Option(False, "--json", help="Emit raw JSON instead of the rendered dashboard.")


def fetch_monitor_snapshot(
    source: str,
    *,
    token: str | None = None,
    timeout_secs: float = 5.0,
) -> dict[str, Any]:
    """Fetch a normalized monitor snapshot from a live Arena server or a local SQLite DB."""
    if source.startswith(("http://", "https://")):
        headers: dict[str, str] = {}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        try:
            with httpx.Client(timeout=timeout_secs, headers=headers) as client:
                health = client.get(f"{source.rstrip('/')}/api/v1/health").json()
                campaign = client.get(f"{source.rstrip('/')}/api/v1/campaign").json()
                crashes = client.get(f"{source.rstrip('/')}/api/v1/crashes").json()
        except httpx.HTTPError as exc:
            raise typer.Exit(2) from exc

        return {
            "source": source,
            "source_type": "live_http",
            "status": health.get("status", "ok"),
            "campaign": campaign,
            "cov_edges": int(campaign.get("cov_edges", 0)),
            "total_execs": int(campaign.get("total_execs", 0)),
            "execs_per_sec": float(campaign.get("execs_per_sec", 0.0)),
            "worker_count": int(campaign.get("worker_count", 0)),
            "crashes": crashes if isinstance(crashes, list) else [],
            "unique_crashes": len(crashes) if isinstance(crashes, list) else 0,
        }

    db_path = Path(source)
    if not db_path.exists():
        raise FileNotFoundError(f"SQLite DB not found: {db_path}")

    metrics = load_metrics_from_sqlite(db_path)
    return {
        "source": str(db_path),
        "source_type": "sqlite",
        "status": "ok",
        "campaign": {"campaign_id": metrics.campaign_id},
        "cov_edges": metrics.cov_edges,
        "total_execs": metrics.total_execs,
        "execs_per_sec": metrics.execs_per_sec,
        "worker_count": 0,
        "crashes": metrics.crashes,
        "unique_crashes": len(metrics.crashes),
    }


def render_monitor_text(snapshot: dict[str, Any]) -> str:
    """Render a clean terminal dashboard from a monitor snapshot."""
    lines: list[str] = []
    lines.append("╔══════════════════════════════════════════════════════════╗")
    lines.append("║           FuzzerLLM Arena Monitor — M265                 ║")
    lines.append("╚══════════════════════════════════════════════════════════╝")
    lines.append("")
    lines.append(f"  Source : {snapshot['source']}")
    lines.append(f"  Type   : {snapshot['source_type']}")
    lines.append(f"  Status : {snapshot['status']}")
    lines.append("")
    lines.append("  ┌─────────────────────────────────────────────────────────────┐")
    lines.append("  │  Execs        │  Execs/s    │  Edges    │  Workers │ Crashes │")
    lines.append("  ├───────────────┼─────────────┼───────────┼───────────┼─────────┤")
    lines.append(
        f"  │  {snapshot['total_execs']:>11}  │  {snapshot['execs_per_sec']:>9.2f}  │  {snapshot['cov_edges']:>7}  │  {snapshot['worker_count']:>7}  │  {snapshot['unique_crashes']:>7}  │"
    )
    lines.append("  └───────────────┴─────────────┴───────────┴───────────┴─────────┘")
    lines.append("")

    crashes: list[dict[str, Any]] = snapshot.get("crashes", [])
    if crashes:
        lines.append("  Top Crashes:")
        lines.append("  ┌─────────────────────────────────────────────────────────────┐")
        lines.append("  │  ID          │  Type                        │  Count   │  First Seen       │")
        lines.append("  ├──────────────┼──────────────────────────────┼───────────┼──────────────────┤")
        for crash in crashes[:10]:
            cid = str(crash.get("signature") or crash.get("signal") or crash.get("id") or "?")[:12]
            ctype = str(crash.get("error_kind") or crash.get("crash_type") or crash.get("type") or "unknown")[:24]
            count = int(crash.get("count", 1))
            first_seen = str(crash.get("first_seen", "?"))[:16]
            lines.append(f"  │  {cid:<12}  │  {ctype:<24}  │  {count:>7}  │  {first_seen:<16}  │")
        lines.append("  └──────────────┴──────────────────────────────┴───────────┴──────────────────┘")
    else:
        lines.append("  No crashes recorded.")
    lines.append("")
    return "\n".join(lines)


def monitor_command(
    source: str = ARG_SOURCE,
    token: str | None = OPT_TOKEN,
    once: bool = OPT_ONCE,
    interval: float = OPT_INTERVAL,
    as_json: bool = OPT_JSON,
) -> None:
    """Monitor an Arena server or local SQLite DB (read-only)."""
    try:
        while True:
            snapshot = fetch_monitor_snapshot(source, token=token)
            if as_json:
                print(json.dumps(snapshot, indent=2, default=str))
            else:
                print(render_monitor_text(snapshot))
            if once:
                break
            time.sleep(interval)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise typer.Exit(2) from exc
    except KeyboardInterrupt:
        print("\nmonitor stopped.", file=sys.stderr)
        raise typer.Exit(0) from None
