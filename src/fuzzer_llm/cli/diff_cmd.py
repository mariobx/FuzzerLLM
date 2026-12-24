"""CLI subcommand for comparing two fuzzing run directories."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import typer


def _load_index(path: Path) -> dict[str, Any]:
    """Load a run's metadata index, returning an empty dict when unavailable."""
    index_file = path / "metadata_index.json"
    if not index_file.is_file():
        return {}
    try:
        with index_file.open(encoding="utf-8") as handle:
            data = json.load(handle)
    except (json.JSONDecodeError, OSError):
        return {}
    if not isinstance(data, dict):
        return {}
    return data


def _tier_of(entry: dict[str, Any]) -> str:
    """Return the tier label for a target entry, defaulting to 'unknown'."""
    if not isinstance(entry, dict):
        return "unknown"
    tier = entry.get("quality_tier", entry.get("tier"))
    return str(tier) if tier is not None else "unknown"


def _score_of(entry: dict[str, Any]) -> float:
    """Return the numeric score for a target entry, defaulting to 0.0."""
    if not isinstance(entry, dict):
        return 0.0
    score = entry.get("quality_score", entry.get("score"))
    if isinstance(score, (int, float)):
        return float(score)
    return 0.0


_TIER_RANK: dict[str, int] = {
    "FAILED": -1,
    "REJECTED": 0,
    "BRONZE": 1,
    "SILVER": 2,
    "GOLD": 3,
}


def diff_runs(run_a: Path, run_b: Path) -> dict[str, Any]:
    """Compare two fuzzing runs and produce a structured diff summary."""
    index_a = _load_index(run_a)
    index_b = _load_index(run_b)

    targets_a = index_a.get("targets", {})
    targets_b = index_b.get("targets", {})
    if not isinstance(targets_a, dict):
        targets_a = {}
    if not isinstance(targets_b, dict):
        targets_b = {}

    raw_runs_a = index_a.get("runs", [])
    raw_runs_b = index_b.get("runs", [])
    runs_a = {r["target_id"]: r for r in raw_runs_a if isinstance(r, dict) and "target_id" in r} if isinstance(raw_runs_a, list) else (raw_runs_a if isinstance(raw_runs_a, dict) else {})
    runs_b = {r["target_id"]: r for r in raw_runs_b if isinstance(r, dict) and "target_id" in r} if isinstance(raw_runs_b, list) else (raw_runs_b if isinstance(raw_runs_b, dict) else {})

    summary = {"improved": 0, "regressed": 0, "changed": 0, "unchanged": 0, "added": 0, "removed": 0}
    targets: list[dict[str, Any]] = []

    all_ids = sorted(set(targets_a) | set(targets_b) | set(runs_a) | set(runs_b))
    for target_id in all_ids:
        entry_a = targets_a.get(target_id)
        if entry_a is None:
            entry_a = runs_a.get(target_id)
        entry_b = targets_b.get(target_id)
        if entry_b is None:
            entry_b = runs_b.get(target_id)

        if entry_a is None or entry_b is None:
            status = "added" if entry_a is None else "removed"
            summary[status] += 1
            targets.append(
                {
                    "target_id": target_id,
                    "tier_a": _tier_of(entry_a) if entry_a is not None else None,
                    "tier_b": _tier_of(entry_b) if entry_b is not None else None,
                    "score_a": _score_of(entry_a) if entry_a is not None else None,
                    "score_b": _score_of(entry_b) if entry_b is not None else None,
                    "score_delta": None,
                    "status": status,
                }
            )
            continue

        tier_a = _tier_of(entry_a)
        tier_b = _tier_of(entry_b)
        score_a = _score_of(entry_a)
        score_b = _score_of(entry_b)
        delta = round(score_b - score_a, 1)

        if delta > 0:
            status = "improved"
        elif delta < 0:
            status = "regressed"
        elif tier_a != tier_b:
            rank_a = _TIER_RANK.get(tier_a.upper())
            rank_b = _TIER_RANK.get(tier_b.upper())
            if rank_a is not None and rank_b is not None and rank_a != rank_b:
                status = "improved" if rank_b > rank_a else "regressed"
            else:
                status = "changed"
        else:
            status = "unchanged"
        summary[status] += 1

        targets.append(
            {
                "target_id": target_id,
                "tier_a": tier_a,
                "tier_b": tier_b,
                "score_a": score_a,
                "score_b": score_b,
                "score_delta": delta,
                "status": status,
            }
        )

    return {"summary": summary, "targets": targets}


def format_diff_markdown(diff_data: dict[str, Any]) -> str:
    """Render a compact Markdown table comparing two runs."""
    summary = diff_data.get("summary", {})
    lines = [
        "# Diff Summary",
        "",
        f"- Improved: {summary.get('improved', 0)}",
        f"- Regressed: {summary.get('regressed', 0)}",
        f"- Changed: {summary.get('changed', 0)}",
        f"- Unchanged: {summary.get('unchanged', 0)}",
        f"- Added: {summary.get('added', 0)}",
        f"- Removed: {summary.get('removed', 0)}",
        "",
        "| target_id | tier_a | tier_b | score_a | score_b | delta | status |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]

    for target in diff_data.get("targets", []):
        def _fmt(value: Any) -> str:
            if value is None:
                return "-"
            if isinstance(value, float):
                return f"{value:.1f}"
            return str(value).replace("|", "\\|")

        lines.append(
            "| "
            + " | ".join(
                _fmt(target.get(key))
                for key in (
                    "target_id",
                    "tier_a",
                    "tier_b",
                    "score_a",
                    "score_b",
                    "score_delta",
                    "status",
                )
            )
            + " |"
        )

    return "\n".join(lines)


def diff_command(
    run_a: Path = typer.Argument(...),  # noqa: B008
    run_b: Path = typer.Argument(...),  # noqa: B008
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Compare two fuzzing runs and print the resulting diff."""
    if not run_a.is_dir():
        typer.secho(f"Error: run directory not found: {run_a}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)
    if not run_b.is_dir():
        typer.secho(f"Error: run directory not found: {run_b}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)

    diff_data = diff_runs(run_a, run_b)

    if json_out:
        typer.echo(json.dumps(diff_data, indent=2))
    else:
        typer.echo(format_diff_markdown(diff_data))
