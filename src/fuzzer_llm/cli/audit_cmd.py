"""Offline audit subcommand for inspecting a completed fuzzer run directory."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import typer

from fuzzer_llm.export.sarif_exporter import collect_audit_sarif_items, write_sarif_report
from fuzzer_llm.verification.false_crash_guard import check_false_crash_risks

METADATA_INDEX = "metadata_index.json"
STATIC_REPORT = "reports/static_checks.json"
QUALITY_REPORT = "reports/quality_score.json"

_PRIMARY_HARNESS_CANDIDATES = (
    "primary_harness.py",
    "atheris_harness.py",
    "fuzz_target.py",
    "fuzz_target.c",
    "fuzz_target.cc",
    "fuzz_target.cpp",
    "fuzz_target.rs",
    "fuzz_target_test.go",
    "fuzz_target.js",
    "fuzz_target.ts",
    "FuzzTarget.kt",
    "FuzzTarget.swift",
)

_HARNESS_GLOBS = (
    "*_fuzz_test.go",
    "fuzz_*.js",
    "fuzz_*.ts",
    "fuzz/fuzz_targets/*.rs",
    "fuzz_targets/*.rs",
    "*.py",
    "*.c",
    "*.cc",
    "*.cpp",
    "*.rs",
    "*.go",
    "*.js",
    "*.ts",
    "*.kt",
    "*.swift",
)

_EXT_TO_LANG = {
    ".py": "python",
    ".c": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".rs": "rust",
    ".go": "go",
    ".js": "js",
    ".ts": "ts",
    ".kt": "kotlin",
    ".swift": "swift",
}


def _load_json(path: Path) -> Any:
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None


def _load_static_checks(path: Path) -> dict[str, Any]:
    data = _load_json(path)
    if isinstance(data, dict):
        return data
    return {}


def _load_quality(path: Path) -> dict[str, Any]:
    data = _load_json(path)
    if isinstance(data, dict):
        return data
    return {}


def _iter_targets(run_dir: Path) -> list[Path]:
    if not run_dir.exists():
        raise typer.Exit(code=2)
    if not run_dir.is_dir():
        raise typer.Exit(code=2)
    seen: set[Path] = set()
    targets: list[Path] = []
    for pattern in (STATIC_REPORT, QUALITY_REPORT):
        for path in run_dir.rglob(pattern):
            target = path.parent.parent
            if target in seen:
                continue
            seen.add(target)
            targets.append(target)
    return sorted(targets)


def _target_status(static: dict[str, Any], quality: dict[str, Any]) -> tuple[str, float]:
    error_count = static.get("error_count", 0) or 0
    score = quality.get("total", quality.get("score", 0.0)) or 0.0
    status = "error" if error_count > 0 else "ok"
    return status, float(score)


def _find_primary_harness(target: Path) -> Path | None:
    for base in (target, target / "harness"):
        if not base.is_dir():
            continue
        for name in _PRIMARY_HARNESS_CANDIDATES:
            cand = base / name
            if cand.is_file():
                return cand
    for pat in _HARNESS_GLOBS:
        matches = sorted(p for p in target.glob(pat) if p.is_file())
        if matches:
            return matches[0]
    return None


def _target_risks(target: Path, language: str | None = None) -> list[str]:
    harness_path = _find_primary_harness(target)
    if harness_path is None:
        return []
    try:
        code = harness_path.read_text(encoding="utf-8", errors="ignore")
        resolved_lang = language or _EXT_TO_LANG.get(harness_path.suffix.lower(), "python")
        risks = check_false_crash_risks(resolved_lang, code)
        return [risk.message for risk in risks]
    except OSError:
        return []


def _lookup_metadata_entry(target: Path, run_dir: Path) -> dict[str, Any] | None:
    metadata_path = run_dir / METADATA_INDEX
    data = _load_json(metadata_path)
    if not isinstance(data, dict):
        return None
    target_id = target.name
    runs = data.get("runs")
    if isinstance(runs, list):
        for run in runs:
            if not isinstance(run, dict):
                continue
            if run.get("slug") == target_id or run.get("target_id") == target_id:
                return run
    targets = data.get("targets")
    if isinstance(targets, dict):
        entry = targets.get(target_id)
        if isinstance(entry, dict):
            return entry
    return None


def _resolve_tier(target: Path, run_dir: Path, static: dict[str, Any]) -> str:
    tier = static.get("tier") or static.get("quality_tier")
    if tier:
        return str(tier)
    entry = _lookup_metadata_entry(target, run_dir)
    if entry is not None:
        tier = entry.get("quality_tier") or entry.get("tier")
        if tier:
            return str(tier)
    return "unknown"


def audit_command(
    run_dir: Path = typer.Argument(..., help="Path to a fuzzer run directory to audit."),  # noqa: B008
    export_sarif: Path | None = typer.Option(  # noqa: B008
        None, "--export-sarif", help="Write a SARIF 2.1.0 report to this path."
    ),
    fail_on_error: bool = typer.Option(
        False, "--fail-on-error", help="Exit with code 1 if any target has errors or high risk."
    ),
) -> None:
    """Scan a run directory and summarize static checks, quality, and false-crash risks."""
    targets = _iter_targets(run_dir)

    target_count = 0
    tier_counts: dict[str, int] = {}
    quality_sum = 0.0
    quality_n = 0
    high_risk_count = 0
    has_error = False
    lines: list[str] = []

    for target in targets:
        static = _load_static_checks(target / STATIC_REPORT)
        quality = _load_quality(target / QUALITY_REPORT)
        status, score = _target_status(static, quality)
        entry = _lookup_metadata_entry(target, run_dir)
        entry_lang = entry.get("language") if isinstance(entry, dict) else None
        risks = _target_risks(target, language=str(entry_lang) if entry_lang else None)
        tier = _resolve_tier(target, run_dir, static)

        target_count += 1
        tier_counts[tier] = tier_counts.get(tier, 0) + 1
        quality_sum += score
        quality_n += 1
        if status == "error":
            has_error = True
        if risks:
            high_risk_count += 1
        risk_str = ", ".join(risks) if risks else "-"
        lines.append(f"  {target.relative_to(run_dir)}: {status} score={score:.2f} tier={tier} risks={risk_str}")

    avg_quality = (quality_sum / quality_n) if quality_n else 0.0

    print(f"Audited {target_count} target(s) in {run_dir}")
    for tier, count in sorted(tier_counts.items()):
        print(f"  tier {tier}: {count}")
    print(f"Average quality score: {avg_quality:.2f}")
    print(f"High false-crash risk targets: {high_risk_count}")
    for line in lines:
        print(line)

    if export_sarif is not None:
        items = collect_audit_sarif_items(run_dir)
        write_sarif_report(export_sarif, items)
        print(f"Wrote SARIF report to {export_sarif}")

    if fail_on_error and (has_error or high_risk_count > 0):
        raise typer.Exit(code=1)
