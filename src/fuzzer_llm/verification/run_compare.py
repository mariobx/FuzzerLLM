"""Runtime-truth comparator for FuzzerLLM runs (zero execution)."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class RunMetrics:
    run_dir: str
    model: str
    total_targets: int
    static_gold: int
    smoke_total: int
    cov_pass: int
    blind: int
    crash_candidates: int
    high_conf_bugs: int
    total_execs: int
    avg_cov: float
    cost_usd: float


@dataclass(frozen=True)
class TargetDelta:
    slug: str
    status_a: str
    status_b: str
    cov_a: int
    cov_b: int
    cov_delta: int
    execs_a: int
    execs_b: int


@dataclass(frozen=True)
class RunComparison:
    run_a: RunMetrics
    run_b: RunMetrics
    cov_pass_delta: int
    blind_delta: int
    high_conf_bug_delta: int
    avg_cov_delta: float
    cost_delta_usd: float
    improved_targets: list[TargetDelta] = field(default_factory=list)
    regressed_targets: list[TargetDelta] = field(default_factory=list)


def _safe_load_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _get_target_map(run_dir: Path) -> dict[str, dict[str, Any]]:
    target_data: dict[str, dict[str, Any]] = {}
    smoke_summary = _safe_load_json(run_dir / "smoke_summary.json")
    for item in smoke_summary.get("results", []):
        if not isinstance(item, dict):
            continue
        bdir = str(item.get("bundle_dir") or "")
        slug = Path(bdir).name if bdir else str(item.get("slug") or "")
        if not slug:
            continue
        target_data[slug] = {
            "cov": int(item.get("cov_edges") or 0),
            "status": str(item.get("status") or "unknown"),
            "execs": int(item.get("execs") or 0),
        }
    for report_file in sorted(run_dir.glob("*/reports/smoke_verify.json")):
        data = _safe_load_json(report_file)
        if not data:
            continue
        slug = report_file.parent.parent.name
        target_data[slug] = {
            "cov": int(data.get("cov_edges") or 0),
            "status": str(data.get("status") or "unknown"),
            "execs": int(data.get("execs") or 0),
        }
    return target_data


def _count_high_conf_bugs(run_dir: Path) -> int:
    top_cv = _safe_load_json(run_dir / "crash_validation.json")
    vals = top_cv.get("validations")
    if isinstance(vals, list):
        return sum(
            1
            for v in vals
            if isinstance(v, dict)
            and v.get("confidence") == "high"
            and not v.get("is_likely_false_positive")
        )
    count = 0
    for cv_path in run_dir.glob("*/reports/crash_validation.json"):
        v = _safe_load_json(cv_path)
        if v.get("confidence") == "high" and not v.get("is_likely_false_positive"):
            count += 1
    return count


def load_run_metrics(run_dir: Path) -> RunMetrics:
    """Load static + runtime metrics from a run directory without executing anything."""
    run_dir = Path(run_dir)
    run_summary = _safe_load_json(run_dir / "run_summary.json")
    manifest = _safe_load_json(run_dir / "run_manifest.json")
    target_map = _get_target_map(run_dir)

    model = str(run_summary.get("model") or manifest.get("model") or "unknown")
    tiers = run_summary.get("tiers") if isinstance(run_summary.get("tiers"), dict) else {}
    total_targets = int(run_summary.get("total_targets") or len(target_map))
    static_gold = int(run_summary.get("gold_count") or tiers.get("GOLD") or 0)

    smoke_total = len(target_map)
    cov_pass = sum(1 for t in target_map.values() if t["status"] == "passed_with_cov")
    blind = sum(1 for t in target_map.values() if t["status"] == "passed_blind")
    crash_candidates = sum(1 for t in target_map.values() if t["status"] == "crash_candidate")
    total_execs = sum(int(t["execs"]) for t in target_map.values())
    cov_vals = [int(t["cov"]) for t in target_map.values() if int(t["cov"]) > 0]
    avg_cov = round(sum(cov_vals) / len(cov_vals), 2) if cov_vals else 0.0

    cost_usd = float(run_summary.get("total_cost_usd") or run_summary.get("cost_usd") or 0.0)
    if cost_usd == 0.0 and isinstance(run_summary.get("targets"), list):
        cost_usd = sum(
            float(t.get("cost_usd") or 0.0)
            for t in run_summary["targets"]
            if isinstance(t, dict)
        )

    return RunMetrics(
        run_dir=str(run_dir),
        model=model,
        total_targets=total_targets,
        static_gold=static_gold,
        smoke_total=smoke_total,
        cov_pass=cov_pass,
        blind=blind,
        crash_candidates=crash_candidates,
        high_conf_bugs=_count_high_conf_bugs(run_dir),
        total_execs=total_execs,
        avg_cov=avg_cov,
        cost_usd=round(cost_usd, 6),
    )


def compare_runs(run_a: Path, run_b: Path) -> RunComparison:
    """Compute runtime-truth delta between run_a (baseline) and run_b (candidate)."""
    metrics_a = load_run_metrics(run_a)
    metrics_b = load_run_metrics(run_b)
    targets_a = _get_target_map(Path(run_a))
    targets_b = _get_target_map(Path(run_b))

    improved: list[TargetDelta] = []
    regressed: list[TargetDelta] = []

    for slug in sorted(set(targets_a) | set(targets_b)):
        ta = targets_a.get(slug, {"cov": 0, "status": "missing", "execs": 0})
        tb = targets_b.get(slug, {"cov": 0, "status": "missing", "execs": 0})
        delta = TargetDelta(
            slug=slug,
            status_a=ta["status"],
            status_b=tb["status"],
            cov_a=ta["cov"],
            cov_b=tb["cov"],
            cov_delta=tb["cov"] - ta["cov"],
            execs_a=ta["execs"],
            execs_b=tb["execs"],
        )
        if tb["cov"] > ta["cov"] or (ta["status"] != "passed_with_cov" and tb["status"] == "passed_with_cov"):
            improved.append(delta)
        elif tb["cov"] < ta["cov"] or (ta["status"] == "passed_with_cov" and tb["status"] != "passed_with_cov"):
            regressed.append(delta)

    return RunComparison(
        run_a=metrics_a,
        run_b=metrics_b,
        cov_pass_delta=metrics_b.cov_pass - metrics_a.cov_pass,
        blind_delta=metrics_b.blind - metrics_a.blind,
        high_conf_bug_delta=metrics_b.high_conf_bugs - metrics_a.high_conf_bugs,
        avg_cov_delta=round(metrics_b.avg_cov - metrics_a.avg_cov, 2),
        cost_delta_usd=round(metrics_b.cost_usd - metrics_a.cost_usd, 6),
        improved_targets=improved,
        regressed_targets=regressed,
    )


def format_comparison_markdown(cmp: RunComparison) -> str:
    """Render a clean Markdown scoreboard diff table."""
    a, b = cmp.run_a, cmp.run_b
    lines = [
        "# Run Comparison Scoreboard",
        "",
        f"| Metric | Baseline (`{Path(a.run_dir).name}`) | Candidate (`{Path(b.run_dir).name}`) | Delta |",
        "| :--- | :---: | :---: | :---: |",
        f"| Model | `{a.model}` | `{b.model}` | - |",
        f"| Static GOLD / Targets | {a.static_gold}/{a.total_targets} | {b.static_gold}/{b.total_targets} | {b.static_gold - a.static_gold:+d} |",
        f"| Runtime `cov-pass` | {a.cov_pass}/{a.smoke_total} | {b.cov_pass}/{b.smoke_total} | {cmp.cov_pass_delta:+d} |",
        f"| Blind Targets | {a.blind} | {b.blind} | {cmp.blind_delta:+d} |",
        f"| Crash Candidates | {a.crash_candidates} | {b.crash_candidates} | {b.crash_candidates - a.crash_candidates:+d} |",
        f"| High-Conf Bugs | {a.high_conf_bugs} | {b.high_conf_bugs} | {cmp.high_conf_bug_delta:+d} |",
        f"| Avg Cov Edges | {a.avg_cov:.2f} | {b.avg_cov:.2f} | {cmp.avg_cov_delta:+.2f} |",
        f"| Total Execs | {a.total_execs:,} | {b.total_execs:,} | {b.total_execs - a.total_execs:+,d} |",
        f"| Cost (USD) | ${a.cost_usd:.5f} | ${b.cost_usd:.5f} | {cmp.cost_delta_usd:+.5f} |",
    ]
    if cmp.improved_targets:
        lines += ["", "## Improved Targets", "| Slug | Status | Cov | Delta |", "| :--- | :--- | ---: | ---: |"]
        for t in cmp.improved_targets[:20]:
            lines.append(f"| `{t.slug}` | {t.status_a} -> {t.status_b} | {t.cov_a} -> {t.cov_b} | {t.cov_delta:+d} |")
    if cmp.regressed_targets:
        lines += ["", "## Regressed Targets", "| Slug | Status | Cov | Delta |", "| :--- | :--- | ---: | ---: |"]
        for t in cmp.regressed_targets[:20]:
            lines.append(f"| `{t.slug}` | {t.status_a} -> {t.status_b} | {t.cov_a} -> {t.cov_b} | {t.cov_delta:+d} |")
    return "\n".join(lines)
