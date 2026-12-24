"""Run-record persistence & summary-card generation for the multi-language pipeline.

Extracted from ``fuzzer_llm.multilang_pipeline`` so the reporting concerns
(metadata index upsert, CSV logger row upsert, run-level JSON/Markdown cards)
live in one focused module with no circular imports.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING, Any

from fuzzer_llm.verification_engine.trajectory_exporter import update_run_metadata_index

if TYPE_CHECKING:
    from fuzzer_llm.ingestion.ranker import RankedTarget
    from fuzzer_llm.logging_config import RunMetricsCSVLogger
    from fuzzer_llm.multilang_pipeline import MultilangTargetSummary

__all__ = ["persist_run_records", "write_run_summary"]


def persist_run_records(
    run_root_dir: Path,
    csv_logger: RunMetricsCSVLogger | None,
    ranked: RankedTarget,
    summary: MultilangTargetSummary,
    tier_reasons: list[str],
) -> None:
    update_run_metadata_index(
        run_root_dir,
        accepted_entry={
            "target_id": summary.target_id,
            "slug": summary.slug,
            "language": summary.language,
            "engine": summary.engine,
            "quality_tier": summary.quality_tier,
            "strategy": "static_multilang",
            "priority_score": ranked.priority_score,
            "score_breakdown": ranked.score_breakdown,
            "static_status": summary.static_status,
            "quality_score": summary.quality_score,
            "oracle_strength": summary.oracle_strength,
            "oracle_mode": summary.oracle_mode,
            "tier_reasons": tier_reasons,
            "has_target_bug": False,
        },
    )
    if csv_logger is not None:
        csv_logger.upsert_row(
            {
                "target_id": summary.target_id,
                "slug": summary.slug,
                "language": summary.language,
                "status": summary.status,
                "quality_tier": summary.quality_tier,
                "static_status": summary.static_status,
                "error_count": str(summary.error_count),
                "warning_count": str(summary.warning_count),
                "first_pass_clean": str(summary.first_pass_clean),
                "repair_attempts": str(summary.repair_attempts),
                "reason": summary.reason,
            }
        )


def write_run_summary(
    run_root_dir: Path,
    summaries: list[Any],
    *,
    oracle_mode: str = "auto",
) -> None:
    """Persist run-level JSON & Markdown summary cards (zero target execution)."""
    run_root_dir.mkdir(parents=True, exist_ok=True)
    gold = sum(1 for s in summaries if s.quality_tier == "GOLD")
    silver = sum(1 for s in summaries if s.quality_tier == "SILVER")
    bronze = sum(1 for s in summaries if s.quality_tier == "BRONZE")
    rejected = sum(1 for s in summaries if s.quality_tier == "REJECTED")
    avg_q = round(sum(s.quality_score for s in summaries) / len(summaries), 1) if summaries else 0.0
    payload = {
        "total_targets": len(summaries),
        "oracle_mode": oracle_mode,
        "tiers": {"GOLD": gold, "SILVER": silver, "BRONZE": bronze, "REJECTED": rejected},
        "avg_quality_score": avg_q,
        "targets": [s.model_dump(mode="json") for s in summaries],
    }
    (run_root_dir / "run_summary.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    lines = [
        "# FuzzerLLM Run Summary",
        "",
        f"- **Targets:** {len(summaries)} | **Oracle Mode:** `{oracle_mode}` | **Avg Quality:** {avg_q}/100",
        f"- **Tiers:** GOLD={gold} · SILVER={silver} · BRONZE={bronze} · REJECTED={rejected}",
        "",
        "| Target | Lang | Tier | Static | Q (P1–P4) | Repairs | Time |",
        "|---|---|---|---|---:|---:|---:|",
    ]
    for s in summaries:
        lines.append(
            f"| `{s.slug}` | {s.language} | {s.quality_tier} | {s.static_status} | "
            f"{s.quality_score:.1f} | {s.repair_attempts} | {s.elapsed_seconds:.1f}s |"
        )
    (run_root_dir / "SUMMARY.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
