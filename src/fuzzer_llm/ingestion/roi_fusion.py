"""Wave H M540: Unified Multi-Signal ROI Fusion Engine.

Pure stdlib, fully offline, deterministic. Fuses parser-boundary, concurrency
hazard, and taint reachability signals into a single clamped ROI score with
explainability tags. Never raises on malformed, empty, or lone-surrogate input.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fuzzer_llm.ingestion.concurrency_ranker import score_concurrency_hazards
from fuzzer_llm.ingestion.parser_boundary import (
    boundary_roi_bonus,
    detect_parser_boundaries,
)
from fuzzer_llm.ingestion.roi_explainability import score_taint_reachability

__all__ = ["RoiFusionBreakdown", "fuse_wave_g_signals", "rank_repository_fused"]

_MAX_SOURCE_CHARS = 200_000


def _tier_for(score: float) -> str:
    if score >= 75.0:
        return "CRITICAL"
    if score >= 50.0:
        return "HIGH"
    if score >= 25.0:
        return "MEDIUM"
    return "LOW"


def _safe_text(source: object) -> str:
    """Coerce arbitrary input to a bounded, surrogate-safe string."""
    if source is None:
        return ""
    if isinstance(source, bytes):
        try:
            text = source.decode("utf-8", "replace")
        except Exception:
            return ""
    else:
        try:
            text = str(source)
        except Exception:
            return ""
    if len(text) > _MAX_SOURCE_CHARS:
        text = text[:_MAX_SOURCE_CHARS]
    try:
        text.encode("utf-8")
        return text
    except UnicodeEncodeError:
        return text.encode("utf-8", "replace").decode("utf-8", "replace")


@dataclass
class RoiFusionBreakdown:
    """Fused multi-signal ROI breakdown for a single target."""

    file_path: str
    language: str
    base_roi: float
    boundary_bonus: float
    concurrency_bonus: float
    taint_bonus: float
    fused_roi: float
    tier: str
    tags: list[str] = field(default_factory=list)
    summary: str = ""

    def to_dict(self) -> dict[str, object]:
        """Serialize the breakdown into a JSON-friendly dictionary."""
        return {
            "file_path": self.file_path,
            "language": self.language,
            "base_roi": self.base_roi,
            "boundary_bonus": self.boundary_bonus,
            "concurrency_bonus": self.concurrency_bonus,
            "taint_bonus": self.taint_bonus,
            "fused_roi": self.fused_roi,
            "tier": self.tier,
            "tags": list(self.tags),
            "summary": self.summary,
        }


def fuse_wave_g_signals(
    source_code: str,
    file_path: str,
    language: str = "python",
    *,
    base_roi: float = 0.0,
) -> RoiFusionBreakdown:
    """Fuse parser-boundary, concurrency, and taint signals into one ROI."""
    text = _safe_text(source_code)
    path = _safe_text(file_path)
    lang = (_safe_text(language) or "python").strip().lower()[:32]

    try:
        base = float(base_roi)
    except Exception:
        base = 0.0
    if base != base:  # NaN guard
        base = 0.0

    boundary_bonus = 0.0
    concurrency_bonus = 0.0
    taint_bonus = 0.0
    tags: set[str] = set()

    try:
        signals = detect_parser_boundaries(text, lang)
        bonus, b_tags = boundary_roi_bonus(signals, max_bonus=20.0)
        boundary_bonus = round(min(20.0, max(0.0, float(bonus))), 2)
        tags.update(t for t in b_tags if isinstance(t, str) and t)
    except Exception:
        boundary_bonus = 0.0

    try:
        profile = score_concurrency_hazards(text, lang)
        profile_score = getattr(profile, "score", 0.0)
        concurrency_bonus = round(min(20.0, max(0.0, float(profile_score) * 0.2)), 2)
        for t in getattr(profile, "tags", []) or []:
            if isinstance(t, str) and t:
                tags.add(t)
    except Exception:
        concurrency_bonus = 0.0

    try:
        taint = score_taint_reachability(text, lang)
        reach = getattr(taint, "reachability_score", 0.0)
        taint_bonus = round(min(15.0, max(0.0, float(reach) * 15.0)), 2)
        if getattr(taint, "reachable_sink_details", None):
            tags.add("taint_reachable")
        if getattr(taint, "dead_sink_count", 0):
            tags.add("dead_sinks")
    except Exception:
        taint_bonus = 0.0

    fused = round(
        min(100.0, max(0.0, base + boundary_bonus + concurrency_bonus + taint_bonus)),
        2,
    )
    tier = _tier_for(fused)
    sorted_tags = sorted(tags)

    summary = (
        f"{path or '<target>'} [{lang}]: fused ROI {fused:.2f}/100 ({tier}) = "
        f"base {base:.2f} + boundary {boundary_bonus:.2f} + "
        f"concurrency {concurrency_bonus:.2f} + taint {taint_bonus:.2f}"
    )
    if sorted_tags:
        summary += f"; tags: {', '.join(sorted_tags)}"

    return RoiFusionBreakdown(
        file_path=path,
        language=lang,
        base_roi=round(base, 2),
        boundary_bonus=boundary_bonus,
        concurrency_bonus=concurrency_bonus,
        taint_bonus=taint_bonus,
        fused_roi=fused,
        tier=tier,
        tags=sorted_tags,
        summary=summary,
    )


def rank_repository_fused(repo_report: Any) -> list[RoiFusionBreakdown]:
    """Fuse signals for every target in ``repo_report``, sorted descending."""
    breakdowns: list[RoiFusionBreakdown] = []
    targets = getattr(repo_report, "targets", []) or []
    for target in targets:
        try:
            if isinstance(target, dict):
                file_path = target.get("file_path", "") or ""
                language = target.get("language", "unknown") or "unknown"
                try:
                    base_roi = float(
                        target.get("roi_score", target.get("base_roi", 0.0)) or 0.0
                    )
                except Exception:
                    base_roi = 0.0
            else:
                file_path = getattr(target, "file_path", "") or ""
                language = getattr(target, "language", "unknown") or "unknown"
                try:
                    roi_value = getattr(target, "roi_score", None)
                    if roi_value is None:
                        roi_value = getattr(target, "base_roi", None)
                    base_roi = float(roi_value if roi_value is not None else 0.0)
                except Exception:
                    base_roi = 0.0

            source = ""
            if file_path:
                try:
                    fp = Path(file_path)
                    if fp.is_file():
                        source = fp.read_text(encoding="utf-8", errors="replace")
                except Exception:
                    source = ""

            breakdowns.append(
                fuse_wave_g_signals(
                    source, file_path, language, base_roi=base_roi
                )
            )
        except Exception:
            continue

    breakdowns.sort(key=lambda b: b.fused_roi, reverse=True)
    return breakdowns