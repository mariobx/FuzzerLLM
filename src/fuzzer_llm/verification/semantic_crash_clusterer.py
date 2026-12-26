"""Semantic root-cause crash clustering (Wave F M531a).

Pure stdlib, offline, deterministic. Groups crash records into semantic clusters
based on normalized stack-frame similarity and optional diagnosis metadata.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

__all__ = [
    "CrashRecord",
    "SemanticCluster",
    "normalize_stack_frames",
    "frame_jaccard_similarity",
    "cluster_crashes_semantic",
]

_HEX_RE = re.compile(r"0x[0-9a-fA-F]+")
_OFFSET_RE = re.compile(r"\+0x[0-9a-fA-F]+")
_LINE_SUFFIX_RE = re.compile(r"(:\d+|@\d+)+$")
_BOILERPLATE_PREFIXES = (
    "__asan_",
    "__ubsan_",
    "__sanitizer",
    "__interceptor_",
    "__libc_",
    "_start",
)
_BOILERPLATE_EXACT = frozenset(
    {
        "abort",
        "raise",
        "malloc",
        "free",
        "calloc",
        "realloc",
        "operator new",
        "operator delete",
        "__GI_abort",
        "gsignal",
        "kill",
    }
)


@dataclass
class CrashRecord:
    crash_id: str
    signal: str = ""
    cwe: str = ""
    root_cause: str = ""
    frames: list[str] = field(default_factory=list)
    sanitizer: str = ""
    target_id: str = ""


@dataclass
class SemanticCluster:
    cluster_id: str
    representative_crash_id: str
    root_cause: str
    cwe: str
    canonical_frames: list[str]
    member_ids: list[str]
    size: int
    confidence: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "cluster_id": self.cluster_id,
            "representative_crash_id": self.representative_crash_id,
            "root_cause": self.root_cause,
            "cwe": self.cwe,
            "canonical_frames": list(self.canonical_frames),
            "member_ids": list(self.member_ids),
            "size": self.size,
            "confidence": self.confidence,
        }


def _normalize_frame(frame: str) -> str:
    text = frame.strip()
    text = _OFFSET_RE.sub("", text)
    text = _HEX_RE.sub("0x", text)
    text = _LINE_SUFFIX_RE.sub("", text)
    # Strip file/directory path prefixes, keeping the symbol.
    if "/" in text:
        parts = [p for p in text.split("/") if p]
        if parts:
            text = parts[-1]
    text = text.strip().strip("()[]<>")
    return text


def _is_boilerplate(symbol: str) -> bool:
    lowered = symbol.lower()
    if lowered in _BOILERPLATE_EXACT:
        return True
    return any(lowered.startswith(p) for p in _BOILERPLATE_PREFIXES)


def normalize_stack_frames(frames: list[str], top_k: int = 5) -> list[str]:
    normalized: list[str] = []
    for raw in frames or []:
        if not isinstance(raw, str):
            continue
        symbol = _normalize_frame(raw)
        if symbol:
            normalized.append(symbol)
    user_frames = [f for f in normalized if not _is_boilerplate(f)]
    selected = user_frames if user_frames else normalized
    if top_k > 0:
        selected = selected[:top_k]
    return selected


def frame_jaccard_similarity(a: list[str], b: list[str]) -> float:
    set_a = set(a or [])
    set_b = set(b or [])
    if not set_a and not set_b:
        return 0.0
    union = set_a | set_b
    if not union:
        return 0.0
    return len(set_a & set_b) / len(union)


def _as_record(item: CrashRecord | dict[str, Any]) -> CrashRecord:
    if isinstance(item, CrashRecord):
        return item
    if isinstance(item, dict):
        return CrashRecord(
            crash_id=str(item.get("crash_id", "")),
            signal=str(item.get("signal", "") or ""),
            cwe=str(item.get("cwe", "") or ""),
            root_cause=str(item.get("root_cause", "") or ""),
            frames=list(item.get("frames", []) or []),
            sanitizer=str(item.get("sanitizer", "") or ""),
            target_id=str(item.get("target_id", "") or ""),
        )
    raise TypeError(f"Unsupported crash record type: {type(item)!r}")


def _cluster_key(record: CrashRecord, norm_frames: list[str], cwe: str, root_cause: str) -> str:
    frames_part = "|".join(norm_frames)
    return (
        f"{cwe}::{root_cause}::{record.signal}::"
        f"{record.sanitizer}::{frames_part}"
    )


def _cluster_id(seed: str) -> str:
    digest = hashlib.sha256(seed.encode("utf-8", errors="ignore")).hexdigest()[:10]
    return f"sem-{digest}"


def _merge_diagnosis(
    record: CrashRecord, diagnoses: dict[str, dict[str, Any]] | None
) -> tuple[str, str]:
    cwe = record.cwe or ""
    root_cause = record.root_cause or ""
    if diagnoses:
        diag = diagnoses.get(record.crash_id)
        if isinstance(diag, dict):
            if not cwe:
                cwe = str(diag.get("cwe", "") or "")
            if not root_cause:
                root_cause = str(diag.get("root_cause", "") or diag.get("category", "") or "")
    return cwe, root_cause


def cluster_crashes_semantic(
    crashes: Iterable[CrashRecord | dict[str, Any]],
    diagnoses: dict[str, dict[str, Any]] | None = None,
    *,
    similarity_threshold: float = 0.5,
    top_k_frames: int = 5,
) -> list[SemanticCluster]:
    """Group crash records into deterministic semantic clusters."""
    records = [_as_record(c) for c in crashes]
    if not records:
        return []

    entries: list[dict[str, Any]] = []
    for rec in records:
        norm_frames = normalize_stack_frames(rec.frames, top_k=top_k_frames)
        cwe, root_cause = _merge_diagnosis(rec, diagnoses)
        entries.append(
            {
                "record": rec,
                "frames": norm_frames,
                "cwe": cwe,
                "root_cause": root_cause,
            }
        )

    entries.sort(key=lambda e: e["record"].crash_id)
    threshold = max(0.0, min(1.0, float(similarity_threshold)))
    soft_threshold = threshold * 0.5

    def same_cluster(a: dict[str, Any], b: dict[str, Any]) -> bool:
        frames_a, frames_b = a["frames"], b["frames"]
        sim = frame_jaccard_similarity(frames_a, frames_b)
        key_a = (a["cwe"], a["root_cause"])
        key_b = (b["cwe"], b["root_cause"])
        if all(key_a) and key_a == key_b and (sim >= soft_threshold or not frames_a or not frames_b):
            return True
        if a["cwe"] and b["cwe"] and a["cwe"] != b["cwe"]:
            return False
        return sim >= threshold

    groups: list[list[dict[str, Any]]] = []
    for entry in entries:
        placed = False
        for group in groups:
            if any(same_cluster(entry, member) for member in group):
                group.append(entry)
                placed = True
                break
        if not placed:
            groups.append([entry])

    clusters: list[SemanticCluster] = []
    for group in groups:
        reps = sorted(group, key=lambda e: e["record"].crash_id)
        rep = reps[0]
        # Canonical frames: frames shared/ordered by frequency, tiebroken deterministically.
        frame_counts: dict[str, int] = {}
        for member in reps:
            for frame in member["frames"]:
                frame_counts[frame] = frame_counts.get(frame, 0) + 1
        canonical = [
            f
            for f, _ in sorted(frame_counts.items(), key=lambda kv: (-kv[1], kv[0]))
        ][: max(1, top_k_frames)]

        member_ids = sorted(m["record"].crash_id for m in reps)
        seed = _cluster_key(rep["record"], canonical, rep["cwe"], rep["root_cause"])
        cluster_id = _cluster_id(seed)

        similarities = [
            frame_jaccard_similarity(rep["frames"], m["frames"]) for m in reps[1:]
        ]
        avg_sim = sum(similarities) / len(similarities) if similarities else 1.0
        confidence = round(
            min(1.0, max(0.0, 0.5 * avg_sim + 0.5 * min(1.0, len(member_ids) / 5.0))),
            4,
        )

        clusters.append(
            SemanticCluster(
                cluster_id=cluster_id,
                representative_crash_id=rep["record"].crash_id,
                root_cause=rep["root_cause"],
                cwe=rep["cwe"],
                canonical_frames=canonical,
                member_ids=member_ids,
                size=len(member_ids),
                confidence=confidence,
            )
        )

    clusters.sort(key=lambda c: (-c.size, c.representative_crash_id, c.cluster_id))
    return clusters