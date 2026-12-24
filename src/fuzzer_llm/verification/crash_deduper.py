from __future__ import annotations

import hashlib
import re

from pydantic import BaseModel, Field

from fuzzer_llm.verification.stack_parser import ParsedCrash

__all__ = ["CrashBucket", "dedupe_crashes"]

_HEX_ADDR_RE = re.compile(r"0x[0-9a-fA-F]+")
_INNER_TEMPLATE_RE = re.compile(r"<[^<>]*>")


class CrashBucket(BaseModel):
    bucket_id: str
    error_type: str
    sanitizer: str
    representative_summary: str = ""
    top_frames: list[str] = Field(default_factory=list)
    crash_files: list[str] = Field(default_factory=list)
    count: int = 0


def _strip_templates(name: str) -> str:
    """Strip balanced (and nested) ``<...>`` template arguments."""
    while True:
        updated = _INNER_TEMPLATE_RE.sub("", name)
        if updated == name:
            break
        name = updated
    if "<" in name:
        name = name[: name.find("<")]
    return name


def _normalize_frames(crash: ParsedCrash, max_frames: int = 5) -> list[str]:
    frames = crash.frames[:max_frames]
    normalized: list[str] = []
    for frame in frames:
        name = _strip_templates(frame.function)
        name = _HEX_ADDR_RE.sub("0xADDR", name)
        name = " ".join(name.split())
        if name and name not in normalized:
            normalized.append(name)
    return normalized


def _lcs_ratio(a: list[str], b: list[str]) -> float:
    la, lb = len(a), len(b)
    maxlen = max(la, lb, 1)
    if la == 0 or lb == 0:
        return 0.0
    prev = [0] * (lb + 1)
    curr = [0] * (lb + 1)
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            if a[i - 1] == b[j - 1]:
                curr[j] = prev[j - 1] + 1
            else:
                curr[j] = max(prev[j], curr[j - 1])
        prev, curr = curr, prev
    return prev[lb] / maxlen


def dedupe_crashes(
    crashes: list[tuple[str, ParsedCrash]],
    *,
    similarity_threshold: float = 0.6,
    max_frames: int = 5,
) -> list[CrashBucket]:
    buckets: dict[str, CrashBucket] = {}

    for filename, crash in crashes:
        sanitizer = crash.sanitizer
        error_type = crash.error_type
        top_frames = _normalize_frames(crash, max_frames=max_frames)

        bucket: CrashBucket | None = None
        for candidate in buckets.values():
            if candidate.sanitizer != sanitizer or candidate.error_type != error_type:
                continue
            cand_frames = candidate.top_frames
            if not cand_frames and not top_frames:
                bucket = candidate
                break
            if _lcs_ratio(top_frames, cand_frames) >= similarity_threshold:
                bucket = candidate
                break

        if bucket is None:
            key = f"{sanitizer}:{error_type}:{'|'.join(top_frames)}"
            bucket_id = hashlib.sha256(key.encode()).hexdigest()[:12]
            bucket = CrashBucket(
                bucket_id=bucket_id,
                error_type=error_type,
                sanitizer=sanitizer,
                representative_summary=crash.summary,
                top_frames=top_frames,
                crash_files=[filename],
                count=1,
            )
            buckets[bucket_id] = bucket
        else:
            if filename not in bucket.crash_files:
                bucket.crash_files.append(filename)
            bucket.count += 1

    result = list(buckets.values())
    result.sort(key=lambda b: (-b.count, b.bucket_id))
    return result
