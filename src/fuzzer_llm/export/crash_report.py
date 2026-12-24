from __future__ import annotations

import json
from pathlib import Path

from fuzzer_llm.verification.crash_deduper import CrashBucket

__all__ = ["render_crash_markdown", "write_crash_reports"]


def _escape(value: str) -> str:
    """Escape pipes and newlines so a value stays within a single Markdown cell."""

    return (
        str(value)
        .replace("\r\n", " ")
        .replace("\n", " ")
        .replace("\r", " ")
        .replace("|", "\\|")
    )


def render_crash_markdown(buckets: list[CrashBucket]) -> str:
    """Render a Markdown crash-triage report from deduplicated buckets."""

    lines: list[str] = ["# Crash Triage Report", ""]

    total = sum(b.count for b in buckets)
    lines.append(f"- Unique buckets: {len(buckets)}")
    lines.append(f"- Total crashes: {total}")
    lines.append("")

    if not buckets:
        lines.append("_No crashes found._")
        lines.append("")
        return "\n".join(lines)

    lines.append("| Bucket | Sanitizer | Error Type | Count | Top Frames | Summary |")
    lines.append("| --- | --- | --- | --- | --- | --- |")

    for bucket in buckets:
        frames = ", ".join(str(frame) for frame in bucket.top_frames)
        lines.append(
            "| "
            + " | ".join(
                [
                    _escape(str(bucket.bucket_id)),
                    _escape(str(bucket.sanitizer)),
                    _escape(str(bucket.error_type)),
                    str(bucket.count),
                    _escape(frames),
                    _escape(str(bucket.representative_summary)),
                ]
            )
            + " |",
        )

    lines.append("")
    return "\n".join(lines)


def write_crash_reports(
    buckets: list[CrashBucket],
    out_dir: Path,
) -> tuple[Path, Path]:
    """Write crash buckets to JSON and a Markdown report inside ``out_dir``."""

    out_dir.mkdir(parents=True, exist_ok=True)

    json_path = out_dir / "crash_buckets.json"
    md_path = out_dir / "crash_report.md"

    payload = [bucket.model_dump() for bucket in buckets]
    json_path.write_text(json.dumps(payload, indent=2, sort_keys=True))
    md_path.write_text(render_crash_markdown(buckets))

    return json_path, md_path
