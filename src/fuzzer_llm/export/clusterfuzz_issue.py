from __future__ import annotations

from fuzzer_llm.verification.crash_deduper import CrashBucket

__all__ = ["format_clusterfuzz_issue"]


def format_clusterfuzz_issue(
    bucket: CrashBucket, *, project: str = "target", target_name: str = "fuzz_target"
) -> str:
    top_frames = bucket.top_frames or []
    top_frame = top_frames[0] if top_frames else "unknown"

    crash_files = bucket.crash_files or []
    sample = crash_files[0] if crash_files else "N/A"

    title = f"#[{project}] {bucket.error_type} in {top_frame}"

    metadata_lines = [
        f"- Sanitizer: {bucket.sanitizer}",
        f"- Bucket ID: {bucket.bucket_id}",
        f"- Crash Count: {bucket.crash_count}",
        f"- Target: {project}",
        f"- Sample Artifact: {sample}",
    ]

    if top_frames:
        frames_block = "\n".join(
            f"{i + 1}. {frame}" for i, frame in enumerate(top_frames)
        )
    else:
        frames_block = "_No frames parsed._"

    summary = bucket.representative_summary or "No summary available."

    severity = "High"
    if bucket.sanitizer in ("asan", "msan"):
        error_lower = bucket.error_type.lower()
        if any(kw in error_lower for kw in ("overflow", "use-after-free", "double-free")):
            severity = "High"
    else:
        severity = "Medium"

    repro_block = f"```bash\n./{target_name} {sample}\n```"

    parts = [
        title,
        "",
        "\n".join(metadata_lines),
        "",
        "## Summary",
        "",
        summary,
        "",
        "## Top Stack Frames",
        "",
        frames_block,
        "",
        "## Reproduction (External Sandbox)",
        "",
        repro_block,
        "",
        "## Severity Assessment",
        "",
        severity,
    ]

    return "\n".join(parts)
