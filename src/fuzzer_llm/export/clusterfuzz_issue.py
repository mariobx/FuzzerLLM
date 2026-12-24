from __future__ import annotations

import re
import shlex

from fuzzer_llm.verification.crash_deduper import CrashBucket

__all__ = ["format_clusterfuzz_issue"]

_MD_SPECIAL_RE = re.compile(r"([\\`*_\[\]()<>#|])")


def _escape_md(value: str) -> str:
    """Escape Markdown special characters and flatten newlines."""
    flattened = str(value).replace("\r\n", " ").replace("\n", " ").replace("\r", " ")
    return _MD_SPECIAL_RE.sub(r"\\\1", flattened)


def _assess_severity(sanitizer: str, error_type: str) -> str:
    err = error_type.lower()
    if sanitizer in ("asan", "msan"):
        if any(
            kw in err
            for kw in ("overflow", "use-after-free", "double-free", "segfault", "null-deref")
        ):
            return "High"
        return "Medium"
    if sanitizer == "ubsan":
        if any(kw in err for kw in ("null-pointer", "null-deref", "object-size", "out-of-bounds")):
            return "High"
        if any(kw in err for kw in ("aligned-access", "misaligned", "shift", "overflow", "signed-integer")):
            return "Medium"
        return "Low"
    if sanitizer in ("rust", "go", "swift"):
        if any(kw in err for kw in ("use-after-free", "double-free", "buffer-overflow", "segfault")):
            return "High"
        if any(
            kw in err
            for kw in (
                "out of bounds",
                "out-of-bounds",
                "out of range",
                "out-of-range",
                "nil-pointer",
                "nil pointer",
                "null",
                "overflow",
                "fatal",
            )
        ):
            return "Medium"
        return "Low"
    return "Medium"


def format_clusterfuzz_issue(
    bucket: CrashBucket, *, project: str = "target", target_name: str = "fuzz_target"
) -> str:
    top_frames = bucket.top_frames or []
    top_frame = top_frames[0] if top_frames else "unknown"

    crash_files = bucket.crash_files or []
    sample = crash_files[0] if crash_files else "N/A"

    safe_project = _escape_md(project)
    safe_target_name = _escape_md(target_name)
    safe_sample = _escape_md(sample)
    safe_error_type = _escape_md(bucket.error_type)
    safe_top_frame = _escape_md(top_frame)

    title = f"# [{safe_project}] {safe_error_type} in {safe_top_frame}"

    metadata_lines = [
        f"- Sanitizer: {_escape_md(bucket.sanitizer)}",
        f"- Bucket ID: {_escape_md(bucket.bucket_id)}",
        f"- Crash Count: {bucket.count}",
        f"- Target: {safe_project} ({safe_target_name})",
        f"- Sample Artifact: {safe_sample}",
    ]

    if top_frames:
        frames_block = "\n".join(
            f"{i + 1}. {_escape_md(frame)}" for i, frame in enumerate(top_frames)
        )
    else:
        frames_block = "_No frames parsed._"

    summary = _escape_md(bucket.representative_summary or "No summary available.")
    severity = _assess_severity(bucket.sanitizer, bucket.error_type)

    quoted_target = shlex.quote(f"./{target_name.replace(chr(10), '').replace(chr(13), '')}")
    quoted_sample = shlex.quote(sample.replace("\n", "").replace("\r", ""))
    repro_block = f"```bash\n{quoted_target} {quoted_sample}\n```"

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
