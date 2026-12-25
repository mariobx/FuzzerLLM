"""M260 ClusterFuzz-Grade Fuzzy Stack-Trace Clusterer.

Implements fuzzy stack-trace crash deduplication and canonical bug bucketing
across C/C++ ASan/UBSan, Python tracebacks, Rust panics, and Go panics.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Literal
from xml.sax.saxutils import escape, quoteattr


@dataclass
class RawCrashInput:
    """Raw crash input for clustering."""

    crash_id: str
    error_kind: str
    stack_trace: str
    sanitizer: str = "asan"
    target_id: str = ""
    artifact_path: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary."""
        return {
            "crash_id": self.crash_id,
            "error_kind": self.error_kind,
            "stack_trace": self.stack_trace,
            "sanitizer": self.sanitizer,
            "target_id": self.target_id,
            "artifact_path": self.artifact_path,
        }


@dataclass
class CrashCluster:
    """Cluster of related crashes."""

    cluster_id: str
    canonical_error: str
    cwe_id: str
    severity: Literal["critical", "high", "medium", "low"]
    top_frames: list[str]
    member_ids: list[str]
    sanitizers_seen: list[str]
    count: int
    priority_score: float

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary."""
        return {
            "cluster_id": self.cluster_id,
            "canonical_error": self.canonical_error,
            "cwe_id": self.cwe_id,
            "severity": self.severity,
            "top_frames": self.top_frames,
            "member_ids": self.member_ids,
            "sanitizers_seen": self.sanitizers_seen,
            "count": self.count,
            "priority_score": self.priority_score,
        }


@dataclass
class ClusterReport:
    """Report of crash clustering results."""

    total_raw_crashes: int
    unique_clusters: int
    dedup_ratio_pct: float
    clusters: list[CrashCluster] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary."""
        return {
            "total_raw_crashes": self.total_raw_crashes,
            "unique_clusters": self.unique_clusters,
            "dedup_ratio_pct": self.dedup_ratio_pct,
            "clusters": [cluster.to_dict() for cluster in self.clusters],
        }

    def to_markdown(self) -> str:
        """Convert to markdown report."""
        lines = ["# Crash Clustering Report", ""]
        lines.append(f"- Total raw crashes: {self.total_raw_crashes}")
        lines.append(f"- Unique clusters: {self.unique_clusters}")
        lines.append(f"- Dedup ratio: {self.dedup_ratio_pct:.1f}%")
        lines.append("")
        lines.append("## Clusters")
        lines.append("")
        lines.append("| Cluster ID | Canonical Error | CWE | Severity | Count | Priority |")
        lines.append("|------------|-----------------|-----|----------|-------|----------|")
        for cluster in self.clusters:
            lines.append(
                f"| {cluster.cluster_id} | {cluster.canonical_error} | "
                f"{cluster.cwe_id} | {cluster.severity} | {cluster.count} | "
                f"{cluster.priority_score:.1f} |"
            )
        return "\n".join(lines)

    def to_junit_xml(self) -> str:
        """Convert to JUnit XML report."""
        testsuites = (
            f'<testsuites>'
            f'<testsuite name="crash_cluster" '
            f'tests="{self.total_raw_crashes}" '
            f'failures="{self.unique_clusters}" '
            f'errors="0">'
        )
        testcases = []
        for cluster in self.clusters:
            testcase = (
                f'<testcase name={quoteattr(cluster.cluster_id)} '
                f'class={quoteattr(cluster.canonical_error)}>'
            )
            failure = (
                f'<failure message={quoteattr(cluster.canonical_error)}>'
                f"{escape(f'{cluster.count} crashes, CWE: {cluster.cwe_id}')}"
                f"</failure>"
            )
            testcase += failure + "</testcase>"
            testcases.append(testcase)
        return (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            f"{testsuites}"
            f"{''.join(testcases)}"
            f"</testsuite></testsuites>"
        )

    def to_sarif(self) -> dict[str, Any]:
        """Convert to SARIF 2.1.0 report."""
        results = []
        for cluster in self.clusters:
            results.append(
                {
                    "ruleId": cluster.cwe_id,
                    "level": (
                        "error"
                        if cluster.severity == "critical"
                        else "warning"
                        if cluster.severity == "high"
                        else "note"
                    ),
                    "message": {
                        "text": (
                            f"{cluster.count} crashes clustered as "
                            f"{cluster.canonical_error}"
                        )
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {
                                    "uri": "crash_cluster"
                                }
                            }
                        }
                    ],
                }
            )
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "crash_cluster",
                            "informationUri": "https://example.com/crash_cluster",
                            "version": "1.0.0",
                            "rules": [
                                {
                                    "id": cluster.cwe_id,
                                    "shortDescription": {
                                        "text": cluster.canonical_error
                                    },
                                }
                                for cluster in self.clusters
                            ],
                        }
                    },
                    "results": results,
                }
            ],
        }


# Runtime/sanitizer/harness wrapper frame patterns to strip.
_RUNTIME_FRAME_PATTERNS = [
    re.compile(r"__asan", re.IGNORECASE),
    re.compile(r"__ubsan", re.IGNORECASE),
    re.compile(r"__interceptor_", re.IGNORECASE),
    re.compile(r"LLVMFuzzer", re.IGNORECASE),
    re.compile(r"fuzzer::", re.IGNORECASE),
    re.compile(r"asan_", re.IGNORECASE),
    re.compile(r"runtime\.", re.IGNORECASE),
    re.compile(r"__libc_start", re.IGNORECASE),
    re.compile(r"std::panicking", re.IGNORECASE),
    re.compile(r"core::panicking", re.IGNORECASE),
]

# Template noise patterns to normalize.
_TEMPLATE_PATTERNS = [
    re.compile(r"<[^>]+>"),  # Template arguments
    re.compile(r"0x[0-9a-fA-F]+"),  # Hex addresses
    re.compile(r"\[[0-9]+\]"),  # Array indices
    re.compile(r"\(.*\)"),  # Function arguments
]


def _normalize_frame(frame: str) -> str:
    """Normalize a single stack frame."""
    frame = frame.strip()

    # Strip runtime/sanitizer/harness wrapper frames.
    for pattern in _RUNTIME_FRAME_PATTERNS:
        if pattern.search(frame):
            return ""

    # Normalize template noise/addresses/offsets.
    for pattern in _TEMPLATE_PATTERNS:
        frame = pattern.sub("", frame)

    # Extract function name from various formats.
    # ASan/libFuzzer: #N 0x... in func_name file:line
    asan_match = re.search(r"in\s+([^\s:]+)", frame)
    if asan_match:
        frame = asan_match.group(1)

    # Python: File "...", line N, in func_name
    python_match = re.search(r",\s*in\s+([^\s]+)", frame)
    if python_match:
        frame = python_match.group(1)

    # Rust: N: crate::mod::func
    rust_match = re.search(
        r"^\s*\d+:\s+([A-Za-z_][A-Za-z0-9_:]*(?:::[A-Za-z0-9_]+)*)", frame
    )
    if rust_match:
        frame = rust_match.group(1)

    # Go: pkg.Func(...)
    go_match = re.search(r"([^\(]+)\(", frame)
    if go_match:
        frame = go_match.group(1)

    # Clean up the frame name.
    frame = frame.strip()

    return frame


def normalize_stack_frames(
    stack_trace: str, *, max_frames: int = 8
) -> list[str]:
    """Normalize stack trace frames.

    Parses ASan/libFuzzer, Python, Rust, and Go stack traces, strips
    runtime/sanitizer/harness wrapper frames, and normalizes template
    noise/addresses/offsets.
    """
    if not stack_trace:
        return []

    lines = stack_trace.strip().splitlines()
    frames: list[str] = []

    for line in lines:
        line = line.strip()
        if not line:
            continue

        normalized = _normalize_frame(line)
        if normalized and normalized not in frames:
            frames.append(normalized)

        if len(frames) >= max_frames:
            break

    return frames


def stack_similarity(frames_a: list[str], frames_b: list[str]) -> float:
    """Compute weighted top-frame Jaccard + prefix overlap similarity.

    Gives 2x weight to top-2 frames.
    """
    if not frames_a and not frames_b:
        return 1.0
    if not frames_a or not frames_b:
        return 0.0

    # Top-2 frames get 2x weight.
    top_a = frames_a[:2]
    top_b = frames_b[:2]

    # Jaccard similarity of top-2 frames.
    set_a = set(top_a)
    set_b = set(top_b)
    intersection = set_a & set_b
    union = set_a | set_b
    jaccard = len(intersection) / len(union) if union else 0.0

    # Prefix overlap similarity.
    prefix_len = min(len(frames_a), len(frames_b))
    prefix_matches = sum(
        1
        for i in range(prefix_len)
        if frames_a[i] == frames_b[i]
    )
    prefix_overlap = prefix_matches / prefix_len if prefix_len else 0.0

    # Weighted combination: 2x weight to top-2 frames.
    return (2 * jaccard + prefix_overlap) / 3


def _map_cwe(canonical_error: str) -> str:
    """Map canonical error family to CWE identifier."""
    canonical_error = canonical_error.lower()
    if "heap-buffer-overflow" in canonical_error:
        return "CWE-787"
    if "stack-buffer-overflow" in canonical_error:
        return "CWE-125"
    if "global-buffer-overflow" in canonical_error:
        return "CWE-787"
    if "use-after-free" in canonical_error:
        return "CWE-416"
    if "double-free" in canonical_error:
        return "CWE-415"
    if "signed-integer-overflow" in canonical_error:
        return "CWE-190"
    if "null-deref" in canonical_error or "segv" in canonical_error:
        return "CWE-476"
    if "stack-overflow" in canonical_error or "recursion" in canonical_error:
        return "CWE-674"
    return "CWE-703"


def _map_severity(canonical_error: str) -> Literal["critical", "high", "medium", "low"]:
    """Map canonical error family to severity."""
    canonical_error = canonical_error.lower()
    if (
        "use-after-free" in canonical_error
        or "double-free" in canonical_error
        or "heap-buffer-overflow" in canonical_error
    ):
        return "critical"
    if (
        "stack-buffer-overflow" in canonical_error
        or "global-buffer-overflow" in canonical_error
        or "signed-integer-overflow" in canonical_error
    ):
        return "high"
    if "null-deref" in canonical_error or "segv" in canonical_error:
        return "medium"
    return "low"


def _canonical_error_family(error_kind: str, sanitizer: str) -> str:
    """Determine canonical error family from error kind and sanitizer."""
    error_kind = error_kind.lower()
    sanitizer = sanitizer.lower()

    if "use-after-free" in error_kind:
        return "use-after-free"
    if "double-free" in error_kind:
        return "double-free"
    if "heap-buffer-overflow" in error_kind:
        return "heap-buffer-overflow"
    if "stack-buffer-overflow" in error_kind:
        return "stack-buffer-overflow"
    if "global-buffer-overflow" in error_kind:
        return "global-buffer-overflow"
    if "signed-integer-overflow" in error_kind:
        return "signed-integer-overflow"
    if "null-deref" in error_kind or "segv" in error_kind:
        return "null-deref"
    if "stack-overflow" in error_kind or "recursion" in error_kind:
        return "stack-overflow"

    # Fallback based on sanitizer.
    if sanitizer in ("asan", "ubsan"):
        return "sanitizer-detected"
    if sanitizer == "python":
        return "python-exception"
    if sanitizer == "rust":
        return "rust-panic"
    if sanitizer == "go":
        return "go-panic"

    return "unknown"


def _compute_cluster_id(
    canonical_error: str, top_frames: list[str]
) -> str:
    """Compute deterministic cluster ID from canonical error and top frames."""
    canonical = f"{canonical_error}:{'.'.join(top_frames[:3])}"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def _compute_priority_score(
    severity: str, sanitizers_seen: list[str], count: int
) -> float:
    """Compute priority score combining severity, multi-sanitizer
    confirmation, and duplicate volume.
    """
    severity_scores = {
        "critical": 100.0,
        "high": 75.0,
        "medium": 50.0,
        "low": 25.0,
    }
    base_score = severity_scores.get(severity, 0.0)

    # Multi-sanitizer confirmation bonus.
    sanitizer_bonus = min(len(set(sanitizers_seen)), 3) * 5.0

    # Duplicate volume bonus.
    volume_bonus = min(count - 1, 10) * 2.0

    return min(base_score + sanitizer_bonus + volume_bonus, 100.0)


def cluster_crashes(
    crashes: list[RawCrashInput | dict[str, Any]],
    *,
    similarity_threshold: float = 0.6,
) -> ClusterReport:
    """Cluster crashes by canonical error family and stack similarity."""
    # Normalize all inputs.
    normalized_crashes: list[RawCrashInput] = []
    for crash in crashes:
        if isinstance(crash, RawCrashInput):
            normalized_crashes.append(crash)
        elif isinstance(crash, dict):
            kwargs = {k: crash[k] for k in RawCrashInput.__dataclass_fields__ if k in crash}
            if "crash_id" not in kwargs:
                kwargs["crash_id"] = str(crash.get("id", f"crash_{len(normalized_crashes)}"))
            if "error_kind" not in kwargs:
                kwargs["error_kind"] = str(crash.get("error_kind", "unknown"))
            if "stack_trace" not in kwargs:
                kwargs["stack_trace"] = str(crash.get("stack_trace", ""))
            normalized_crashes.append(RawCrashInput(**kwargs))
        else:
            raise TypeError(f"Unsupported crash type: {type(crash)}")

    # Extract normalized frames and canonical error for each crash.
    crash_data: list[dict[str, Any]] = []
    for crash in normalized_crashes:
        frames = normalize_stack_frames(crash.stack_trace)
        canonical_error = _canonical_error_family(
            crash.error_kind, crash.sanitizer
        )
        crash_data.append(
            {
                "crash": crash,
                "frames": frames,
                "canonical_error": canonical_error,
            }
        )

    # Merge crashes into clusters.
    clusters: list[CrashCluster] = []
    for data in crash_data:
        crash = data["crash"]
        frames = data["frames"]
        canonical_error = data["canonical_error"]

        # Find matching existing cluster.
        matched_cluster: CrashCluster | None = None
        for cluster in clusters:
            if cluster.canonical_error != canonical_error:
                continue

            # Check stack similarity.
            if not frames or not cluster.top_frames:
                continue

            similarity = stack_similarity(frames, cluster.top_frames)
            exact_top2_match = (
                len(frames) >= 2
                and len(cluster.top_frames) >= 2
                and frames[:2] == cluster.top_frames[:2]
            )

            if similarity >= similarity_threshold or exact_top2_match:
                matched_cluster = cluster
                break

        # Create new cluster if no match found.
        if matched_cluster is None:
            cwe_id = _map_cwe(canonical_error)
            severity = _map_severity(canonical_error)
            top_frames = frames[:5] if frames else [crash.error_kind]
            cluster_id = _compute_cluster_id(canonical_error, top_frames)
            priority_score = _compute_priority_score(
                severity, [crash.sanitizer], 1
            )
            matched_cluster = CrashCluster(
                cluster_id=cluster_id,
                canonical_error=canonical_error,
                cwe_id=cwe_id,
                severity=severity,
                top_frames=top_frames,
                member_ids=[crash.crash_id],
                sanitizers_seen=[crash.sanitizer],
                count=1,
                priority_score=priority_score,
            )
            clusters.append(matched_cluster)

        # Add crash to matched cluster.
        matched_cluster.member_ids.append(crash.crash_id)
        matched_cluster.count += 1
        if crash.sanitizer not in matched_cluster.sanitizers_seen:
            matched_cluster.sanitizers_seen.append(crash.sanitizer)
            matched_cluster.top_frames = (
                frames[:5] if frames else matched_cluster.top_frames
            )
        matched_cluster.priority_score = _compute_priority_score(
            matched_cluster.severity,
            matched_cluster.sanitizers_seen,
            matched_cluster.count,
        )

    # Sort clusters by priority score descending.
    clusters.sort(key=lambda c: c.priority_score, reverse=True)

    # Compute dedup ratio.
    total_raw = len(normalized_crashes)
    unique_clusters = len(clusters)
    dedup_ratio = (
        (1 - unique_clusters / total_raw) * 100
        if total_raw > 0
        else 0.0
    )

    return ClusterReport(
        total_raw_crashes=total_raw,
        unique_clusters=unique_clusters,
        dedup_ratio_pct=dedup_ratio,
        clusters=clusters,
    )
