"""Cross-Language Canonical Stack Normalizer & Fuzzy Crash Deduplicator.

This module provides deterministic normalization of stack traces from multiple
languages (C/C++ with sanitizers, Python, Rust, Go, JVM/JS) into a canonical
form that is robust to ASLR addresses, build directory paths, and line-number
shifts. It also provides crash similarity computation and clustering utilities
for deduplicating fuzzing crashes in a ClusterFuzz-style workflow.

All regular expressions are designed to be free of catastrophic backtracking
(ReDoS) by avoiding nested quantifiers and using bounded character classes.
"""

from __future__ import annotations

import hashlib
import os.path
import re
from dataclasses import dataclass, field
from typing import Any

__all__ = [
    "NormalizedFrame",
    "NormalizedStack",
    "normalize_stack_trace",
    "compute_stack_similarity",
    "group_similar_crashes",
]

# Maximum length of a line before truncation to prevent ReDoS.
_MAX_LINE_LENGTH = 2048

# Maximum number of lines to process to prevent ReDoS.
_MAX_LINES = 500

# Maximum number of significant frames to retain.
_MAX_SIGNIFICANT_FRAMES = 5

# Set of runtime/allocator/sanitizer noise markers.
_NOISE_MARKERS = (
    "__asan_",
    "__ubsan_",
    "__sanitizer_",
    "LLVMFuzzer",
    "libFuzzer",
    "abort",
    "raise",
    "malloc",
    "free",
    "calloc",
    "realloc",
    "__libc_start_main",
    "core::panicking",
    "std::panicking",
    "runtime.gopanic",
)

# ASLR hex address pattern (bounded, no nested quantifiers).
_ASLR_PATTERN = r"0x[0-9a-fA-F]+"

# C/C++ ASan frame pattern.
_ASAN_FRAME_PATTERN = re.compile(
    r"^\s*#\d+\s+0x[0-9a-fA-F]+\s+in\s+(?P<function>.+?)\s+(?P<file>.+?):(?P<line>\d+)(?::\d+)?"
)

# Python frame pattern.
_PYTHON_FRAME_PATTERN = re.compile(
    r'^\s*File\s+"(?P<file>.+?)",\s*line\s+(?P<line>\d+),\s*in\s+(?P<function>.+?)\s*$'
)

# Rust frame pattern.
_RUST_FRAME_PATTERN = re.compile(
    r"^\s*(?P<index>\d+):\s+(?P<function>.+?)\s+at\s+(?P<file>.+?):(?P<line>\d+)(?::\d+)?"
)

# Rust panic location pattern (e.g., "  src/parser.rs:45:10").
_RUST_PANIC_LOC_PATTERN = re.compile(
    r"^\s*(?P<file>[^\s:,']+\.rs):(?P<line>\d+)(?::\d+)?"
)

# Go frame pattern (single-line).
_GO_FRAME_PATTERN = re.compile(
    r"^\s*(?P<function>[^\s(]+)\s*\([^)]*\)\s+(?P<file>.+?):(?P<line>\d+)(?:\s+\+0x[0-9a-fA-F]+)?"
)

# Go function line pattern (first line of a two-line frame).
_GO_FUNC_LINE = re.compile(r"^\s*(?P<function>[A-Za-z0-9_./*()-]+)\([^)]*\)\s*$")

# Go file line pattern (second line of a two-line frame).
_GO_FILE_LINE = re.compile(r"^\s*(?P<file>[^\s:]+\.go):(?P<line>\d+)")

# JVM/JS frame pattern.
_JVM_FRAME_PATTERN = re.compile(
    r"^\s*at\s+(?P<function>.+?)\((?P<file>.+?):(?P<line>\d+)\)\s*$"
)


@dataclass(frozen=True)
class NormalizedFrame:
    """A normalized stack trace frame."""

    function: str
    file_basename: str
    line: int | None
    is_runtime_noise: bool

    def to_dict(self) -> dict[str, Any]:
        """Convert the frame to a dictionary."""
        return {
            "function": self.function,
            "file_basename": self.file_basename,
            "line": self.line,
            "is_runtime_noise": self.is_runtime_noise,
        }


@dataclass(frozen=True)
class NormalizedStack:
    """A normalized stack trace."""

    language: str
    error_kind: str
    frames: list[NormalizedFrame]
    significant_frames: list[NormalizedFrame] = field(default_factory=list)
    canonical_signature: str = ""
    signature_hash: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Convert the stack to a dictionary."""
        return {
            "language": self.language,
            "error_kind": self.error_kind,
            "frames": [frame.to_dict() for frame in self.frames],
            "significant_frames": [
                frame.to_dict() for frame in self.significant_frames
            ],
            "canonical_signature": self.canonical_signature,
            "signature_hash": self.signature_hash,
        }


def _truncate_line(line: str) -> str:
    """Truncate a line to the maximum allowed length."""
    if len(line) > _MAX_LINE_LENGTH:
        return line[:_MAX_LINE_LENGTH]
    return line


def _strip_aslr(text: str) -> str:
    """Remove ASLR hex addresses from a string."""
    return re.sub(_ASLR_PATTERN, "", text)


def _is_noise(function: str) -> bool:
    """Check if a function name indicates runtime/allocator/sanitizer noise."""
    return any(marker in function for marker in _NOISE_MARKERS)


def _detect_language(raw_trace: str) -> str:
    """Detect the language of a stack trace based on its content."""
    # First check unambiguous language markers.
    if "thread '" in raw_trace and "panicked" in raw_trace:
        return "Rust"
    if "goroutine " in raw_trace:
        return "Go"
    if "Traceback (most recent call last)" in raw_trace:
        return "Python"
    if "AddressSanitizer" in raw_trace or "UndefinedBehaviorSanitizer" in raw_trace:
        return "C/C++"
    if re.search(r"(?m)^\s*at\s+\S+\([^)]+\.java:\d+\)", raw_trace):
        return "JVM/JS"

    # Then check frame regexes.
    for line in raw_trace.splitlines():
        truncated = _truncate_line(line)
        if _ASAN_FRAME_PATTERN.match(truncated):
            return "C/C++"
        if _PYTHON_FRAME_PATTERN.match(truncated):
            return "Python"
        if _RUST_FRAME_PATTERN.match(truncated):
            return "Rust"
        if _GO_FRAME_PATTERN.match(truncated):
            return "Go"
        if _JVM_FRAME_PATTERN.match(truncated):
            return "JVM/JS"
    return "Unknown"


def _parse_frame(line: str, language: str) -> NormalizedFrame | None:
    """Parse a single line into a NormalizedFrame."""
    truncated = _truncate_line(line)

    if language == "C/C++":
        match = _ASAN_FRAME_PATTERN.match(truncated)
        if match:
            function = match.group("function").strip()
            file_path = match.group("file").strip()
            line_num = int(match.group("line"))
            file_basename = os.path.basename(file_path)
            return NormalizedFrame(function, file_basename, line_num, _is_noise(function))

    elif language == "Python":
        match = _PYTHON_FRAME_PATTERN.match(truncated)
        if match:
            function = match.group("function").strip()
            file_path = match.group("file").strip()
            line_num = int(match.group("line"))
            file_basename = os.path.basename(file_path)
            return NormalizedFrame(function, file_basename, line_num, _is_noise(function))

    elif language == "Rust":
        match = _RUST_FRAME_PATTERN.match(truncated)
        if match:
            function = match.group("function").strip()
            file_path = match.group("file").strip()
            line_num = int(match.group("line"))
            file_basename = os.path.basename(file_path)
            return NormalizedFrame(function, file_basename, line_num, _is_noise(function))
        # Also support Rust panic location lines.
        match = _RUST_PANIC_LOC_PATTERN.match(truncated)
        if match:
            file_path = match.group("file").strip()
            line_num = int(match.group("line"))
            file_basename = os.path.basename(file_path)
            return NormalizedFrame("panic", file_basename, line_num, False)

    elif language == "Go":
        match = _GO_FRAME_PATTERN.match(truncated)
        if match:
            function = match.group("function").strip()
            file_path = match.group("file").strip()
            line_num = int(match.group("line"))
            file_basename = os.path.basename(file_path)
            return NormalizedFrame(function, file_basename, line_num, _is_noise(function))

    elif language == "JVM/JS":
        match = _JVM_FRAME_PATTERN.match(truncated)
        if match:
            function = match.group("function").strip()
            file_path = match.group("file").strip()
            line_num = int(match.group("line"))
            file_basename = os.path.basename(file_path)
            return NormalizedFrame(function, file_basename, line_num, _is_noise(function))

    return None


def _detect_error_kind(raw_trace: str) -> str:
    """Detect the error kind from the raw trace text."""
    for line in raw_trace.splitlines():
        truncated = _truncate_line(line)
        if "SEGV" in truncated or "Segmentation fault" in truncated:
            return "SEGV"
        if "AssertionError" in truncated:
            return "AssertionError"
        if "ValueError" in truncated:
            return "ValueError"
        if "KeyError" in truncated:
            return "KeyError"
        if "panic" in truncated:
            return "panic"
        if "Exception" in truncated:
            return "Exception"
        if "Error" in truncated:
            return "Error"
    return "unknown"


def normalize_stack_trace(
    raw_trace: str, *, error_kind: str = "", top_n: int = 5
) -> NormalizedStack:
    """Normalize a raw stack trace into a canonical form.

    Args:
        raw_trace: The raw stack trace string.
        error_kind: The type of error (e.g., "SEGV", "AssertionError").
        top_n: The maximum number of significant frames to retain.

    Returns:
        A NormalizedStack object.
    """
    # Strip NUL bytes and cap total processed lines.
    cleaned = raw_trace.replace("\x00", "")
    lines = cleaned.splitlines()[:_MAX_LINES]

    language = _detect_language(cleaned)

    frames: list[NormalizedFrame] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        truncated = _truncate_line(line)

        # Go two-line frame parsing.
        if language == "Go":
            func_match = _GO_FUNC_LINE.match(truncated)
            if func_match and i + 1 < len(lines):
                next_truncated = _truncate_line(lines[i + 1])
                file_match = _GO_FILE_LINE.match(next_truncated)
                if file_match:
                    function = func_match.group("function").strip()
                    file_path = file_match.group("file").strip()
                    line_num = int(file_match.group("line"))
                    file_basename = os.path.basename(file_path)
                    frames.append(
                        NormalizedFrame(
                            function, file_basename, line_num, _is_noise(function)
                        )
                    )
                    i += 2
                    continue

        frame = _parse_frame(line, language)
        if frame is not None:
            frames.append(frame)
        i += 1

    significant_frames = [
        frame for frame in frames if not frame.is_runtime_noise
    ][:top_n]

    if not error_kind:
        error_kind = _detect_error_kind(cleaned)

    canonical_signature = _compute_canonical_signature(
        error_kind, significant_frames
    )
    signature_hash = _compute_signature_hash(error_kind, canonical_signature)

    return NormalizedStack(
        language=language,
        error_kind=error_kind,
        frames=frames,
        significant_frames=significant_frames,
        canonical_signature=canonical_signature,
        signature_hash=signature_hash,
    )


def _compute_canonical_signature(
    error_kind: str, significant_frames: list[NormalizedFrame]
) -> str:
    """Compute the canonical signature from significant frames."""
    parts = [
        f"{frame.function}@{frame.file_basename}"
        for frame in significant_frames[:3]
    ]
    return "|".join(parts)


def _compute_signature_hash(error_kind: str, canonical_signature: str) -> str:
    """Compute the signature hash from the error kind and canonical signature."""
    content = f"{error_kind}|{canonical_signature}"
    hash_object = hashlib.sha256(content.encode("utf-8"))
    return hash_object.hexdigest()[:16]


def compute_stack_similarity(
    stack_a: NormalizedStack, stack_b: NormalizedStack
) -> float:
    """Compute the Jaccard similarity between two normalized stacks.

    Args:
        stack_a: The first normalized stack.
        stack_b: The second normalized stack.

    Returns:
        The Jaccard similarity in the range [0.0, 1.0].
    """
    set_a = {frame.function for frame in stack_a.significant_frames}
    set_b = {frame.function for frame in stack_b.significant_frames}

    if not set_a and not set_b:
        return 0.0

    intersection = set_a & set_b
    union = set_a | set_b

    return len(intersection) / len(union)


def group_similar_crashes(
    traces: list[tuple[str, str]], *, similarity_threshold: float = 0.6
) -> list[list[str]]:
    """Group similar crashes into deterministic clusters.

    Args:
        traces: A list of (crash_id, raw_trace) pairs.
        similarity_threshold: The minimum similarity for crashes to be grouped.

    Returns:
        A list of clusters, where each cluster is a list of crash IDs.
    """
    normalized_stacks = [
        (crash_id, normalize_stack_trace(raw_trace))
        for crash_id, raw_trace in traces
    ]

    clusters: list[list[str]] = []
    for crash_id, stack in normalized_stacks:
        matched_cluster: list[str] | None = None
        for cluster in clusters:
            other_crash_id = cluster[0]
            other_stack = next(
                s
                for cid, s in normalized_stacks
                if cid == other_crash_id
            )
            similarity = compute_stack_similarity(stack, other_stack)
            if stack.signature_hash == other_stack.signature_hash or (
                similarity >= similarity_threshold
            ):
                matched_cluster = cluster
                break

        if matched_cluster is not None:
            matched_cluster.append(crash_id)
        else:
            clusters.append([crash_id])

    return clusters
