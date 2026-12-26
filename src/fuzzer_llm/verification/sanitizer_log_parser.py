"""M647: Multi-Sanitizer Crash Log Parser and Canonical Fingerprinter.

Pure stdlib, fully offline. Scans a sanitizer log once (capped at 128 KiB)
and produces a canonical crash fingerprint invariant to ASLR and line/col
offset drift.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

LOG_CAP = 131072

_ASAN_RE = re.compile(r"ERROR:\s*AddressSanitizer:")
_TSAN_RE = re.compile(r"WARNING:\s*ThreadSanitizer:")
_MSAN_RE = re.compile(r"WARNING:\s*MemorySanitizer:")
_UBSAN_RE = re.compile(r"runtime error:")
_LIBFUZZER_RE = re.compile(r"ERROR:\s*libFuzzer:")
_RUST_PANIC_RE = re.compile(r"panicked at")
_RUST_THREAD_RE = re.compile(r"thread '")
_PY_TRACEBACK_RE = re.compile(r"Traceback \(most recent call last\):")
_GO_PANIC_RE = re.compile(r"panic:")
_GO_GOROUTINE_RE = re.compile(r"goroutine ")

_SAN_FRAME_RE = re.compile(r"^\s*#(\d+)\s+0x[0-9a-fA-F]+\s+in\s+(\S+)\s*(.*)$")
_PY_FRAME_RE = re.compile(r'^\s*File "([^"]+)", line (\d+), in (.+)$')
_RUST_FRAME_RE = re.compile(r"^\s*(\d+):\s+(?:0x[0-9a-fA-F]+\s+-\s+)?([A-Za-z0-9_:<>]+)")
_GO_FRAME_RE = re.compile(r"^([A-Za-z0-9_./*-]+\.[A-Za-z0-9_]+)\([^)]*\)\s*$")

_ASAN_KINDS = (
    ("attempting double-free", "double-free", "high", "CWE-415"),
    ("double-free", "double-free", "high", "CWE-415"),
    ("use-after-free", "use-after-free", "critical", "CWE-416"),
    ("heap-buffer-overflow", "heap-buffer-overflow", "critical", "CWE-787"),
    ("stack-buffer-overflow", "stack-buffer-overflow", "critical", "CWE-787"),
    ("global-buffer-overflow", "global-buffer-overflow", "high", "CWE-125"),
    ("segv", "segv", "high", "CWE-476"),
    ("detected memory leaks", "memory-leak", "low", "CWE-401"),
    ("leaksanitizer", "memory-leak", "low", "CWE-401"),
)

_ADDR_RE = re.compile(r"0x[0-9a-fA-F]+")
_LINE_RE = re.compile(r":\d+(?::\d+)?")
_WS_RE = re.compile(r"\s+")


@dataclass(frozen=True)
class ParsedStackFrame:
    index: int
    function: str
    location: str

    def to_dict(self) -> dict[str, object]:
        return {"index": self.index, "function": self.function, "location": self.location}


@dataclass(frozen=True)
class SanitizerCrashReport:
    sanitizer: str
    error_kind: str
    exploitability_tier: str
    cwe_id: str
    summary: str
    frames: tuple[ParsedStackFrame, ...]
    canonical_signature: str

    def to_dict(self) -> dict[str, object]:
        return {
            "sanitizer": self.sanitizer,
            "error_kind": self.error_kind,
            "exploitability_tier": self.exploitability_tier,
            "cwe_id": self.cwe_id,
            "summary": self.summary,
            "frames": [frame.to_dict() for frame in self.frames],
            "canonical_signature": self.canonical_signature,
        }


def _normalize_function(name: str) -> str:
    name = _ADDR_RE.sub("", name)
    name = _LINE_RE.sub("", name)
    return _WS_RE.sub("", name)


def _canonical_signature(
    sanitizer: str, error_kind: str, frames: tuple[ParsedStackFrame, ...]
) -> str:
    top3 = [_normalize_function(frame.function) for frame in frames[:3]]
    payload = f"{sanitizer}|{error_kind}|{'|'.join(top3)}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def _classify_asan(line_lower: str) -> tuple[str, str, str, str]:
    for needle, kind, tier, cwe in _ASAN_KINDS:
        if needle in line_lower:
            return "asan", kind, tier, cwe
    return "asan", "unknown", "high", "CWE-125"


def _first_match_line(
    lines: list[str], predicate: object
) -> str:
    for line in lines:
        if predicate(line):  # type: ignore[operator]
            return line
    return ""


def _detect(lines: list[str]) -> tuple[str, str, str, str, str]:
    capped = "\n".join(lines)

    # Go panic logs contain "panic: runtime error:" on line 1 and
    # "goroutine 1 [running]:" on a later line. Check the whole text for
    # these markers BEFORE UBSan matching so the "runtime error:" substring
    # on the panic line is not misclassified as UBSan.
    if "panic:" in capped and "goroutine " in capped:
        summary_line = ""
        for line in lines:
            if "panic:" in line:
                summary_line = line.strip()[:200]
                break
        return "go_panic", "go-panic", "medium", "CWE-617", summary_line

    for line in lines:
        lower = line.lower()
        if _ASAN_RE.search(line):
            sanitizer, kind, tier, cwe = _classify_asan(lower)
            return sanitizer, kind, tier, cwe, line.strip()[:200]
        if _TSAN_RE.search(line):
            return "tsan", "data-race", "high", "CWE-362", line.strip()[:200]
        if _MSAN_RE.search(line):
            return (
                "msan",
                "use-of-uninitialized-value",
                "high",
                "CWE-908",
                line.strip()[:200],
            )
        if _UBSAN_RE.search(line):
            # Guard against a panic line disguising a UBSan "runtime error:".
            if line.lstrip().startswith("panic:") and "goroutine " in capped:
                continue
            return "ubsan", "undefined-behavior", "medium", "CWE-190", line.strip()[:200]
        if _LIBFUZZER_RE.search(line):
            kind = "timeout" if "timeout" in lower else "oom"
            return "libfuzzer", kind, "low", "CWE-400", line.strip()[:200]
        if _RUST_PANIC_RE.search(line) and _RUST_THREAD_RE.search(line):
            return "rust_panic", "rust-panic", "medium", "CWE-617", line.strip()[:200]
        if _PY_TRACEBACK_RE.search(line):
            return (
                "python_traceback",
                "python-exception",
                "medium",
                "CWE-755",
                line.strip()[:200],
            )
    return "unknown", "unknown", "low", "CWE-755", ""


def _extract_frames(lines: list[str], sanitizer: str) -> tuple[ParsedStackFrame, ...]:
    frames: list[ParsedStackFrame] = []

    def _add(index: int, function: str, location: str) -> None:
        if len(frames) < 16 and function.strip():
            frames.append(
                ParsedStackFrame(index=index, function=function, location=location)
            )

    for line in lines:
        if len(frames) >= 16:
            break
        match = _SAN_FRAME_RE.match(line)
        if match:
            _add(int(match.group(1)), match.group(2), match.group(3).strip())
            continue
        match = _PY_FRAME_RE.match(line)
        if match:
            _add(
                len(frames),
                match.group(3).strip(),
                f"{match.group(1)}:{match.group(2)}",
            )
            continue
        if sanitizer == "rust_panic":
            match = _RUST_FRAME_RE.match(line)
            if match:
                _add(int(match.group(1)), match.group(2), "")
                continue
        if sanitizer == "go_panic":
            match = _GO_FRAME_RE.match(line.strip())
            if match:
                _add(len(frames), match.group(1), "")
                continue
    return tuple(frames)


def parse_sanitizer_log(log_text: str) -> SanitizerCrashReport:
    if len(log_text) > LOG_CAP:
        log_text = log_text[:LOG_CAP]
    lines = log_text.splitlines()
    sanitizer, kind, tier, cwe, summary = _detect(lines)
    frames = _extract_frames(lines, sanitizer)
    signature = _canonical_signature(sanitizer, kind, frames)
    return SanitizerCrashReport(
        sanitizer=sanitizer,
        error_kind=kind,
        exploitability_tier=tier,
        cwe_id=cwe,
        summary=summary,
        frames=frames,
        canonical_signature=signature,
    )