from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, Field


class StackFrame(BaseModel):
    function: str = ""
    file: str = ""
    line: int = 0
    raw: str = ""


class ParsedCrash(BaseModel):
    sanitizer: Literal["asan", "ubsan", "msan", "python", "rust", "go", "js", "jvm", "swift", "unknown"] = "unknown"
    error_type: str = "unknown"
    summary: str = ""
    frames: list[StackFrame] = Field(default_factory=list)


_FRAME_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(r"#\d+\s+0x[0-9a-fA-F]+\s+in\s+([^\s]+)\s+([^:\s]+):(\d+)"),
        "clike",
    ),
    (re.compile(r'File "([^"]+)", line (\d+), in ([^\s]+)'), "python"),
    (re.compile(r"at\s+([^\s(]+)\s*\(([^):]+):(\d+):\d+\)"), "js"),
    (re.compile(r"at\s+([A-Za-z0-9_.$]+)\(([^):]+):(\d+)\)"), "jvm"),
    (
        re.compile(
            r"([A-Za-z0-9_./\\-]+\.(?:c|cc|cpp|rs|go|py|js|ts|kt|swift)):(\d+)"
        ),
        "generic",
    ),
]

_ERROR_LABELS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"heap-buffer-overflow"), "heap-buffer-overflow"),
    (re.compile(r"use-after-free"), "use-after-free"),
    (re.compile(r"stack-buffer-overflow"), "stack-buffer-overflow"),
    (re.compile(r"global-buffer-overflow"), "global-buffer-overflow"),
    (re.compile(r"null-deref|null pointer deref|attempt to use null"), "null-deref"),
    (re.compile(r"SEGV|SIGSEGV|segmentation fault"), "segfault"),
    (re.compile(r"SUMMARY:\s*([^\s]+)"), r"1"),
    (re.compile(r"runtime error:"), "runtime-error"),
    (re.compile(r"AddressSanitizer"), "asan"),
    (re.compile(r"UndefinedBehaviorSanitizer"), "ubsan"),
    (re.compile(r"MemorySanitizer"), "msan"),
]

_SUMMARY_CANDIDATES: list[re.Pattern[str]] = [
    re.compile(r"SUMMARY:\s*(.*)"),
    re.compile(r"runtime error:\s*(.*)"),
    re.compile(r"AddressSanitizer:\s*(.*)"),
    re.compile(r"UndefinedBehaviorSanitizer:\s*(.*)"),
    re.compile(r"MemorySanitizer:\s*(.*)"),
    re.compile(r"panic:\s*(.*)"),
    re.compile(r"panicked at:\s*(.*)"),
    re.compile(r"Traceback \(most recent call last\):"),
    re.compile(r"Exception in thread (.*)"),
    re.compile(r"Fatal error:\s*(.*)"),
    re.compile(r"Error:\s*(.*)"),
]


def _detect_sanitizer(text: str) -> str:
    if "AddressSanitizer" in text:
        return "asan"
    if "UndefinedBehaviorSanitizer" in text:
        return "ubsan"
    if "MemorySanitizer" in text:
        return "msan"
    if "Traceback (most recent call last):" in text:
        return "python"
    if "panicked at" in text:
        return "rust"
    if "panic:" in text and "goroutine " in text:
        return "go"
    if (
        "Exception in thread" in text
        or "at com." in text
        or "at org." in text
    ):
        return "jvm"
    if "Fatal error:" in text and ".swift" in text:
        return "swift"
    if "Error:" in text and "at " in text:
        return "js"
    return "unknown"


def _extract_frames(text: str) -> list[StackFrame]:
    frames: list[StackFrame] = []
    for pattern, kind in _FRAME_PATTERNS:
        for match in pattern.finditer(text):
            groups = match.groups()
            if kind == "python":
                file, line, function = groups
                frames.append(
                    StackFrame(
                        function=function,
                        file=file,
                        line=int(line),
                        raw=match.group(0),
                    )
                )
            elif kind == "js" or kind == "jvm":
                function, file, line = groups
                frames.append(
                    StackFrame(
                        function=function,
                        file=file,
                        line=int(line),
                        raw=match.group(0),
                    )
                )
            else:
                if len(groups) == 3:
                    function, file, line = groups
                else:
                    file, line = groups
                    function = ""
                frames.append(
                    StackFrame(
                        function=function,
                        file=file,
                        line=int(line),
                        raw=match.group(0),
                    )
                )
    return frames


def _normalize_error_type(text: str, sanitizer: str) -> str:
    for pattern, label in _ERROR_LABELS:
        match = pattern.search(text)
        if match:
            if label == r"1":
                return match.group(1).strip()
            return label
    if sanitizer == "python":
        m = re.search(r"\n(\w+Error):", text) or re.search(r"\n(\w+Exception):", text)
        if m:
            return m.group(1)
    if sanitizer == "jvm":
        m = re.search(r"(\w+(?:Exception|Error)):?", text)
        if m:
            return m.group(1)
    if sanitizer == "js":
        m = re.search(r"(\w+Error):\s", text)
        if m:
            return m.group(1)
    return "unknown"


def _summarize(text: str) -> str:
    for pattern in _SUMMARY_CANDIDATES:
        match = pattern.search(text)
        if match:
            value = match.group(1).strip() if match.groups() else match.group(0).strip()
            value = " ".join(value.split())
            return value[:200]
    first_line = next((ln for ln in text.splitlines() if ln.strip()), "")
    return first_line.strip()[:200]


def parse_stack_trace(text: str) -> ParsedCrash:
    sanitizer = _detect_sanitizer(text)
    return ParsedCrash(
        sanitizer=sanitizer,
        error_type=_normalize_error_type(text, sanitizer),
        summary=_summarize(text),
        frames=_extract_frames(text),
    )
