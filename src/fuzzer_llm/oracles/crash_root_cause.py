"""Multi-runtime crash root-cause classifier with CWE, CVSS v3.1 and repair strategy."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

_MAX_TRACE_LEN = 100_000


@dataclass(frozen=True)
class RootCauseReport:
    """Result of crash root-cause analysis."""

    runtime: str
    sanitizer: str
    cwe_id: str
    cvss_vector: str
    cvss_score: float
    severity: str
    repair_strategy: str
    summary: str

    def to_dict(self) -> dict[str, object]:
        return {
            "runtime": self.runtime,
            "sanitizer": self.sanitizer,
            "cwe_id": self.cwe_id,
            "cvss_vector": self.cvss_vector,
            "cvss_score": self.cvss_score,
            "severity": self.severity,
            "repair_strategy": self.repair_strategy,
            "summary": self.summary,
        }


def _clamp_trace(trace: str) -> str:
    if not isinstance(trace, str):
        return ""
    return trace[:_MAX_TRACE_LEN]


def _classify_c_cpp_asan(lower: str) -> RootCauseReport | None:
    """ASan heap-use-after-free."""
    if "heap-use-after-free" in lower:
        return RootCauseReport(
            runtime="c_cpp",
            sanitizer="asan",
            cwe_id="CWE-416",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            cvss_score=9.8,
            severity="critical",
            repair_strategy="lifetime_ownership_fix",
            summary="ASan detected heap-use-after-free",
        )

    # ASan buffer overflows - distinguish read vs write
    is_write = "write of size" in lower or "WRITE" in upper_trace_safe(lower)
    if any(kw in lower for kw in ("heap-buffer-overflow", "stack-buffer-overflow", "global-buffer-overflow")):
        if is_write:
            return RootCauseReport(
                runtime="c_cpp", sanitizer="asan", cwe_id="CWE-787",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                cvss_score=8.8, severity="critical",
                repair_strategy="bounds_check_guard",
                summary="ASan detected write buffer overflow",
            )
        return RootCauseReport(
            runtime="c_cpp", sanitizer="asan", cwe_id="CWE-125",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            cvss_score=7.5, severity="high",
            repair_strategy="bounds_check_guard",
            summary="ASan detected read buffer overflow",
        )

    # ASan double-free
    if "double-free" in lower or "attempting free on address" in lower:
        return RootCauseReport(
            runtime="c_cpp", sanitizer="asan", cwe_id="CWE-415",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            cvss_score=8.6, severity="high",
            repair_strategy="single_owner_free_guard",
            summary="ASan detected double-free",
        )

    return None


def upper_trace_safe(lower: str) -> str:
    """Helper to avoid repeated .upper() calls."""
    return lower.upper()


def _classify_c_cpp_ubsan(lower: str) -> RootCauseReport | None:
    if any(kw in lower for kw in (
        "signed integer overflow", "shift exponent", "runtime error:",
        "unsigned integer overflow", "division by zero",
    )):
        cwe = "CWE-190" if ("integer overflow" in lower or "shift exponent" in lower) else "CWE-758"
        return RootCauseReport(
            runtime="c_cpp", sanitizer="ubsan", cwe_id=cwe,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
            cvss_score=6.5, severity="medium",
            repair_strategy="checked_arithmetic_guard",
            summary="UBSan detected undefined arithmetic behavior",
        )
    return None


def _is_go_trace(lower: str) -> bool:
    """Return True if the trace contains Go-specific indicators."""
    if "goroutine" in lower:
        return True
    return bool(re.search(r"\.go\b", lower))


def _classify_tsan(lower: str) -> RootCauseReport | None:
    if "data race" in lower or "threadsanitizer" in lower:
        # If Go indicators are present, classify as Go race instead of C/C++ TSan
        if _is_go_trace(lower):
            return RootCauseReport(
                runtime="go", sanitizer="go_race", cwe_id="CWE-362",
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
                cvss_score=7.0, severity="high",
                repair_strategy="mutex_or_atomic_sync",
                summary="Go race detector found data race",
            )
        return RootCauseReport(
            runtime="c_cpp", sanitizer="tsan", cwe_id="CWE-362",
            cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
            cvss_score=7.0, severity="high",
            repair_strategy="mutex_or_atomic_sync",
            summary="TSan detected data race condition",
        )
    return None


def _classify_rust(lower: str) -> RootCauseReport | None:
    if "panicked at" not in lower and "thread 'main' panicked" not in lower:
        return None

    if any(kw in lower for kw in ("index out of bounds", "byte index")):
        return RootCauseReport(
            runtime="rust", sanitizer="rust_panic", cwe_id="CWE-129",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
            cvss_score=7.5, severity="high",
            repair_strategy="checked_slice_or_option_match",
            summary="Rust panic: index out of bounds access",
        )

    if "unwrap()" in lower or "called `option::unwrap()`" in lower or "called `result::unwrap()`" in lower:
        return RootCauseReport(
            runtime="rust", sanitizer="rust_panic", cwe_id="CWE-755",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
            cvss_score=5.3, severity="medium",
            repair_strategy="checked_slice_or_option_match",
            summary="Rust panic: unwrap on None/Err",
        )

    return RootCauseReport(
        runtime="rust", sanitizer="rust_panic", cwe_id="CWE-755",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        cvss_score=5.3, severity="medium",
        repair_strategy="checked_slice_or_option_match",
        summary="Rust panic detected",
    )


def _classify_go(lower: str) -> RootCauseReport | None:
    if "data race" in lower or "warning: data race" in lower:
        return RootCauseReport(
            runtime="go", sanitizer="go_race", cwe_id="CWE-362",
            cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
            cvss_score=7.0, severity="high",
            repair_strategy="mutex_or_atomic_sync",
            summary="Go race detector found data race",
        )

    if "panic:" in lower and "goroutine" in lower:
        return RootCauseReport(
            runtime="go", sanitizer="go_race", cwe_id="CWE-755",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
            cvss_score=5.3, severity="medium",
            repair_strategy="checked_slice_or_option_match",
            summary="Go runtime panic detected",
        )

    return None


def _classify_python(lower: str) -> RootCauseReport | None:
    if "traceback (most recent call last):" not in lower:
        return None

    if "recursionerror" in lower:
        return RootCauseReport(
            runtime="python", sanitizer="python_exc", cwe_id="CWE-674",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
            cvss_score=7.5, severity="high",
            repair_strategy="input_validation_and_depth_cap",
            summary="Python RecursionError detected",
        )

    if "memoryerror" in lower:
        return RootCauseReport(
            runtime="python", sanitizer="python_exc", cwe_id="CWE-400",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
            cvss_score=7.5, severity="high",
            repair_strategy="input_validation_and_depth_cap",
            summary="Python MemoryError detected",
        )

    if "unicodedecodeerror" in lower or "unicodeencodeerror" in lower:
        return RootCauseReport(
            runtime="python", sanitizer="python_exc", cwe_id="CWE-20",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
            cvss_score=5.3, severity="medium",
            repair_strategy="input_validation_and_depth_cap",
            summary="Python Unicode decode/encode error detected",
        )

    return RootCauseReport(
        runtime="python", sanitizer="python_exc", cwe_id="CWE-20",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
        cvss_score=5.3, severity="medium",
        repair_strategy="input_validation_and_depth_cap",
        summary="Python exception detected",
    )


def _classify_segv(lower: str) -> RootCauseReport | None:
    if "segv" in lower or "segmentation fault" in lower or "null-dereference" in lower or "sigsev" in lower:
        return RootCauseReport(
            runtime="c_cpp", sanitizer="segv", cwe_id="CWE-476",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
            cvss_score=7.5, severity="high",
            repair_strategy="null_pointer_check",
            summary="Segmentation fault / null pointer dereference",
        )
    return None


def classify_crash_root_cause(trace: str) -> RootCauseReport:
    """Classify a crash trace into a root-cause report with CWE, CVSS and repair strategy."""
    clamped = _clamp_trace(trace)
    lower = clamped.lower()

    classifiers = (
        _classify_c_cpp_asan,
        _classify_c_cpp_ubsan,
        _classify_tsan,
        _classify_rust,
        _classify_go,
        _classify_python,
        _classify_segv,
    )

    for classifier in classifiers:
        result = classifier(lower)
        if result is not None:
            return result

    # Fallback: unknown crash
    return RootCauseReport(
        runtime="unknown",
        sanitizer="unknown",
        cwe_id="CWE-703",
        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:N",
        cvss_score=4.0,
        severity="low",
        repair_strategy="defensive_error_handling",
        summary="Unknown crash - insufficient information for precise classification",
    )


def classify_crash_batch(traces: Sequence[str]) -> list[RootCauseReport]:
    """Classify a batch of crash traces."""
    return [classify_crash_root_cause(t) for t in traces]