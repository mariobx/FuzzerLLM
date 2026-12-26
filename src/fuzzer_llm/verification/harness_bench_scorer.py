"""M686: Multi-Harness Directory Benchmark and Quality Suite Scorer.

Scores fuzzing harness source files for quality, determinism, and
completeness. Pure stdlib, zero code execution, linear-time analysis.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from fuzzer_llm.target_ingestion.input_type_inferrer import (
    infer_input_adapters_from_source,
)
from fuzzer_llm.verification.harness_determinism_audit import (
    audit_harness_determinism,
)

_MAX_FILE_BYTES = 64 * 1024

_SUPPORTED_EXTENSIONS: frozenset[str] = frozenset({
    ".py", ".rs", ".c", ".cpp", ".cc", ".go", ".ts", ".js",
})

_SKIP_DIRS: frozenset[str] = frozenset({
    ".git", "target", "node_modules", ".venv", "__pycache__",
})

_FUZZ_ENTRYPOINT_TOKENS: tuple[str, ...] = (
    "LLVMFuzzerTestOneInput",
    "TestOneInput",
    "fuzz_target!",
    "Fuzz",
    "atheris.Setup",
)

_ORACLE_ASSERTION_TOKENS: tuple[str, ...] = (
    "assert",
    "debug_assert",
    "invariant",
    "panic!",
    "raise ",
)


@dataclass(frozen=True)
class HarnessQualityEntry:
    """Quality assessment for a single harness source file."""

    file_path: str
    language: str
    determinism_score: float
    zero_network_ok: bool
    has_fuzz_entrypoint: bool
    has_oracle_assertion: bool
    inferred_adapter: str
    overall_score: float
    grade: str

    def to_dict(self) -> dict[str, object]:
        """Serialize to a plain dictionary."""
        return {
            "file_path": self.file_path,
            "language": self.language,
            "determinism_score": self.determinism_score,
            "zero_network_ok": self.zero_network_ok,
            "has_fuzz_entrypoint": self.has_fuzz_entrypoint,
            "has_oracle_assertion": self.has_oracle_assertion,
            "inferred_adapter": self.inferred_adapter,
            "overall_score": self.overall_score,
            "grade": self.grade,
        }


@dataclass(frozen=True)
class HarnessSuiteScoreReport:
    """Aggregate quality report for a directory of harness sources."""

    root_dir: str
    harnesses_scored: int
    mean_score: float
    passing_count: int
    entries: tuple[HarnessQualityEntry, ...]

    def to_dict(self) -> dict[str, object]:
        """Serialize to a plain dictionary."""
        return {
            "root_dir": self.root_dir,
            "harnesses_scored": self.harnesses_scored,
            "mean_score": round(self.mean_score, 2),
            "passing_count": self.passing_count,
            "entries": [e.to_dict() for e in self.entries],
        }


def _letter_grade(score: float) -> str:
    """Map a numeric score to a letter grade."""
    if score >= 90.0:
        return "A"
    if score >= 80.0:
        return "B"
    if score >= 70.0:
        return "C"
    if score >= 60.0:
        return "D"
    return "F"


def _check_zero_network_ok(audit_report: object) -> bool:
    """Return True when no network_io finding exists."""
    findings = getattr(audit_report, "findings", ())
    return all(getattr(finding, "category", "") != "network_io" for finding in findings)


def _has_fuzz_entrypoint(source: str) -> bool:
    """Check for known fuzz entrypoint tokens."""
    return any(token in source for token in _FUZZ_ENTRYPOINT_TOKENS)


def _has_oracle_assertion(source: str) -> bool:
    """Check for oracle assertion tokens."""
    return any(token in source for token in _ORACLE_ASSERTION_TOKENS)


def score_harness_source(
    source: str, *, file_path: str = "<memory>",
) -> HarnessQualityEntry:
    """Score a single harness source string for quality.

    Runs determinism audit and input adapter inference without executing
    any code. Returns a frozen quality entry with overall score 0..100.
    """
    audit_report = audit_harness_determinism(source, file_path=file_path)
    adapter_report = infer_input_adapters_from_source(
        source, file_path=file_path,
    )

    determinism_score = audit_report.determinism_score
    zero_network_ok = _check_zero_network_ok(audit_report)
    has_entrypoint = _has_fuzz_entrypoint(source)
    has_oracle = _has_oracle_assertion(source)

    recs = adapter_report.recommendations
    inferred_adapter = recs[0].adapter_kind if recs else "none"

    overall_score = round(
        0.45 * determinism_score
        + (20.0 if zero_network_ok else 0.0)
        + (20.0 if has_entrypoint else 0.0)
        + (15.0 if has_oracle else 0.0),
        2,
    )

    return HarnessQualityEntry(
        file_path=file_path,
        language=audit_report.language,
        determinism_score=determinism_score,
        zero_network_ok=zero_network_ok,
        has_fuzz_entrypoint=has_entrypoint,
        has_oracle_assertion=has_oracle,
        inferred_adapter=inferred_adapter,
        overall_score=overall_score,
        grade=_letter_grade(overall_score),
    )


def score_harness_directory(
    root_dir: Path, *, max_files: int = 100,
) -> HarnessSuiteScoreReport:
    """Walk *root_dir* and score all supported harness source files.

    Skips version-control and build directories. Caps individual file
    reads at 64 KiB. Returns entries sorted by descending overall_score.
    """
    entries: list[HarnessQualityEntry] = []

    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = [
            d for d in dirnames if d not in _SKIP_DIRS
        ]
        for fname in sorted(filenames):
            if len(entries) >= max_files:
                break
            suffix = Path(fname).suffix.lower()
            if suffix not in _SUPPORTED_EXTENSIONS:
                continue
            full_path = Path(dirpath) / fname
            try:
                raw = full_path.read_bytes()[:_MAX_FILE_BYTES]
            except OSError:
                continue
            source = raw.decode("utf-8", errors="replace")
            entry = score_harness_source(source, file_path=str(full_path))
            entries.append(entry)

    entries.sort(key=lambda e: (-e.overall_score, e.file_path))

    count = len(entries)
    mean_score = (
        sum(e.overall_score for e in entries) / count if count else 0.0
    )
    passing_count = sum(
        1 for e in entries if e.overall_score >= 70.0 and e.zero_network_ok
    )

    return HarnessSuiteScoreReport(
        root_dir=str(root_dir),
        harnesses_scored=count,
        mean_score=round(mean_score, 2),
        passing_count=passing_count,
        entries=tuple(entries),
    )