"""Wave K M569: Offline Differential and Property-Based Golden Corpus Invariant Replay Runner."""

from __future__ import annotations

import hashlib
import math
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class FailureWitness:
    """Captures a single invariant violation found during replay."""

    seed_id: str
    seed_sha256: str
    invariant: str  # "round_trip", "idempotence", "monotonicity", "determinism"
    expected_summary: str
    actual_summary: str
    exception_type: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "seed_id": self.seed_id,
            "seed_sha256": self.seed_sha256,
            "invariant": self.invariant,
            "expected_summary": self.expected_summary,
            "actual_summary": self.actual_summary,
            "exception_type": self.exception_type,
        }


@dataclass
class InvariantReplayReport:
    """Aggregate results of an invariant replay session."""

    seeds_tested: int = 0
    checks_run: int = 0
    passed: int = 0
    failed: int = 0
    witnesses: list[FailureWitness] = field(default_factory=list)
    ok: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "seeds_tested": self.seeds_tested,
            "checks_run": self.checks_run,
            "passed": self.passed,
            "failed": self.failed,
            "ok": self.ok,
            "witnesses": [w.to_dict() for w in self.witnesses],
        }

    def to_markdown(self) -> str:
        lines = [
            "# Invariant Replay Report",
            "",
            f"- Seeds tested: {self.seeds_tested}",
            f"- Checks run: {self.checks_run}",
            f"- Passed: {self.passed}",
            f"- Failed: {self.failed}",
            f"- OK: {self.ok}",
            "",
        ]
        if self.witnesses:
            lines.append("## Failure Witnesses")
            lines.append("")
            for w in self.witnesses:
                lines.append(f"### {w.invariant}: seed `{w.seed_id}`")
                lines.append(f"- SHA-256: `{w.seed_sha256}`")
                lines.append(f"- Expected: {w.expected_summary}")
                lines.append(f"- Actual: {w.actual_summary}")
                if w.exception_type:
                    lines.append(f"- Exception: `{w.exception_type}`")
                lines.append("")
        return "\n".join(lines)


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_corpus_entries(
    corpus: Path | list[bytes] | dict[str, bytes],
    *,
    max_seeds: int = 500,
    max_seed_bytes: int = 65536,
) -> list[tuple[str, bytes]]:
    """Load seed entries from various corpus sources with safety limits."""
    entries: list[tuple[str, bytes]] = []

    if isinstance(corpus, Path):
        for p in sorted(corpus.iterdir()):
            if len(entries) >= max_seeds:
                break
            try:
                data = p.read_bytes()
            except OSError:
                continue
            if len(data) > max_seed_bytes:
                data = data[:max_seed_bytes]
            entries.append((p.stem, data))
    elif isinstance(corpus, dict):
        for key in sorted(corpus.keys()):
            if len(entries) >= max_seeds:
                break
            data = corpus[key]
            if not isinstance(data, bytes):
                continue
            if len(data) > max_seed_bytes:
                data = data[:max_seed_bytes]
            entries.append((key, data))
    elif isinstance(corpus, list):
        for idx, data in enumerate(corpus):
            if len(entries) >= max_seeds:
                break
            if not isinstance(data, bytes):
                continue
            if len(data) > max_seed_bytes:
                data = data[:max_seed_bytes]
            entries.append((f"seed_{idx}", data))

    return entries


def _safe_repr(value: Any, max_len: int = 120) -> str:
    try:
        r = repr(value)
    except Exception:
        r = "<unrepresentable>"
    if len(r) > max_len:
        r = r[:max_len] + "..."
    return r


def run_invariant_replay(
    corpus: Path | list[bytes] | dict[str, bytes],
    *,
    round_trip: tuple[Callable[[bytes], Any], Callable[[Any], bytes]] | None = None,
    idempotent: Callable[[bytes], bytes] | None = None,
    monotonic_metric: Callable[[bytes], float] | None = None,
    deterministic_fn: Callable[[bytes], Any] | None = None,
) -> InvariantReplayReport:
    """Run all specified invariant checks over the corpus seeds."""
    entries = load_corpus_entries(corpus)
    report = InvariantReplayReport(seeds_tested=len(entries))

    # --- Round-trip check ---
    if round_trip is not None:
        encode_fn, decode_fn = round_trip
        for seed_id, seed_data in entries:
            sha = _sha256_hex(seed_data)
            report.checks_run += 1
            try:
                encoded = encode_fn(seed_data)
                decoded = decode_fn(encoded)
                if decoded == seed_data:
                    report.passed += 1
                else:
                    report.failed += 1
                    report.witnesses.append(
                        FailureWitness(
                            seed_id=seed_id,
                            seed_sha256=sha,
                            invariant="round_trip",
                            expected_summary=_safe_repr(seed_data),
                            actual_summary=_safe_repr(decoded),
                        )
                    )
            except Exception as exc:
                report.failed += 1
                report.witnesses.append(
                    FailureWitness(
                        seed_id=seed_id,
                        seed_sha256=sha,
                        invariant="round_trip",
                        expected_summary="decode(encode(seed)) == seed",
                        actual_summary=f"{type(exc).__name__}: {exc}",
                        exception_type=type(exc).__name__,
                    )
                )

    # --- Idempotence check ---
    if idempotent is not None:
        for seed_id, seed_data in entries:
            sha = _sha256_hex(seed_data)
            report.checks_run += 1
            try:
                first = idempotent(seed_data)
                second = idempotent(first)
                if second == first:
                    report.passed += 1
                else:
                    report.failed += 1
                    report.witnesses.append(
                        FailureWitness(
                            seed_id=seed_id,
                            seed_sha256=sha,
                            invariant="idempotence",
                            expected_summary=_safe_repr(first),
                            actual_summary=_safe_repr(second),
                        )
                    )
            except Exception as exc:
                report.failed += 1
                report.witnesses.append(
                    FailureWitness(
                        seed_id=seed_id,
                        seed_sha256=sha,
                        invariant="idempotence",
                        expected_summary="fn(fn(seed)) == fn(seed)",
                        actual_summary=f"{type(exc).__name__}: {exc}",
                        exception_type=type(exc).__name__,
                    )
                )

    # --- Monotonicity check ---
    if monotonic_metric is not None:
        sorted_entries = sorted(entries, key=lambda e: len(e[1]))
        prev_value: float | None = None
        for seed_id, seed_data in sorted_entries:
            sha = _sha256_hex(seed_data)
            report.checks_run += 1
            try:
                val = monotonic_metric(seed_data)
                if isinstance(val, float) and math.isnan(val):
                    report.failed += 1
                    report.witnesses.append(
                        FailureWitness(
                            seed_id=seed_id,
                            seed_sha256=sha,
                            invariant="monotonicity",
                            expected_summary="non-NaN metric value",
                            actual_summary="NaN",
                        )
                    )
                    prev_value = None  # reset after NaN
                    continue
                if prev_value is not None and val < prev_value:
                    report.failed += 1
                    report.witnesses.append(
                        FailureWitness(
                            seed_id=seed_id,
                            seed_sha256=sha,
                            invariant="monotonicity",
                            expected_summary=f">= {prev_value}",
                            actual_summary=str(val),
                        )
                    )
                else:
                    report.passed += 1
                prev_value = val
            except Exception as exc:
                report.failed += 1
                report.witnesses.append(
                    FailureWitness(
                        seed_id=seed_id,
                        seed_sha256=sha,
                        invariant="monotonicity",
                        expected_summary="non-decreasing metric",
                        actual_summary=f"{type(exc).__name__}: {exc}",
                        exception_type=type(exc).__name__,
                    )
                )
                prev_value = None

    # --- Determinism check ---
    if deterministic_fn is not None:
        for seed_id, seed_data in entries:
            sha = _sha256_hex(seed_data)
            report.checks_run += 1
            try:
                r1 = deterministic_fn(seed_data)
                r2 = deterministic_fn(seed_data)
                if r1 == r2:
                    report.passed += 1
                else:
                    report.failed += 1
                    report.witnesses.append(
                        FailureWitness(
                            seed_id=seed_id,
                            seed_sha256=sha,
                            invariant="determinism",
                            expected_summary=_safe_repr(r1),
                            actual_summary=_safe_repr(r2),
                        )
                    )
            except Exception as exc:
                report.failed += 1
                report.witnesses.append(
                    FailureWitness(
                        seed_id=seed_id,
                        seed_sha256=sha,
                        invariant="determinism",
                        expected_summary="fn(seed) == fn(seed)",
                        actual_summary=f"{type(exc).__name__}: {exc}",
                        exception_type=type(exc).__name__,
                    )
                )

    report.ok = report.failed == 0
    return report