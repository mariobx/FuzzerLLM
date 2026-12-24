# M141: Crash Minimizer, Deduper & Context-Based Validator (`FalseCrashReducer`)

## Goal
Create `src/fuzzer_llm/verification/crash_validator.py` — inspired by **OSS-Fuzz-Gen's `FalseCrashReducer`**, classifies, deduplicates, scores real-bug confidence, and optionally minimizes crash artifacts strictly inside `bwrap` (`-minimize_crash=1`).

## Exact File to Create
`src/fuzzer_llm/verification/crash_validator.py`

## Exact Public API
```python
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from fuzzer_llm.verification.sandbox import SandboxPolicy
from fuzzer_llm.verification.smoke_runner import SmokeResult

ConfidenceLevel = Literal["high", "medium", "low"]


@dataclass(frozen=True)
class CrashValidation:
    bundle_dir: str
    signature_hash: str
    error_kind: str
    top_frame_location: str
    origin: Literal["target", "harness", "unknown"]
    confidence: ConfidenceLevel
    is_likely_false_positive: bool
    reasons: list[str] = field(default_factory=list)
    minimized_artifact: str = ""
    minimized_size_bytes: int = 0


def parse_top_frame(stdout_tail: str, stderr_tail: str) -> tuple[str, str]:
    """Return (top_frame_location, origin) where origin is 'target' (/src/), 'harness' (/work/), or 'unknown'."""


def compute_crash_signature(error_kind: str, top_frame: str) -> str:
    """Return stable 12-char SHA-256 hex signature for crash deduplication."""


def validate_crash_result(
    result: SmokeResult,
    *,
    has_public_callers: bool = False,
) -> CrashValidation:
    """Score real-bug confidence and flag harness/false-positive crashes."""


def deduplicate_validations(items: list[CrashValidation]) -> list[CrashValidation]:
    """Keep the highest-confidence CrashValidation per signature_hash."""


def minimize_crash_in_bwrap(
    bundle_dir: Path,
    crash_bytes: bytes,
    *,
    language: str,
    src_dir: Path,
    python_bin: str | None = None,
    max_total_time: int = 10,
    policy: SandboxPolicy | None = None,
) -> tuple[bytes | None, Path | None]:
    """Shrink crash_bytes via libFuzzer/Atheris -minimize_crash=1 strictly inside bwrap.

    Returns (minimized_bytes, saved_path) or (None, None) on failure/unavailable bwrap.
    """
```
- **Target frame rule:** prefer first frame pointing inside `/src/` (real target code!) over `/work/` (harness wrapper!).
- **Confidence scoring:**
  - `AddressSanitizer` / `LeakSanitizer` / `UBSan` / `deadly_signal` in `/src/` → `high` (`is_likely_false_positive=False`)
  - Python `IndexError`/`KeyError`/`ZeroDivisionError`/`RecursionError`/`OverflowError` in `/src/` → `high` (or `medium` if `has_public_callers=False` and `execs <= 2`)
  - `AssertionError` originating in `/work/atheris_harness.py` or `/work/fuzz_target.c` → `low` (`is_likely_false_positive=True`, reason: harness assertion)
  - Custom `*Error` at `execs <= 5` → `low` (`is_likely_false_positive=True`, reason: likely missed domain exception)
  - Always check `bwrap` exists before executing minimization; strictly reuse `build_bwrap_cmd` + `build_scrubbed_env`.
- **Strict Ruff `E,F,I,UP,B,SIM`.**
