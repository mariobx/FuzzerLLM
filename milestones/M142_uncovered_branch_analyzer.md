# M142: Uncovered Branch & Line Coverage Analyzer (PromeFuzz CCS '25)

## Goal
Create `src/fuzzer_llm/verification/uncovered_lines.py` — executes a Python harness over its existing seeds inside zero-network `bwrap` using stdlib `sys.settrace` (zero extra deps!) to compute exact **covered vs uncovered source lines** in `/src`, and formats concise `format_gap_prompt_block()` guidance for evolutionary harness mutation.

## Exact File to Create
`src/fuzzer_llm/verification/uncovered_lines.py`

## Exact Public API
```python
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from fuzzer_llm.verification.sandbox import SandboxPolicy


@dataclass(frozen=True)
class FileCoverageGap:
    rel_path: str
    covered_lines: list[int] = field(default_factory=list)
    uncovered_lines: list[int] = field(default_factory=list)
    line_coverage_pct: float = 0.0
    uncovered_snippets: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class CoverageGapReport:
    bundle_dir: str
    sandbox_tier: str
    files: list[FileCoverageGap] = field(default_factory=list)
    overall_pct: float = 0.0
    error: str = ""


def compute_python_executable_lines(source_code: str) -> list[int]:
    """Return sorted executable statement line numbers via AST (no execution)."""


def collect_python_coverage_gaps(
    bundle_dir: Path,
    src_dir: Path,
    *,
    python_bin: str | None = None,
    max_seeds: int = 32,
    timeout_seconds: int = 10,
    policy: SandboxPolicy | None = None,
) -> CoverageGapReport:
    """Trace TestOneInput across seeds strictly inside bwrap using stdlib sys.settrace."""


def format_gap_prompt_block(report: CoverageGapReport, *, max_chars: int = 1200) -> str:
    """Render concise uncovered-line guidance for LLM harness mutation."""
```
- Uses `build_bwrap_cmd` + `build_scrubbed_env` with `src_dir` mounted RO at `/src` and venv prefix mounted RO.
- Never runs without `bwrap` (returns `CoverageGapReport(error="bwrap unavailable")` cleanly if missing).
- Extracts up to 8 short uncovered line snippets per file (`L42: if ...`) so prompts stay compact.
- **Strict Ruff `E,F,I,UP,B,SIM`.**
