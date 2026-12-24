# M143: G2FUZZ-Inspired Python Seed Generator Synthesis (USENIX Security '25)

## Goal
Create `src/fuzzer_llm/verification/seed_synth.py` — implements the **G2FUZZ** pattern: instead of asking an LLM to hallucinate raw binary seed bytes, validate an LLM-generated pure-stdlib Python script (`generate_seeds(out_dir)`), execute it **strictly inside zero-network `bwrap`**, and collect bounded, deduplicated seed files into `bundle_dir/seeds/`.

## Exact File to Create
`src/fuzzer_llm/verification/seed_synth.py`

## Exact Public API
```python
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from fuzzer_llm.verification.sandbox import SandboxPolicy


@dataclass(frozen=True)
class SeedSynthResult:
    ok: bool
    seeds_written: int
    seed_files: list[str] = field(default_factory=list)
    rejected_reasons: list[str] = field(default_factory=list)
    error: str = ""


def validate_seed_generator_ast(script_src: str) -> list[str]:
    """Static AST safety check: reject subprocess, os.system, socket, urllib, http, shutil.rmtree, eval, exec, __import__."""


def run_seed_generator_in_bwrap(
    script_src: str,
    out_dir: Path,
    *,
    max_seeds: int = 32,
    max_seed_bytes: int = 16384,
    timeout_seconds: int = 10,
    policy: SandboxPolicy | None = None,
) -> SeedSynthResult:
    """Validate script AST, execute strictly inside zero-network bwrap, copy bounded unique seeds to out_dir."""
```
- Runs script with `/usr/bin/python3 -s` inside `bwrap` (writes to `/work/gen_seeds/` only, RO system binds, zero network, `--die-with-parent`, `--cap-drop ALL`, `--clearenv`).
- Deduplicates generated files by SHA-256 hash; caps total files at `max_seeds` and skips empty or `> max_seed_bytes` files.
- **Strict Ruff `E,F,I,UP,B,SIM`.**
