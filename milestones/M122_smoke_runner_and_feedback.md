# M122: Sandboxed Smoke-Fuzz Runner & Output Parser

## Goal
Create `src/fuzzer_llm/verification/smoke_runner.py` — executes a generated fuzz harness for a short bounded smoke budget strictly inside a `SandboxTier` from `M121`, applies POSIX `rlimit` caps + wall-clock timeout, and parses structured runtime results (`SmokeResult`).

## Hard Constraints
- Imports `SandboxInfo`, `SandboxPolicy`, `SandboxUnavailableError`, `build_bwrap_cmd`, `build_container_cmd`, `build_scrubbed_env`, `select_sandbox` from `fuzzer_llm.verification.sandbox`.
- **Never** executes a harness directly on host unless `sandbox.tier == "rlimit-unsandboxed"` AND `policy.allow_unsandboxed is True` (double-guard!).
- Uses `subprocess.run(..., stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=...)` with `preexec_fn` applying `RLIMIT_CPU`, `RLIMIT_AS`, `RLIMIT_NPROC`, `RLIMIT_FSIZE`, `RLIMIT_CORE=0` on POSIX (only in single-process `run`, wrapped safely in `ValueError`/`OSError` suppress per limit).
- Passes Python `-I` only when safe (note: `-I` drops `PYTHONPATH` — instead pass `-s -E` plus explicit `PYTHONPATH` pointing ONLY to the read-only mounted target source dir and sandboxed venv site-packages if provided!).
- Zero hardcoded user paths or personal host names.
- Must pass `.venv/bin/ruff check` (rules `E,F,I,UP,B,SIM`).

## Exact File to Create
`src/fuzzer_llm/verification/smoke_runner.py`

## Exact Public API

```python
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from fuzzer_llm.verification.sandbox import SandboxPolicy

SmokeStatus = Literal[
    "passed_with_cov",
    "passed_blind",
    "compile_error",
    "dict_error",
    "runtime_error",
    "oracle_failure",
    "timeout",
    "oom",
    "crash_candidate",
    "sandbox_unavailable",
    "unsupported_language",
]


@dataclass
class SmokeResult:
    status: SmokeStatus
    language: str
    bundle_dir: str
    sandbox_tier: str
    exit_code: int | None = None
    duration_seconds: float = 0.0
    execs: int = 0
    exec_per_sec: float = 0.0
    cov_edges: int = 0
    features: int = 0
    new_units: int = 0
    slowest_unit_sec: float = 0.0
    peak_rss_mb: int = 0
    blind_warning: bool = False
    error_kind: str = ""
    error_summary: str = ""
    crash_artifact: str = ""
    stdout_tail: str = ""
    stderr_tail: str = ""
    diagnostics: list[str] = field(default_factory=list)
```

### Functions to Implement
1. `parse_libfuzzer_output(output: str) -> dict[str, int | float | bool | str]`
   - Extracts using simple non-backtracking regexes:
     - `execs` from `stat::number_of_executed_units:\s*(\d+)` or `Done (\d+) runs`
     - `exec_per_sec` from `stat::average_exec_per_sec:\s*(\d+)` or `exec/s:\s*(\d+)`
     - `new_units` from `stat::new_units_added:\s*(\d+)`
     - `slowest_unit_sec` from `stat::slowest_unit_time_sec:\s*(\d+(?:\.\d+)?)`
     - `peak_rss_mb` from `stat::peak_rss_mb:\s*(\d+)`
     - `cov_edges` (max seen) from `\bcov:\s*(\d+)`
     - `features` (max seen) from `\bft:\s*(\d+)`
     - `blind_warning`: `"no interesting inputs were found so far"` in output.lower()
     - `crash_artifact`: path from `Test unit written to (\S+)`
2. `classify_python_smoke_result(exit_code: int | None, combined_output: str, *, timed_out: bool = False) -> tuple[SmokeStatus, str, str]`
   - Priority order:
     1. `ParseDictionaryFile: error` -> `("dict_error", "ParseDictionaryFile", <matching line>)`
     2. `timed_out` or `libFuzzer: timeout` or `ALARM: working on the last Unit` -> `("timeout", "timeout", <line or "wall/unit timeout">)`
     3. `out-of-memory` / `MemoryError` -> `("oom", "oom", <line>)`
     4. `SyntaxError` / `IndentationError` -> `("compile_error", "SyntaxError", <line>)`
     5. `NameError` / `ImportError` / `ModuleNotFoundError` / `AttributeError` / `TypeError` (in harness setup or `TestOneInput` frame) -> `("runtime_error", <exc_name>, <matching line>)`
     6. `AssertionError` -> `("oracle_failure", "AssertionError", <matching line>)`
     7. `exit_code not in (0, None)` and `Uncaught Python exception` -> `("crash_candidate", "exception", <matching line>)`
     8. `exit_code not in (0, None)` -> `("runtime_error", f"exit_{exit_code}", <last non-empty line>)`
     9. `no interesting inputs were found so far` and `new_units == 0` -> `("passed_blind", "", "zero coverage growth (check instrument_imports order)")`
     10. Else -> `("passed_with_cov", "", "")`
3. `run_smoke_verification(bundle_dir: Path, *, language: str = "python", src_dir: Path | None = None, python_bin: str | None = None, seconds: int = 5, max_len: int = 4096, sandbox_mode: str = "auto", policy: SandboxPolicy | None = None, use_dict: bool = True, max_tail_chars: int = 4000) -> SmokeResult`
   - Calls `select_sandbox(sandbox_mode, allow_unsandboxed=policy.allow_unsandboxed)` — catches `SandboxUnavailableError` and returns `SmokeResult(status="sandbox_unavailable", ..., error_summary=str(exc), diagnostics=[exc.install_guide])`.
   - For `language == "python"`:
     - Validates `bundle_dir / "atheris_harness.py"` exists (else `compile_error`).
     - Copies `seeds/*` (if any) and `fuzz.dict` (if `use_dict` and present) into a `tempfile.TemporaryDirectory(prefix="fuzzerllm-smoke-")`.
     - Builds command to execute the harness inside `bwrap` / container / `rlimit-unsandboxed` with `-max_total_time={seconds}`, `-timeout={max(2, min(seconds, 5))}`, `-max_len={max_len}`, `-artifact_prefix=/work/`, `-print_final_stats=1`, and `-dict=/work/fuzz.dict` if present.
     - Mounts `src_dir` (read-only) at `/src` if provided, and passes `PYTHONPATH=/src` (+ read-only `site-packages` of `python_bin` if running inside `bwrap` from a virtualenv outside `/usr`!).
     - Captures stdout/stderr tails (bounded to `max_tail_chars`), parses libFuzzer metrics, classifies status, cleans temp dir automatically.
   - For non-Python languages currently lacking built binaries: performs syntax/dict presence check cleanly and returns `SmokeResult(status="unsupported_language", ..., diagnostics=[...])` without crashing.

## Verification Gate (Host)
- `.venv/bin/ruff check src/fuzzer_llm/verification/smoke_runner.py`
- Unit check for `parse_libfuzzer_output` and `classify_python_smoke_result` covering every status branch.
