"""Reproducible, zero-network sandboxed micro-benchmark suite for fuzzing comparison.

This module provides a standardized, reproducible developer-QA fuzzing
micro-benchmark suite that measures baseline fuzzing versus FuzzerLLM-boosted
fuzzing (using ``branch_solver`` + ``range_violation`` + ``structured_mutator_bank``
seeds/mutators) inside zero-network ``bwrap`` sandboxes.

The static inspection APIs (``list_benchmarks`` and ``plan_benchmark_suite``)
never compile or run binaries.  Execution APIs require explicit opt-in via
``dangerously_execute_created_code=True``.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from fuzzer_llm.export.structured_mutator_bank import (
    emit_c_custom_mutator,
    list_supported_formats,
)
from fuzzer_llm.ingestion.range_violation import analyze_project_range_violations
from fuzzer_llm.verification.branch_solver import (
    solve_file_for_seeds,
)

SUITE_VERSION = "arena-bench-v1.0.0"

# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass
class BenchmarkSpec:
    """Specification for a single synthetic QA fuzzing benchmark."""

    id: str
    name: str
    category: str
    description: str
    c_source: str
    mutator_format: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of this benchmark."""
        return {
            "id": self.id,
            "name": self.name,
            "category": self.category,
            "description": self.description,
            "mutator_format": self.mutator_format,
            "c_source_sha256": hashlib.sha256(self.c_source.encode("utf-8")).hexdigest(),
            "c_source_length": len(self.c_source),
        }


@dataclass
class BenchmarkTrialResult:
    """Result of a single benchmark trial (baseline or fuzzerllm)."""

    benchmark_id: str
    mode: Literal["baseline", "fuzzerllm"]
    bug_found: bool
    elapsed_secs: float
    execs_done: int
    max_cov_edges: int
    seeds_seeded: int
    exit_code: int
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of this trial result."""
        return {
            "benchmark_id": self.benchmark_id,
            "mode": self.mode,
            "bug_found": self.bug_found,
            "elapsed_secs": round(self.elapsed_secs, 4),
            "execs_done": self.execs_done,
            "max_cov_edges": self.max_cov_edges,
            "seeds_seeded": self.seeds_seeded,
            "exit_code": self.exit_code,
            "error": self.error,
        }


@dataclass
class BenchmarkScoreboard:
    """Aggregated results across a full benchmark suite run."""

    suite_version: str
    duration_per_trial_secs: int
    trials: list[BenchmarkTrialResult] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of this scoreboard."""
        return {
            "suite_version": self.suite_version,
            "duration_per_trial_secs": self.duration_per_trial_secs,
            "trials": [trial.to_dict() for trial in self.trials],
            "summary": self.summary,
        }

    def to_markdown(self) -> str:
        """Render a clean Markdown comparison table of the scoreboard."""
        lines: list[str] = [
            f"# Benchmark Scoreboard — {self.suite_version}",
            "",
            f"- Duration per trial: `{self.duration_per_trial_secs}s`",
            f"- Total benchmarks: `{self.summary.get('total_benchmarks', 0)}`",
            f"- Baseline bugs found: `{self.summary.get('baseline_found', 0)}`",
            f"- FuzzerLLM bugs found: `{self.summary.get('fuzzerllm_found', 0)}`",
            "",
            "| Benchmark | Mode | Bug Found | Execs | Coverage | Seeds | Exit | Error |",
            "| --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
        for trial in self.trials:
            lines.append(
                "| {benchmark_id} | {mode} | {bug_found} | {execs_done} | "
                "{max_cov_edges} | {seeds_seeded} | {exit_code} | {error} |".format(
                    benchmark_id=trial.benchmark_id,
                    mode=trial.mode,
                    bug_found=str(trial.bug_found),
                    execs_done=trial.execs_done,
                    max_cov_edges=trial.max_cov_edges,
                    seeds_seeded=trial.seeds_seeded,
                    exit_code=trial.exit_code,
                    error=trial.error or "",
                )
            )
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Built-in synthetic QA benchmarks
# ---------------------------------------------------------------------------

_MAGIC_HEADER_C = r"""#include <stdint.h>
#include <string.h>

/* magic_header: requires size >= 12, magic "BENCH26!", then Data[8]=='X' && Data[9]=='Y'. */
int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    if (Size >= 12) {
        if (memcmp(Data, "BENCH26!", 8) == 0) {
            if (Data[8] == 'X' && Data[9] == 'Y') {
                __builtin_trap();
            }
        }
    }
    return 0;
}
"""

_CRC32_TLV_C = r"""#include <stdint.h>
#include <string.h>

/* crc32_ieee: standard 4-byte big-endian IEEE 802.3 CRC32 over data[0..len). */
static uint32_t crc32_ieee(const uint8_t *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (int b = 0; b < 8; b++) {
            uint32_t mask = -(crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

/* crc32_tlv: 4-byte magic "TLV1", 2-byte big-endian length plen>=2,
   trailing IEEE 802.3 CRC32 over Data[0 .. 6 + plen), payload[0]=='O' && payload[1]=='K'. */
int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    if (Size < 12) return 0;
    if (memcmp(Data, "TLV1", 4) != 0) return 0;
    uint16_t plen = (uint16_t)((Data[4] << 8) | Data[5]);
    if (plen < 2) return 0;
    size_t need = 6 + (size_t)plen + 4;
    if (Size < need) return 0;
    uint32_t crc = crc32_ieee(Data, 6 + (size_t)plen);
    uint32_t want = (uint32_t)((Data[6 + plen] << 24) | (Data[7 + plen] << 16) |
                               (Data[8 + plen] << 8) | Data[9 + plen]);
    if (crc != want) return 0;
    const uint8_t *payload = Data + 6;
    if (payload[0] == 'O' && payload[1] == 'K') {
        __builtin_trap();
    }
    return 0;
}
"""

_STACK_OVERFLOW_C = r"""#include <stdint.h>
#include <string.h>

/* stack_overflow: requires size >= 8, magic "OVFL", copies Data[4..] into 8-byte stack buffer. */
int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    if (Size < 8) return 0;
    if (memcmp(Data, "OVFL", 4) != 0) return 0;
    char buf[8];
    size_t n = Size - 4;
    if (n > 64) n = 64;
    memcpy(buf, Data + 4, n);
    volatile char sink = buf[0];
    (void)sink;
    return 0;
}
"""

_INTEGER_OVERFLOW_C = r"""#include <stdint.h>
#include <string.h>

/* integer_overflow: requires size >= 8, reads two uint16 a,b, checks a+b==0x1337 and Data[4]==0xFF. */
int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    if (Size < 8) return 0;
    uint16_t a = (uint16_t)((Data[0] << 8) | Data[1]);
    uint16_t b = (uint16_t)((Data[2] << 8) | Data[3]);
    if (Data[4] == 0xFF) {
        if ((uint32_t)a + (uint32_t)b == 0x1337u) {
            __builtin_trap();
        }
    }
    return 0;
}
"""

_STATEFUL_PROTOCOL_C = r"""#include <stdint.h>
#include <stddef.h>

/* stateful_protocol: 4-step command sequence 0x01 open -> 0x02 auth ->
   0x03 write -> 0x04 close-twice triggering a synthetic double-close assert. */
int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    int state = 0;
    int closed = 0;
    for (size_t i = 0; i < Size; i++) {
        uint8_t cmd = Data[i];
        if (cmd == 0x01) {
            state = 1;
        } else if (cmd == 0x02) {
            if (state != 1) return 0;
            state = 2;
        } else if (cmd == 0x03) {
            if (state != 2) return 0;
            state = 3;
        } else if (cmd == 0x04) {
            if (state != 3) return 0;
            if (closed) {
                __builtin_trap();
            }
            closed = 1;
            state = 0;
        }
    }
    return 0;
}
"""

BUILTIN_BENCHMARKS: list[BenchmarkSpec] = [
    BenchmarkSpec(
        id="magic_header",
        name="Magic Header QA Trigger",
        category="magic_header",
        description=(
            "Requires size >= 12, magic 'BENCH26!', then Data[8]=='X' && Data[9]=='Y' "
            "before trapping."
        ),
        c_source=_MAGIC_HEADER_C,
        mutator_format=None,
    ),
    BenchmarkSpec(
        id="crc32_tlv",
        name="CRC32 TLV QA Trigger",
        category="crc32_tlv",
        description=(
            "Requires 4-byte magic 'TLV1', big-endian length plen>=2, valid trailing "
            "IEEE 802.3 CRC32, and payload[0]=='O' && payload[1]=='K' before trapping."
        ),
        c_source=_CRC32_TLV_C,
        mutator_format="tlv_binary",
    ),
    BenchmarkSpec(
        id="stack_overflow",
        name="Stack Overflow Bounds Trigger",
        category="stack_overflow",
        description=(
            "Requires size >= 8 and magic 'OVFL'; copies trailing bytes into a fixed "
            "8-byte stack buffer, triggering ASan overflow."
        ),
        c_source=_STACK_OVERFLOW_C,
        mutator_format=None,
    ),
    BenchmarkSpec(
        id="integer_overflow",
        name="Integer Overflow QA Trigger",
        category="integer_overflow",
        description=(
            "Requires size >= 8; reads two uint16 a,b, checks a+b==0x1337 and Data[4]==0xFF "
            "before trapping."
        ),
        c_source=_INTEGER_OVERFLOW_C,
        mutator_format=None,
    ),
    BenchmarkSpec(
        id="stateful_protocol",
        name="Stateful Protocol Double-Close Trigger",
        category="stateful_protocol",
        description=(
            "Parses a 4-step command sequence (open -> auth -> write -> close-twice) "
            "triggering a synthetic double-close assertion."
        ),
        c_source=_STATEFUL_PROTOCOL_C,
        mutator_format=None,
    ),
]


def list_benchmarks() -> list[BenchmarkSpec]:
    """Return the list of built-in benchmark specs (static, zero execution)."""
    return list(BUILTIN_BENCHMARKS)


def _resolve_benchmark(benchmark_id: str) -> BenchmarkSpec:
    for spec in BUILTIN_BENCHMARKS:
        if spec.id == benchmark_id:
            return spec
    raise KeyError(f"Unknown benchmark id: {benchmark_id!r}")


def plan_benchmark_suite(
    *,
    benchmark_ids: list[str] | None = None,
    duration_secs: int = 5,
) -> dict[str, Any]:
    """Plan a benchmark suite without executing anything (static, zero execution)."""
    if duration_secs <= 0:
        raise ValueError("duration_secs must be a positive integer")

    ids: list[str]
    if benchmark_ids is None:
        ids = [spec.id for spec in BUILTIN_BENCHMARKS]
    else:
        ids = list(benchmark_ids)

    specs: list[BenchmarkSpec] = []
    for benchmark_id in ids:
        specs.append(_resolve_benchmark(benchmark_id))

    trials: list[dict[str, Any]] = []
    for spec in specs:
        for mode in ("baseline", "fuzzerllm"):
            trials.append(
                {
                    "benchmark_id": spec.id,
                    "name": spec.name,
                    "category": spec.category,
                    "mode": mode,
                    "duration_secs": duration_secs,
                    "mutator_format": spec.mutator_format,
                }
            )

    return {
        "suite_version": SUITE_VERSION,
        "duration_secs": duration_secs,
        "benchmark_count": len(specs),
        "trial_count": len(trials),
        "benchmarks": [spec.to_dict() for spec in specs],
        "trials": trials,
    }


# ---------------------------------------------------------------------------
# Sandbox / execution helpers
# ---------------------------------------------------------------------------

_BWRAP_ZERO_NETWORK_ARGS: tuple[str, ...] = (
    "--unshare-all",
    "--unshare-net",
    "--die-with-parent",
    "--cap-drop",
    "ALL",
    "--clearenv",
    "--ro-bind",
    "/usr",
    "/usr",
    "--ro-bind-try",
    "/lib",
    "/lib",
    "--ro-bind-try",
    "/lib64",
    "/lib64",
    "--ro-bind-try",
    "/bin",
    "/bin",
    "--bind",
    "{work_dir}",
    "/work",
    "--ro-bind",
    "{bin_dir}",
    "/bin_dir",
    "--proc",
    "/proc",
    "--dev",
    "/dev",
    "--chdir",
    "/work",
)

_LIBFUZZER_CRASH_INDICATORS: tuple[str, ...] = (
    "ERROR: AddressSanitizer",
    "deadly signal",
    "SUMMARY:",
    "Test unit written to",
    "#0",
    "DONE",
    "INITED",
)


def _run_in_sandbox(
    binary: Path,
    work_dir: Path,
    duration_secs: int,
    env: dict[str, str],
) -> subprocess.CompletedProcess[str]:
    """Run ``binary`` inside a zero-network bwrap sandbox."""
    rendered = [
        arg.format(work_dir=work_dir, bin_dir=binary.parent.resolve())
        for arg in _BWRAP_ZERO_NETWORK_ARGS
    ]
    cmd = [
        "bwrap",
        *rendered,
        "--setenv",
        "ASAN_OPTIONS",
        "detect_leaks=0:abort_on_error=1",
        "--setenv",
        "LSAN_OPTIONS",
        "detect_leaks=0",
        f"/bin_dir/{binary.name}",
        "-artifact_prefix=/work/",
        f"-max_total_time={duration_secs}",
        "/work",
    ]
    full_env = dict(os.environ)
    full_env.update(env)
    try:
        return subprocess.run(
            cmd,
            cwd=str(work_dir),
            env=full_env,
            capture_output=True,
            text=True,
            check=False,
            timeout=max(duration_secs + 30, 60),
        )
    except subprocess.TimeoutExpired as exc:
        stderr = exc.stderr
        if stderr is None:
            stderr = ""
        elif isinstance(stderr, bytes):
            stderr = stderr.decode("utf-8", errors="replace")
        stdout = exc.stdout
        if stdout is None:
            stdout = ""
        elif isinstance(stdout, bytes):
            stdout = stdout.decode("utf-8", errors="replace")
        return subprocess.CompletedProcess(
            args=cmd,
            returncode=-1,
            stdout=stdout,
            stderr=f"{stderr}\nbenchmark trial timed out",
        )


def _parse_libfuzzer_output(
    stderr: str, exit_code: int, work_dir: Path | None = None
) -> tuple[bool, int, int]:
    """Parse libFuzzer stderr for crash indicator, execs, and coverage."""
    has_libfuzzer_indicator = any(
        indicator in stderr for indicator in _LIBFUZZER_CRASH_INDICATORS
    )
    has_crash_artifact = bool(
        work_dir is not None
        and work_dir.is_dir()
        and any(p.name.startswith("crash-") for p in work_dir.iterdir())
    )
    bug_found = bool(
        "ERROR: AddressSanitizer" in stderr
        or "deadly signal" in stderr
        or "SUMMARY:" in stderr
        or "Test unit written to" in stderr
        or has_crash_artifact
    )
    if not has_libfuzzer_indicator and exit_code not in (0, -1):
        bug_found = True

    execs_done = 0
    execs_matches = re.findall(r"#(\d+)", stderr)
    if execs_matches:
        execs_done = max(int(match) for match in execs_matches)
    stat_match = re.search(r"stat::number_of_executed_units: (\d+)", stderr)
    if stat_match:
        execs_done = max(execs_done, int(stat_match.group(1)))

    max_cov_edges = 0
    cov_matches = re.findall(r"cov:\s*(\d+)", stderr)
    if cov_matches:
        max_cov_edges = max(int(match) for match in cov_matches)

    return bug_found, execs_done, max_cov_edges


def _seed_corpus_for_fuzzerllm(
    spec: BenchmarkSpec, corpus_dir: Path, work_dir: Path
) -> int:
    """Seed a corpus directory using branch_solver + range_violation + mutator bank."""
    corpus_dir.mkdir(parents=True, exist_ok=True)
    seeds_seeded = 0

    source_path = work_dir / "target.c"
    if source_path.exists():
        try:
            report = solve_file_for_seeds(source_path, max_seeds=8)
            solved_seeds = report.seeds
        except Exception:
            solved_seeds = []
    else:
        solved_seeds = []

    try:
        profile = analyze_project_range_violations(work_dir, max_files=200, max_hints=100)
        priority_seeds = list(profile.priority_seeds)
    except Exception:
        priority_seeds = []

    all_payloads: list[bytes] = []
    for seed in solved_seeds:
        if seed.payload:
            all_payloads.append(seed.payload)
    for payload in priority_seeds:
        if payload:
            all_payloads.append(payload)

    if spec.mutator_format is not None and spec.mutator_format in list_supported_formats():
        try:
            artifact = emit_c_custom_mutator(spec.mutator_format)
            mutator_path = work_dir / (artifact.filename or "custom_mutator.c")
            mutator_path.write_text(artifact.code, encoding="utf-8")
        except Exception:
            pass

    for index, payload in enumerate(all_payloads):
        if not payload:
            continue
        out_path = corpus_dir / f"seed_{index:04d}.bin"
        try:
            out_path.write_bytes(payload)
            seeds_seeded += 1
        except Exception:
            continue

    return seeds_seeded


def _run_trial(
    spec: BenchmarkSpec,
    mode: Literal["baseline", "fuzzerllm"],
    duration_secs: int,
    work_dir: Path,
) -> BenchmarkTrialResult:
    """Run a single baseline or fuzzerllm trial and capture the result."""
    binary = work_dir / "target"
    if mode == "fuzzerllm":
        corpus_dir = work_dir / "fuzzerllm_corpus"
    else:
        corpus_dir = work_dir / "baseline_corpus"
    corpus_dir.mkdir(parents=True, exist_ok=True)

    seeds_seeded = 0
    if mode == "fuzzerllm":
        seeds_seeded = _seed_corpus_for_fuzzerllm(spec, corpus_dir, work_dir)

    start = time.perf_counter()
    env = {
        "ASAN_OPTIONS": "detect_leaks=0:abort_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=0",
    }
    completed = _run_in_sandbox(binary, corpus_dir, duration_secs, env)
    elapsed = time.perf_counter() - start

    bug_found, execs_done, max_cov_edges = _parse_libfuzzer_output(
        completed.stderr, completed.returncode, work_dir=corpus_dir
    )

    error: str | None = None
    if "bwrap:" in completed.stderr or (
        completed.returncode != 0
        and not bug_found
        and not any(
            indicator in completed.stderr
            for indicator in _LIBFUZZER_CRASH_INDICATORS
        )
    ):
        error = completed.stderr.strip()[:300]

    return BenchmarkTrialResult(
        benchmark_id=spec.id,
        mode=mode,
        bug_found=bug_found,
        elapsed_secs=elapsed,
        execs_done=execs_done,
        max_cov_edges=max_cov_edges,
        seeds_seeded=seeds_seeded,
        exit_code=completed.returncode,
        error=error,
    )


def run_benchmark_suite(
    *,
    benchmark_ids: list[str] | None = None,
    duration_secs: int = 5,
    work_dir: Path | None = None,
    dangerously_execute_created_code: bool = False,
) -> BenchmarkScoreboard:
    """Run the full benchmark suite and return a scoreboard.

    Raises ``PermissionError`` unless ``dangerously_execute_created_code`` is ``True``.
    """
    if not dangerously_execute_created_code:
        raise PermissionError(
            "Benchmark execution requires dangerously_execute_created_code=True"
        )

    if duration_secs <= 0:
        raise ValueError("duration_secs must be a positive integer")

    if shutil.which("clang") is None:
        raise RuntimeError("clang is required but was not found on PATH")
    if shutil.which("bwrap") is None:
        raise RuntimeError("bwrap is required but was not found on PATH")

    base_dir = work_dir or Path.cwd() / "arena_bench_run"
    base_dir.mkdir(parents=True, exist_ok=True)

    ids: list[str]
    if benchmark_ids is None:
        ids = [spec.id for spec in BUILTIN_BENCHMARKS]
    else:
        ids = list(benchmark_ids)

    specs: list[BenchmarkSpec] = []
    for benchmark_id in ids:
        specs.append(_resolve_benchmark(benchmark_id))

    trials: list[BenchmarkTrialResult] = []
    for spec in specs:
        trial_dir = base_dir / spec.id
        trial_dir.mkdir(parents=True, exist_ok=True)
        (trial_dir / "baseline_corpus").mkdir(parents=True, exist_ok=True)
        (trial_dir / "fuzzerllm_corpus").mkdir(parents=True, exist_ok=True)
        (trial_dir / "seeds").mkdir(parents=True, exist_ok=True)

        source_path = trial_dir / "target.c"
        source_path.write_text(spec.c_source, encoding="utf-8")

        binary_path = trial_dir / "target"
        compile_cmd = [
            "clang",
            "-fsanitize=fuzzer,address",
            "-g",
            "-O1",
            "-o",
            str(binary_path),
            str(source_path),
        ]
        compile_result = subprocess.run(
            compile_cmd, capture_output=True, text=True, check=False
        )
        if compile_result.returncode != 0:
            error = (compile_result.stderr or compile_result.stdout or "").strip()[:500]
            trials.append(
                BenchmarkTrialResult(
                    benchmark_id=spec.id,
                    mode="baseline",
                    bug_found=False,
                    elapsed_secs=0.0,
                    execs_done=0,
                    max_cov_edges=0,
                    seeds_seeded=0,
                    exit_code=compile_result.returncode,
                    error=f"compile failed: {error}",
                )
            )
            trials.append(
                BenchmarkTrialResult(
                    benchmark_id=spec.id,
                    mode="fuzzerllm",
                    bug_found=False,
                    elapsed_secs=0.0,
                    execs_done=0,
                    max_cov_edges=0,
                    seeds_seeded=0,
                    exit_code=compile_result.returncode,
                    error=f"compile failed: {error}",
                )
            )
            continue

        baseline_trial = _run_trial(spec, "baseline", duration_secs, trial_dir)
        fuzzerllm_trial = _run_trial(spec, "fuzzerllm", duration_secs, trial_dir)
        trials.append(baseline_trial)
        trials.append(fuzzerllm_trial)

    baseline_found = sum(1 for t in trials if t.mode == "baseline" and t.bug_found)
    fuzzerllm_found = sum(1 for t in trials if t.mode == "fuzzerllm" and t.bug_found)

    speedup_notes: list[str] = []
    for spec in specs:
        baseline = next(
            (t for t in trials if t.benchmark_id == spec.id and t.mode == "baseline"),
            None,
        )
        boosted = next(
            (t for t in trials if t.benchmark_id == spec.id and t.mode == "fuzzerllm"),
            None,
        )
        if baseline is None or boosted is None:
            continue
        if baseline.bug_found and boosted.bug_found:
            speedup_notes.append(
                f"{spec.id}: both modes found the bug (baseline execs={baseline.execs_done}, "
                f"fuzzerllm execs={boosted.execs_done}, seeds={boosted.seeds_seeded})"
            )
        elif boosted.bug_found and not baseline.bug_found:
            speedup_notes.append(
                f"{spec.id}: only FuzzerLLM mode found the bug (seeds={boosted.seeds_seeded})"
            )
        elif baseline.bug_found and not boosted.bug_found:
            speedup_notes.append(
                f"{spec.id}: only baseline found the bug (execs={baseline.execs_done})"
            )
        else:
            speedup_notes.append(
                f"{spec.id}: no bug found in either mode "
                f"(baseline execs={baseline.execs_done}, fuzzerllm execs={boosted.execs_done})"
            )

    summary: dict[str, Any] = {
        "baseline_found": baseline_found,
        "fuzzerllm_found": fuzzerllm_found,
        "speedup_notes": speedup_notes,
        "total_benchmarks": len(specs),
    }

    scoreboard = BenchmarkScoreboard(
        suite_version=SUITE_VERSION,
        duration_per_trial_secs=duration_secs,
        trials=trials,
        summary=summary,
    )
    return scoreboard
