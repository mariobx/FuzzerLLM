from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fuzzer_llm.export.custom_mutator_codegen import write_c_custom_mutator
from fuzzer_llm.verification.harness_ab_bench import parse_libfuzzer_stats
from fuzzer_llm.verification.structure_aware_mutator import (
    mutate_seed_structure_aware,
)

__all__ = [
    "AblationArmResult",
    "AblationBenchReport",
    "run_checksum_ablation_bench",
]

_TARGET_C = '''#include <stddef.h>
#include <stdint.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    if (Size < 8) return 0;
    if (memcmp(Data, "MAGC", 4) != 0) return 0;
    uint8_t x = 0;
    for (size_t i = 0; i + 1 < Size; ++i) {
        x ^= Data[i];
    }
    if (Data[Size - 1] != x) return 0;
    if (Data[4] == 'Z') {
        __builtin_trap();
    }
    return 0;
}
'''

_ARM_ORDER = ("empty_baseline", "super_seeds", "custom_mutator")

_LIBFUZZER_FLAGS = ("-seed=1337", "-len_control=0")


@dataclass(frozen=True)
class AblationArmResult:
    arm_name: str
    crashed: bool
    execs_to_crash: int | None
    total_execs: int
    peak_cov: int
    peak_ft: int
    duration_secs: float
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "arm_name": self.arm_name,
            "crashed": self.crashed,
            "execs_to_crash": self.execs_to_crash,
            "total_execs": self.total_execs,
            "peak_cov": self.peak_cov,
            "peak_ft": self.peak_ft,
            "duration_secs": self.duration_secs,
            "error": self.error,
        }


@dataclass(frozen=True)
class AblationBenchReport:
    target_name: str
    arms: list[AblationArmResult] = field(default_factory=list)
    winner: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_name": self.target_name,
            "arms": [a.to_dict() for a in self.arms],
            "winner": self.winner,
            "generated_at": _now_iso(),
        }

    def to_markdown(self) -> str:
        lines = [
            "| Arm | Crashed | Execs to Crash | Total Execs | Peak Cov | Peak FT | Duration (s) |",
            "|-----|---------|----------------|-------------|----------|---------|--------------|",
        ]
        for a in self.arms:
            lines.append(
                f"| {a.arm_name} | {a.crashed} | "
                f"{a.execs_to_crash if a.execs_to_crash is not None else 'N/A'} | "
                f"{a.total_execs} | {a.peak_cov} | {a.peak_ft} | {a.duration_secs} |"
            )
        lines.append("")
        lines.append(f"**Winner:** {self.winner}")
        return "\n".join(lines)


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _write_target(work_dir: Path) -> Path:
    path = work_dir / "target.c"
    path.write_text(_TARGET_C)
    return path


def _compile_target(work_dir: Path, extra: list[str] | None = None) -> bool:
    src = _write_target(work_dir)
    out = work_dir / "fuzz_bin"
    cmd = [
        "clang",
        "-fsanitize=fuzzer,address",
        "-g",
        "-O1",
        str(src),
        *(extra or []),
        "-o",
        str(out),
    ]
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    return proc.returncode == 0


def _write_seeds(work_dir: Path) -> None:
    corpus = work_dir / "corpus"
    corpus.mkdir(exist_ok=True)
    report = mutate_seed_structure_aware(b"MAGC\x00\x01\x02\x03", max_mutants=16)
    for i, m in enumerate(report.mutants):
        (corpus / f"seed_{i}.bin").write_bytes(m.payload)


def _write_seed_only(work_dir: Path) -> None:
    corpus = work_dir / "corpus"
    corpus.mkdir(exist_ok=True)
    (corpus / "init.bin").write_bytes(b"AAAAAAAA")


def _run_arm(
    arm_name: str,
    max_runs: int,
    timeout_secs: float,
) -> AblationArmResult:
    if shutil.which("clang") is None:
        return AblationArmResult(
            arm_name=arm_name,
            crashed=False,
            execs_to_crash=None,
            total_execs=0,
            peak_cov=0,
            peak_ft=0,
            duration_secs=0.0,
            error="clang not found",
        )
    if shutil.which("bwrap") is None:
        return AblationArmResult(
            arm_name=arm_name,
            crashed=False,
            execs_to_crash=None,
            total_execs=0,
            peak_cov=0,
            peak_ft=0,
            duration_secs=0.0,
            error="bwrap not found",
        )

    with tempfile.TemporaryDirectory(prefix="ablation_") as td:
        work_dir = Path(td)
        corpus = work_dir / "corpus"
        corpus.mkdir()

        if arm_name == "custom_mutator":
            mut_path = write_c_custom_mutator(
                "tlv_checksum", work_dir, magic_prefix=b"MAGC"
            )
            if not _compile_target(work_dir, extra=[str(mut_path)]):
                return AblationArmResult(
                    arm_name=arm_name,
                    crashed=False,
                    execs_to_crash=None,
                    total_execs=0,
                    peak_cov=0,
                    peak_ft=0,
                    duration_secs=0.0,
                    error="compilation failed",
                )
            _write_seed_only(work_dir)
        else:
            if not _compile_target(work_dir):
                return AblationArmResult(
                    arm_name=arm_name,
                    crashed=False,
                    execs_to_crash=None,
                    total_execs=0,
                    peak_cov=0,
                    peak_ft=0,
                    duration_secs=0.0,
                    error="compilation failed",
                )
            if arm_name == "super_seeds":
                _write_seeds(work_dir)

        cmd = [
            "bwrap",
            "--unshare-all",
            "--unshare-net",
            "--die-with-parent",
            "--cap-drop",
            "ALL",
            "--clearenv",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--ro-bind",
            "/usr",
            "/usr",
            "--ro-bind-try",
            "/lib64",
            "/lib64",
            "--ro-bind-try",
            "/bin",
            "/bin",
            "--bind",
            str(work_dir),
            "/work",
            "--chdir",
            "/work",
            "--setenv",
            "ASAN_OPTIONS",
            "detect_leaks=0:abort_on_error=1",
            "--setenv",
            "LSAN_OPTIONS",
            "detect_leaks=0",
            "/work/fuzz_bin",
            "/work/corpus",
            f"-runs={int(max_runs)}",
            f"-max_total_time={max(1, int(timeout_secs))}",
            *_LIBFUZZER_FLAGS,
            "-artifact_prefix=/work/",
        ]

        start = time.perf_counter()
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
        duration = time.perf_counter() - start

        stderr = proc.stdout + proc.stderr
        has_crash_artifact = any(work_dir.glob("crash-*"))
        has_crash_marker = (
            "SUMMARY:" in stderr
            or "Deadly signal" in stderr
            or "ERROR: libFuzzer:" in stderr
            or "AddressSanitizer:" in stderr
        )
        crashed = has_crash_artifact or has_crash_marker
        peak_cov, peak_ft, total_execs, _eps = parse_libfuzzer_stats(stderr)
        if total_execs == 0:
            done_runs = [
                int(m.group(1))
                for m in re.finditer(r"Done\s+(\d+)\s+runs", stderr)
            ]
            run_counts = [
                int(m.group(1))
                for m in re.finditer(
                    r"#(\d+)\s+(?:INITED|NEW|REDUCE|PULSE|DONE)", stderr
                )
            ]
            candidates = done_runs + run_counts
            if candidates:
                total_execs = max(candidates)
        if crashed and total_execs == 0:
            m_done = re.search(r"#(\d+)\s+", stderr)
            total_execs = int(m_done.group(1)) if m_done else 1
        error: str | None = None
        if proc.returncode != 0 and not crashed:
            error = f"bwrap/fuzzer exited {proc.returncode}: {stderr.strip()[:240]}"
        execs_to_crash = total_execs if crashed else None

        return AblationArmResult(
            arm_name=arm_name,
            crashed=crashed,
            execs_to_crash=execs_to_crash,
            total_execs=total_execs,
            peak_cov=peak_cov,
            peak_ft=peak_ft,
            duration_secs=round(duration, 3),
            error=error,
        )


def _select_winner(arms: list[AblationArmResult]) -> str:
    crashed = [a for a in arms if a.crashed]
    if crashed:
        return min(
            crashed,
            key=lambda a: (a.execs_to_crash or a.total_execs, a.duration_secs),
        ).arm_name
    if arms:
        return max(
            arms, key=lambda a: (a.peak_cov, a.peak_ft, -a.duration_secs)
        ).arm_name
    return ""


def run_checksum_ablation_bench(
    *,
    max_runs: int = 20_000,
    timeout_secs: float = 15.0,
    dangerously_execute_created_code: bool = False,
) -> AblationBenchReport:
    if not dangerously_execute_created_code:
        raise PermissionError(
            "ablation benchmark requires dangerously_execute_created_code=True"
        )

    arms = [_run_arm(name, max_runs, timeout_secs) for name in _ARM_ORDER]
    winner = _select_winner(arms)

    return AblationBenchReport(
        target_name="checksum_magic",
        arms=arms,
        winner=winner,
    )
