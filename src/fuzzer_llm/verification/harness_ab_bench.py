"""Live Sandboxed Harness A/B Differential Benchmark Runner.

This module compiles and runs two C/C++ libFuzzer harnesses (a ``baseline``
and a ``candidate``) under identical zero-network ``bwrap`` budgets and
scientifically compares their real libFuzzer coverage, features, throughput
and crash findings.

The module is pure standard library, avoids regular expressions entirely
(therefore zero ReDoS surface) and is hardened against untrusted inputs.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

__all__ = [
    "AbVerdict",
    "HarnessRunStats",
    "HarnessAbReport",
    "parse_libfuzzer_stats",
    "compare_harness_stats",
    "run_harness_ab_in_bwrap",
]

AbVerdict = Literal["CANDIDATE_WINS", "BASELINE_WINS", "TIE", "BUILD_ERROR"]

# Maximum number of characters considered per line when scanning libFuzzer
# stderr output.  This bounds the work done per line so that a hostile or
# pathological log cannot cause unbounded CPU usage (zero ReDoS surface).
_MAX_LINE_LEN = 1024


@dataclass(frozen=True)
class HarnessRunStats:
    """Immutable snapshot of a single harness execution."""

    label: str
    source_path: str
    compiled: bool
    peak_cov: int
    peak_ft: int
    total_execs: int
    execs_per_sec: float
    crashed: bool
    duration_secs: float
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable dictionary representation."""

        return {
            "label": self.label,
            "source_path": self.source_path,
            "compiled": self.compiled,
            "peak_cov": self.peak_cov,
            "peak_ft": self.peak_ft,
            "total_execs": self.total_execs,
            "execs_per_sec": self.execs_per_sec,
            "crashed": self.crashed,
            "duration_secs": self.duration_secs,
            "error": self.error,
        }


@dataclass(frozen=True)
class HarnessAbReport:
    """Immutable result of a harness A/B differential benchmark."""

    baseline: HarnessRunStats
    candidate: HarnessRunStats
    cov_delta: int
    ft_delta: int
    verdict: AbVerdict
    rationale: str

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable dictionary representation."""

        return {
            "baseline": self.baseline.to_dict(),
            "candidate": self.candidate.to_dict(),
            "cov_delta": self.cov_delta,
            "ft_delta": self.ft_delta,
            "verdict": self.verdict,
            "rationale": self.rationale,
        }

    def to_markdown(self) -> str:
        """Return a Markdown side-by-side comparison table."""

        b = self.baseline
        c = self.candidate

        def _fmt(value: Any) -> str:
            if isinstance(value, float):
                return f"{value:.2f}"
            return str(value)

        rows: list[tuple[str, str, str]] = [
            ("Label", b.label, c.label),
            ("Compiled", _fmt(b.compiled), _fmt(c.compiled)),
            ("Peak Coverage", _fmt(b.peak_cov), _fmt(c.peak_cov)),
            ("Peak Features", _fmt(b.peak_ft), _fmt(c.peak_ft)),
            ("Total Execs", _fmt(b.total_execs), _fmt(c.total_execs)),
            ("Execs/sec", _fmt(b.execs_per_sec), _fmt(c.execs_per_sec)),
            ("Crashed", _fmt(b.crashed), _fmt(c.crashed)),
            ("Duration (s)", _fmt(b.duration_secs), _fmt(c.duration_secs)),
            ("Error", b.error or "-", c.error or "-"),
        ]

        lines = [
            "| Metric | Baseline | Candidate |",
            "| --- | --- | --- |",
        ]
        lines.extend(f"| {name} | {left} | {right} |" for name, left, right in rows)
        lines.append("")
        lines.append(f"**Cov delta:** {self.cov_delta}  ")
        lines.append(f"**FT delta:** {self.ft_delta}  ")
        lines.append(f"**Verdict:** {self.verdict}")
        lines.append("")
        lines.append(f"**Rationale:** {self.rationale}")
        lines.append("")
        return "\n".join(lines)


def parse_libfuzzer_stats(stderr_text: str) -> tuple[int, int, int, float]:
    """Scan libFuzzer stderr for the best observed statistics.

    The scan is a pure linear pass over the input.  Each line is truncated to
    ``_MAX_LINE_LEN`` characters before processing so that a hostile or
    pathological log cannot cause unbounded CPU usage (zero ReDoS surface).

    Returns a tuple of ``(peak_cov, peak_ft, max_execs, max_eps)``.
    """

    peak_cov = 0
    peak_ft = 0
    max_execs = 0
    max_eps = 0.0

    for raw_line in stderr_text.splitlines():
        if len(raw_line) > _MAX_LINE_LEN:
            line = raw_line[:_MAX_LINE_LEN]
        else:
            line = raw_line

        if "#" not in line:
            continue

        parts = line.split()
        if len(parts) < 2 or not parts[0].startswith("#"):
            continue

        try:
            execs = int(parts[0][1:])
        except ValueError:
            continue

        cov = -1
        ft = -1
        eps = -1.0
        i = 1
        while i < len(parts):
            token = parts[i]
            if token == "cov:" and i + 1 < len(parts):
                try:
                    cov = int(parts[i + 1])
                except ValueError:
                    cov = -1
                i += 2
                continue
            if token.startswith("cov:") and len(token) > len("cov:"):
                try:
                    cov = int(token[len("cov:") :])
                except ValueError:
                    cov = -1
                i += 1
                continue
            if token == "ft:" and i + 1 < len(parts):
                try:
                    ft = int(parts[i + 1])
                except ValueError:
                    ft = -1
                i += 2
                continue
            if token.startswith("ft:") and len(token) > len("ft:"):
                try:
                    ft = int(token[len("ft:") :])
                except ValueError:
                    ft = -1
                i += 1
                continue
            if token == "exec/s:" and i + 1 < len(parts):
                try:
                    eps = float(parts[i + 1])
                except ValueError:
                    eps = -1.0
                i += 2
                continue
            if token.startswith("exec/s:") and len(token) > len("exec/s:"):
                try:
                    eps = float(token[len("exec/s:") :])
                except ValueError:
                    eps = -1.0
                i += 1
                continue
            i += 1

        if execs > max_execs:
            max_execs = execs
        if cov >= 0 and cov > peak_cov:
            peak_cov = cov
        if ft >= 0 and ft > peak_ft:
            peak_ft = ft
        if eps >= 0.0 and eps > max_eps:
            max_eps = eps

    return peak_cov, peak_ft, max_execs, max_eps


def compare_harness_stats(
    baseline: HarnessRunStats, candidate: HarnessRunStats
) -> HarnessAbReport:
    """Deterministically compare two harness run statistics."""

    cov_delta = candidate.peak_cov - baseline.peak_cov
    ft_delta = candidate.peak_ft - baseline.peak_ft

    if not baseline.compiled or not candidate.compiled:
        verdict = "BUILD_ERROR"
        if not baseline.compiled and not candidate.compiled:
            rationale = "Both harnesses failed to compile."
        elif not baseline.compiled:
            rationale = "Baseline failed to compile; candidate compiled successfully."
        else:
            rationale = "Candidate failed to compile; baseline compiled successfully."
        return HarnessAbReport(
            baseline=baseline,
            candidate=candidate,
            cov_delta=cov_delta,
            ft_delta=ft_delta,
            verdict=verdict,
            rationale=rationale,
        )

    candidate_wins = (
        candidate.crashed and not baseline.crashed
        or candidate.peak_cov > baseline.peak_cov
        or (
            candidate.peak_cov == baseline.peak_cov
            and candidate.peak_ft > baseline.peak_ft
        )
    )
    baseline_wins = (
        baseline.crashed and not candidate.crashed
        or baseline.peak_cov > candidate.peak_cov
        or (
            baseline.peak_cov == candidate.peak_cov
            and baseline.peak_ft > candidate.peak_ft
        )
    )

    if candidate_wins:
        verdict = "CANDIDATE_WINS"
        rationale = (
            "Candidate outperformed the baseline on coverage, features or crash "
            "detection."
        )
    elif baseline_wins:
        verdict = "BASELINE_WINS"
        rationale = (
            "Baseline outperformed the candidate on coverage, features or crash "
            "detection."
        )
    else:
        verdict = "TIE"
        rationale = "No harness demonstrated a decisive advantage over the other."

    return HarnessAbReport(
        baseline=baseline,
        candidate=candidate,
        cov_delta=cov_delta,
        ft_delta=ft_delta,
        verdict=verdict,
        rationale=rationale,
    )


def _compile_harness(
    source: Path, work_dir: Path, binary_name: str
) -> tuple[Path | None, str | None]:
    """Compile a single libFuzzer harness.

    Returns a tuple of ``(binary_path, error)`` where exactly one element is
    ``None``.
    """

    is_cpp = source.suffix.lower() in (".cpp", ".cc", ".cxx", ".c++")
    compiler = "clang++" if is_cpp else "clang"

    if shutil.which(compiler) is None:
        return None, f"required compiler '{compiler}' not found on PATH"

    binary_path = work_dir / binary_name
    compile_cmd = [
        compiler,
        "-fsanitize=fuzzer,address",
        "-g",
        "-O1",
        str(source),
        "-o",
        str(binary_path),
    ]

    try:
        compile_proc = subprocess.run(
            compile_cmd,
            cwd=str(work_dir),
            capture_output=True,
            text=True,
            timeout=120,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        return None, f"compilation failed: {exc}"

    if compile_proc.returncode != 0:
        return None, compile_proc.stderr.strip() or "compilation failed"

    return binary_path, None


def run_harness_ab_in_bwrap(
    baseline_source: Path,
    candidate_source: Path,
    *,
    seed_corpus_dir: Path | None = None,
    max_runs: int = 2000,
    timeout_secs: float = 15.0,
    dangerously_execute_created_code: bool = False,
) -> HarnessAbReport:
    """Compile and run two libFuzzer harnesses under zero-network bwrap.

    Raises :class:`PermissionError` unless ``dangerously_execute_created_code``
    is explicitly enabled.
    """

    if not dangerously_execute_created_code:
        raise PermissionError(
            "harness A/B benchmark requires dangerously_execute_created_code=True"
        )

    if shutil.which("bwrap") is None:
        raise RuntimeError("bwrap is required but was not found on PATH")

    baseline_source = Path(baseline_source)
    candidate_source = Path(candidate_source)

    def _build_stats(
        source: Path, label: str, work_dir: Path
    ) -> HarnessRunStats:
        binary_path, error = _compile_harness(source, work_dir, "harness_bin")
        if binary_path is None or error is not None:
            return HarnessRunStats(
                label=label,
                source_path=str(source),
                compiled=False,
                peak_cov=0,
                peak_ft=0,
                total_execs=0,
                execs_per_sec=0.0,
                crashed=False,
                duration_secs=0.0,
                error=error,
            )

        # Copy seeds into an isolated per-harness corpus directory.
        corpus_dir = work_dir / "corpus"
        corpus_dir.mkdir(parents=True, exist_ok=True)
        if seed_corpus_dir is not None:
            for seed in Path(seed_corpus_dir).iterdir():
                if seed.is_file():
                    shutil.copy(seed, corpus_dir / seed.name)

        run_cmd = [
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
            "/lib",
            "/lib",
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
            "/work/harness_bin",
            "/work/corpus",
            f"-runs={max_runs}",
            "-print_final_stats=1",
        ]

        start = 0.0
        try:
            start = time.monotonic()
            proc = subprocess.run(
                run_cmd,
                capture_output=True,
                text=True,
                timeout=timeout_secs,
            )
        except subprocess.TimeoutExpired as exc:
            stderr_text = (
                exc.stderr.decode() if isinstance(exc.stderr, bytes) else ""
            )
            peak_cov, peak_ft, total_execs, max_eps = parse_libfuzzer_stats(
                stderr_text
            )
            return HarnessRunStats(
                label=label,
                source_path=str(source),
                compiled=True,
                peak_cov=peak_cov,
                peak_ft=peak_ft,
                total_execs=total_execs,
                execs_per_sec=max_eps,
                crashed=True,
                duration_secs=timeout_secs,
                error="run timed out",
            )
        except OSError as exc:
            return HarnessRunStats(
                label=label,
                source_path=str(source),
                compiled=True,
                peak_cov=0,
                peak_ft=0,
                total_execs=0,
                execs_per_sec=0.0,
                crashed=False,
                duration_secs=0.0,
                error=f"failed to execute harness: {exc}",
            )

        duration = time.monotonic() - start
        stderr_text = proc.stderr or ""
        peak_cov, peak_ft, total_execs, max_eps = parse_libfuzzer_stats(stderr_text)

        return HarnessRunStats(
            label=label,
            source_path=str(source),
            compiled=True,
            peak_cov=peak_cov,
            peak_ft=peak_ft,
            total_execs=total_execs,
            execs_per_sec=max_eps,
            crashed=proc.returncode != 0,
            duration_secs=duration,
        )

    with (
        tempfile.TemporaryDirectory(prefix="harness_ab_baseline_") as base_dir,
        tempfile.TemporaryDirectory(prefix="harness_ab_candidate_") as cand_dir,
    ):
        baseline_stats = _build_stats(baseline_source, "baseline", Path(base_dir))
        candidate_stats = _build_stats(
            candidate_source, "candidate", Path(cand_dir)
        )

    return compare_harness_stats(baseline_stats, candidate_stats)
