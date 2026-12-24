"""Live Atheris preflight gate (M6 Wave 1a, Stage 4).

Runs a freshly generated harness under a short, isolated Atheris/libFuzzer
session and classifies any resulting crash as either a genuine bug in the
target under test (``TARGET_BUG``) or a defect in the generated harness
itself (``HARNESS_DEFECT``).  This gate is the last line of defence before
a harness is admitted into the regression suite.
"""

from __future__ import annotations

import os
import py_compile
import re
import signal
import subprocess
import sys
import sysconfig
import tempfile
import time
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel

# --------------------------------------------------------------------------
# Result model
# --------------------------------------------------------------------------


class PreflightResult(BaseModel):
    """Outcome of a single live preflight run."""

    passed: bool
    classification: Literal["CLEAN", "TARGET_BUG", "HARNESS_DEFECT"]
    exit_code: int
    runs_completed: int = 0
    cov_edges: int = 0
    error_category: str = ""
    diagnostic: str = ""
    raw_stderr: str = ""
    crash_file: str | None = None
    duration_seconds: float = 0.0


# --------------------------------------------------------------------------
# libFuzzer stderr statistics
# --------------------------------------------------------------------------

_RUNS_RE = re.compile(r"#(\d+)\s+(?:DONE|INITED|NEW|RELOAD|pulse|REDUCE)")
_COV_RE = re.compile(r"cov:\s*(\d+)")
_FT_RE = re.compile(r"ft:\s*(\d+)")
_CORP_RE = re.compile(r"corp:\s*(\d+)")
_EXEC_RE = re.compile(r"exec/s:\s*(\d+)")


def parse_libfuzzer_stats(stderr_text: str) -> dict[str, Any]:
    """Parse libFuzzer progress lines from stderr into typed counters.

    Returns ``runs`` (highest counter seen), plus the latest values of
    ``cov_edges``, ``features``, ``corpus_size`` and ``exec_per_sec``.
    Missing counters default to ``0``.
    """
    stats: dict[str, Any] = {
        "runs": 0,
        "cov_edges": 0,
        "features": 0,
        "corpus_size": 0,
        "exec_per_sec": 0,
    }
    runs_matches = _RUNS_RE.findall(stderr_text)
    if runs_matches:
        stats["runs"] = max(int(value) for value in runs_matches)
    for key, pattern in (
        ("cov_edges", _COV_RE),
        ("features", _FT_RE),
        ("corpus_size", _CORP_RE),
        ("exec_per_sec", _EXEC_RE),
    ):
        matches = pattern.findall(stderr_text)
        if matches:
            stats[key] = int(matches[-1])
    return stats


# --------------------------------------------------------------------------
# Traceback classification
# --------------------------------------------------------------------------

_FRAME_RE = re.compile(r'File "([^"]+)", line \d+')
_EXCEPTION_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*(?:Error|Exception))\b")

_SYNTAX_IMPORT_TYPES = frozenset(
    {
        "SyntaxError",
        "IndentationError",
        "ImportError",
        "ModuleNotFoundError",
        "NameError",
    }
)

_STDLIB_DIRS: tuple[Path, ...] | None = None


def _stdlib_dirs() -> tuple[Path, ...]:
    """Return resolved stdlib and site-packages directories (cached)."""
    global _STDLIB_DIRS
    if _STDLIB_DIRS is None:
        paths = sysconfig.get_paths()
        candidates = [
            paths.get(key, "")
            for key in ("stdlib", "platstdlib", "purelib", "platlib")
        ]
        _STDLIB_DIRS = tuple(Path(item).resolve() for item in candidates if item)
    return _STDLIB_DIRS


def _is_within(path: Path, parent: Path) -> bool:
    """True if ``path`` is ``parent`` itself or lives inside it."""
    return path == parent or parent in path.parents


def _frame_kind(
    raw_path: str,
    harness_resolved: Path,
    target_resolved: Path,
    source_root_resolved: Path,
) -> str:
    """Bucket a traceback frame as harness/target/atheris/stdlib/site/other."""
    path = Path(raw_path).resolve()
    if _is_within(path, harness_resolved):
        return "harness"
    if _is_within(path, target_resolved):
        return "target"
    if _is_within(path, source_root_resolved) and path.name == target_resolved.name:
        return "target"
    if "atheris" in path.parts:
        return "atheris"
    for directory in _stdlib_dirs():
        if _is_within(path, directory):
            return "site" if "site-packages" in directory.parts else "stdlib"
    return "other"


def _extract_exception_type(stderr_text: str) -> str:
    """Return the last exception type name seen in stderr (``""`` if none)."""
    matches = _EXCEPTION_RE.findall(stderr_text)
    return matches[-1] if matches else ""


def classify_traceback(
    stderr_text: str,
    harness_path: Path,
    source_root: Path,
    target_file: Path,
) -> tuple[str, str]:
    """Separate genuine target crashes from harness defects.

    Parses traceback frames in order, extracts the exception type, and
    applies the unconditional harness-defect rules before falling back to
    the innermost non-stdlib/non-atheris frame location.  Returns a
    ``(classification, error_category)`` tuple.
    """
    harness_resolved = harness_path.resolve()
    target_resolved = target_file.resolve()
    source_root_resolved = source_root.resolve()

    frames = _FRAME_RE.findall(stderr_text)
    kinds = [
        _frame_kind(frame, harness_resolved, target_resolved, source_root_resolved)
        for frame in frames
    ]
    exc_type = _extract_exception_type(stderr_text)
    innermost = kinds[-1] if kinds else None

    # Mutator / setup failures are always the harness's fault.
    if "custom_mutator" in stderr_text or "atheris.Setup" in stderr_text:
        return "HARNESS_DEFECT", "HARNESS_SETUP"

    # Syntax/import/name errors raised in the harness (or before any target
    # frame appears) are unconditionally harness defects.
    if exc_type in _SYNTAX_IMPORT_TYPES:
        first_target = next(
            (idx for idx, kind in enumerate(kinds) if kind == "target"), None
        )
        raised_in_harness = innermost == "harness"
        raised_before_target = (
            first_target is None or len(kinds) - 1 < first_target
        )
        if raised_in_harness or raised_before_target:
            return "HARNESS_DEFECT", f"HARNESS_{exc_type.upper()}"

    # AttributeError on FuzzedDataProvider: harness used a removed/renamed API.
    if exc_type == "AttributeError" and "FuzzedDataProvider" in stderr_text:
        return "HARNESS_DEFECT", "HARNESS_ATTRIBUTEERROR"

    # ValueError originating inside atheris / FuzzedDataProvider consumption.
    if exc_type == "ValueError" and (
        innermost == "atheris"
        or "ConsumeIntInRange" in stderr_text
        or "empty range" in stderr_text
    ):
        return "HARNESS_DEFECT", "HARNESS_VALUEERROR"

    # TypeError whose innermost frame is the harness (wrong call signature).
    if exc_type == "TypeError" and innermost == "harness":
        return "HARNESS_DEFECT", "HARNESS_TYPEERROR"

    # TARGET_BUG: innermost non-stdlib/non-atheris frame inside the target.
    for kind in reversed(kinds):
        if kind in ("stdlib", "site", "atheris"):
            continue
        if kind == "target":
            category = (
                f"TARGET_{exc_type.upper()}" if exc_type else "TARGET_RUNTIME_ERROR"
            )
            return "TARGET_BUG", category
        break

    return "HARNESS_DEFECT", (
        f"HARNESS_{exc_type.upper()}" if exc_type else "HARNESS_RUNTIME_ERROR"
    )


# --------------------------------------------------------------------------
# Crash artifact discovery
# --------------------------------------------------------------------------

_CRASH_GLOBS = ("crash-*", "timeout-*", "oom-*")


def _find_crash_artifact(tmp_dir: str) -> str | None:
    """Return the first libFuzzer crash/timeout/oom artifact in ``tmp_dir``."""
    for pattern in _CRASH_GLOBS:
        for match in sorted(Path(tmp_dir).glob(pattern)):
            return str(match)
    return None


# --------------------------------------------------------------------------
# Live preflight driver
# --------------------------------------------------------------------------

_RAW_STDERR_LIMIT = 4000
_DIAGNOSTIC_LIMIT = 1200


def run_preflight_check(
    harness_path: Path,
    source_root: Path,
    target_file: Path,
    *,
    python_executable: str | None = None,
    runs: int = 50,
    timeout_seconds: int = 20,
    seed_dir: Path | None = None,
    max_len: int = 4096,
) -> PreflightResult:
    """Compile-check and briefly fuzz ``harness_path`` against ``target_file``.

    Returns a :class:`PreflightResult` describing whether the harness ran
    cleanly, or the classification/error category of the failure.
    """
    started = time.monotonic()

    # Stage 1: cheap static syntax gate before any subprocess is launched.
    try:
        py_compile.compile(str(harness_path), doraise=True)
    except py_compile.PyCompileError as compile_error:
        return PreflightResult(
            passed=False,
            classification="HARNESS_DEFECT",
            exit_code=-1,
            error_category="HARNESS_SYNTAXERROR",
            diagnostic=str(compile_error)[:_DIAGNOSTIC_LIMIT],
            duration_seconds=time.monotonic() - started,
        )

    py_exe = python_executable or sys.executable
    with tempfile.TemporaryDirectory(prefix="atheris_preflight_") as tmp_dir:
        command = [
            py_exe,
            str(harness_path),
            f"-artifact_prefix={tmp_dir}/",
            f"-runs={runs}",
            f"-max_len={max_len}",
            "-timeout=5",
            "-close_fd_mask=0",
        ]
        if seed_dir is not None and seed_dir.exists():
            command.append(str(seed_dir))

        env = os.environ.copy()
        env["PYTHONHASHSEED"] = "0"
        resolved_root = str(source_root.resolve())
        existing_pythonpath = env.get("PYTHONPATH")
        env["PYTHONPATH"] = (
            resolved_root
            if not existing_pythonpath
            else resolved_root + os.pathsep + existing_pythonpath
        )

        proc = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            start_new_session=True,
        )
        try:
            stdout, stderr = proc.communicate(timeout=timeout_seconds)
        except subprocess.TimeoutExpired:
            # Kill the ENTIRE process group; the harness may have spawned
            # children (e.g. atheris workers) that would otherwise survive.
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                # Process group already exited; nothing left to signal.
                pass
            stdout, stderr = proc.communicate()
            stats = parse_libfuzzer_stats(stderr)
            return PreflightResult(
                passed=False,
                classification="HARNESS_DEFECT",
                exit_code=-9,
                runs_completed=stats["runs"],
                cov_edges=stats["cov_edges"],
                error_category="HARNESS_HANG",
                diagnostic=(
                    f"harness timed out after {timeout_seconds}s "
                    "without completing its fuzz session"
                ),
                raw_stderr=stderr[-_RAW_STDERR_LIMIT:],
                duration_seconds=time.monotonic() - started,
            )

        stats = parse_libfuzzer_stats(stderr)
        crash_file = _find_crash_artifact(tmp_dir)
        duration = time.monotonic() - started
        exit_code = proc.returncode if proc.returncode is not None else -1
        # atheris 3.1.0 prints uncaught exceptions + tracebacks to stdout,
        # while libFuzzer writes stats/summary to stderr — classify on both.
        combined = f"{stdout}\n{stderr}".strip() if stdout else stderr

        if exit_code == 0 and crash_file is None:
            return PreflightResult(
                passed=True,
                classification="CLEAN",
                exit_code=0,
                runs_completed=stats["runs"],
                cov_edges=stats["cov_edges"],
                raw_stderr=combined[-_RAW_STDERR_LIMIT:],
                duration_seconds=duration,
            )

        classification, error_category = classify_traceback(
            combined, harness_path, source_root, target_file
        )
        return PreflightResult(
            passed=False,
            classification=classification,
            exit_code=exit_code,
            runs_completed=stats["runs"],
            cov_edges=stats["cov_edges"],
            error_category=error_category,
            diagnostic=combined[-_DIAGNOSTIC_LIMIT:],
            raw_stderr=combined[-_RAW_STDERR_LIMIT:],
            crash_file=crash_file,
            duration_seconds=duration,
        )
