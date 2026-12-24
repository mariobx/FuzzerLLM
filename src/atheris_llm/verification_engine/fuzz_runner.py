"""Stage 6 bounded fuzz runner with crash triage and atomic report export."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from atheris_llm.verification_engine.preflight_gate import (
    classify_traceback,
    parse_libfuzzer_stats,
)


class CrashTriageEntry(BaseModel):
    artifact_path: str
    classification: Literal["TARGET_BUG", "HARNESS_BUG", "UNKNOWN"]
    exception_type: str = ""
    summary: str = ""
    traceback_excerpt: str = ""
    reproduced: bool = False


class FuzzRunResult(BaseModel):
    completed: bool
    exit_code: int
    runs: int = 0
    exec_per_sec: int = 0
    cov_edges: int = 0
    features: int = 0
    corpus_size: int = 0
    duration_seconds: float = 0.0
    timed_out: bool = False
    crashes: list[CrashTriageEntry] = Field(default_factory=list)
    has_target_bug: bool = False
    has_harness_bug: bool = False
    raw_stderr: str = ""


def run_bounded_fuzz(
    harness_path: Path,
    source_root: Path,
    target_file: Path,
    crashes_dir: Path,
    *,
    seed_dir: Path | None = None,
    max_total_time: int = 15,
    max_runs: int | None = None,
    max_len: int = 4096,
    dict_path: Path | None = None,
    python_executable: str | None = None,
) -> FuzzRunResult:
    """Run a bounded libFuzzer session and triage every produced artifact."""
    crashes_dir.mkdir(parents=True, exist_ok=True)

    py_exe = python_executable or sys.executable
    cmd: list[str] = [
        py_exe,
        str(harness_path),
        f"-artifact_prefix={crashes_dir}/",
        f"-max_total_time={max_total_time}",
        f"-max_len={max_len}",
        "-print_final_stats=1",
        "-timeout=5",
    ]
    if max_runs is not None:
        cmd.append(f"-runs={max_runs}")
    if dict_path is not None and dict_path.exists():
        cmd.append(f"-dict={dict_path}")
    if seed_dir is not None and seed_dir.exists():
        cmd.append(str(seed_dir))

    env = os.environ.copy()
    env["PYTHONHASHSEED"] = "0"
    resolved_root = str(source_root.resolve())
    existing_py = env.get("PYTHONPATH") or ""
    env["PYTHONPATH"] = (
        f"{resolved_root}{os.pathsep}{existing_py}" if existing_py else resolved_root
    )

    start = time.monotonic()
    timed_out = False
    try:
        proc = subprocess.Popen(
            cmd,
            cwd=str(source_root),
            env=env,
            start_new_session=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    except OSError as exc:
        return FuzzRunResult(
            completed=False,
            exit_code=-1,
            duration_seconds=time.monotonic() - start,
            raw_stderr=f"failed to start harness: {exc}",
        )

    try:
        _stdout, stderr = proc.communicate(timeout=max_total_time + 10)
        exit_code = proc.returncode
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        _stdout, stderr = proc.communicate()
        exit_code = proc.returncode if proc.returncode is not None else -9

    duration = time.monotonic() - start
    stderr = stderr or ""
    stats = parse_libfuzzer_stats(stderr)

    crash_entries: list[CrashTriageEntry] = []
    prefixes = ("crash-", "timeout-", "oom-")
    artifacts = sorted(
        p
        for p in crashes_dir.iterdir()
        if p.is_file() and p.name.startswith(prefixes) and p.name != "triage_report.json"
    )
    for artifact in artifacts:
        entry = _replay_and_classify(
            py_exe, harness_path, artifact, source_root, target_file, env
        )
        crash_entries.append(entry)

    has_target_bug = any(e.classification == "TARGET_BUG" for e in crash_entries)
    has_harness_bug = any(e.classification == "HARNESS_BUG" for e in crash_entries)

    _write_triage_report(
        crashes_dir / "triage_report.json",
        crash_entries,
        has_target_bug,
        has_harness_bug,
    )

    return FuzzRunResult(
        completed=not timed_out and exit_code == 0,
        exit_code=exit_code,
        runs=int(stats.get("runs", 0)),
        exec_per_sec=int(stats.get("exec_per_sec", 0)),
        cov_edges=int(stats.get("cov_edges", 0)),
        features=int(stats.get("features", 0)),
        corpus_size=int(stats.get("corpus_size", 0)),
        duration_seconds=duration,
        timed_out=timed_out,
        crashes=crash_entries,
        has_target_bug=has_target_bug,
        has_harness_bug=has_harness_bug,
        raw_stderr=stderr,
    )


def _replay_and_classify(
    py_exe: str,
    harness_path: Path,
    artifact: Path,
    source_root: Path,
    target_file: Path,
    env: dict[str, str],
) -> CrashTriageEntry:
    """Replay one artifact and classify the resulting traceback."""
    replay_cmd = [py_exe, str(harness_path), str(artifact)]
    reproduced = False
    traceback_text = ""
    try:
        replay = subprocess.Popen(
            replay_cmd,
            cwd=str(source_root),
            env=env,
            start_new_session=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            out, err = replay.communicate(timeout=5)
            reproduced = replay.returncode != 0
            traceback_text = f"{out}\n{err}".strip() if out else (err or "")
        except subprocess.TimeoutExpired:
            reproduced = True
            traceback_text = "replay timed out (likely hang/OOM in target)"
            try:
                os.killpg(replay.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            replay.communicate()
    except OSError as exc:
        traceback_text = f"failed to replay artifact: {exc}"

    raw_classification, error_category = classify_traceback(
        traceback_text, harness_path, source_root, target_file
    )
    if raw_classification == "TARGET_BUG":
        classification: Literal["TARGET_BUG", "HARNESS_BUG", "UNKNOWN"] = "TARGET_BUG"
    elif raw_classification == "HARNESS_DEFECT":
        classification = "HARNESS_BUG"
    else:
        classification = "UNKNOWN"

    exception_type = ""
    for line in traceback_text.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith(("Traceback", "  ", "During handling", "===", "INFO:", "WARNING:")):
            exception_type = stripped
            break

    return CrashTriageEntry(
        artifact_path=str(artifact),
        classification=classification,
        exception_type=exception_type,
        summary=f"replayed artifact {artifact.name}: "
        f"classification={classification} category={error_category}",
        traceback_excerpt=traceback_text[:4000],
        reproduced=reproduced,
    )


def _write_triage_report(
    report_path: Path,
    entries: list[CrashTriageEntry],
    has_target_bug: bool,
    has_harness_bug: bool,
) -> None:
    payload = {
        "crashes": [e.model_dump() for e in entries],
        "has_target_bug": has_target_bug,
        "has_harness_bug": has_harness_bug,
    }
    fd, tmp_name = tempfile.mkstemp(
        dir=str(report_path.parent), prefix=".triage_report.", suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
        os.replace(tmp_name, report_path)
    except BaseException:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise