from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from fuzzer_llm.verification.js_rust_smoke import run_rust_smoke_in_bwrap
from fuzzer_llm.verification.sandbox import (
    SandboxPolicy,
    build_bwrap_cmd,
    build_scrubbed_env,
)
from fuzzer_llm.verification.smoke_runner import (
    SmokeResult,
    parse_libfuzzer_output,
)

__all__ = [
    "find_rust_fuzz_target",
    "run_rust_cargo_fuzz_in_bwrap",
    "parse_rust_llvm_cov_json",
    "collect_rust_llvm_cov_in_bwrap",
    "minimize_rust_crash_in_bwrap",
]

_CRASH_MARKERS = (
    "panicked at",
    "ERROR: AddressSanitizer:",
    "ERROR: libFuzzer: deadly signal",
    "DEADLYSIGNAL",
)

_OFFLINE_FAILURE_MARKERS = (
    "no matching package",
    "failed to download",
    "attempting to make an HTTP request",
)

_TAIL_LIMIT = 4000


def find_rust_fuzz_target(bundle_dir: Path) -> tuple[str, Path] | None:
    """Return (target_name, rs_path) from fuzz/fuzz_targets/*.rs or fuzz_target.rs."""
    bundle_dir = Path(bundle_dir)
    targets_dir = bundle_dir / "fuzz" / "fuzz_targets"
    if targets_dir.is_dir():
        candidates = sorted(targets_dir.glob("*.rs"))
        if candidates:
            chosen = candidates[0]
            return (chosen.stem, chosen)
    for candidate in (
        bundle_dir / "fuzz" / "fuzz_target.rs",
        bundle_dir / "fuzz_target.rs",
    ):
        if candidate.is_file():
            return (candidate.stem, candidate)
    return None


def run_rust_cargo_fuzz_in_bwrap(
    bundle_dir: Path,
    src_dir: Path,
    *,
    seconds: int = 5,
    max_len: int = 4096,
    policy: SandboxPolicy | None = None,
) -> SmokeResult:
    """Run `cargo +nightly fuzz run --offline` in zero-network bwrap if crate cache + cargo-fuzz exist.

    Falls back gracefully to `run_rust_smoke_in_bwrap` (syntax check via rustc) when offline crate
    deps aren't pre-cached or cargo-fuzz/nightly isn't installed.
    """
    bundle_dir = Path(bundle_dir)
    src_dir = Path(src_dir)

    target = find_rust_fuzz_target(bundle_dir)
    missing: list[str] = []
    if shutil.which("bwrap") is None:
        missing.append("bwrap")
    if shutil.which("cargo-fuzz") is None:
        missing.append("cargo-fuzz")
    if shutil.which("rustc") is None:
        missing.append("rustc")
    if not _nightly_toolchain_available():
        missing.append("nightly toolchain")

    cargo_home = Path(os.environ.get("CARGO_HOME", str(Path.home() / ".cargo"))).expanduser()
    rustup_home = Path(
        os.environ.get("RUSTUP_HOME", str(Path.home() / ".rustup"))
    ).expanduser()

    if not (cargo_home / "registry").is_dir():
        missing.append("pre-cached cargo registry")
    if target is None:
        missing.append("rust fuzz target")

    if missing:
        note = (
            "cargo-fuzz unavailable ("
            + ", ".join(missing)
            + "); fell back to rustc smoke check"
        )
        fallback = run_rust_smoke_in_bwrap(bundle_dir, src_dir=src_dir, policy=policy)
        fallback.diagnostics.append(note)
        return fallback

    target_name, _target_path = target
    timeout_seconds = max(30, seconds + 30)
    with tempfile.TemporaryDirectory(prefix="fuzzer_llm_cargo_fuzz_") as tmp:
        work_dir = Path(tmp)
        crate_dir = work_dir / "crate"
        _copy_tree(src_dir, crate_dir)
        if (bundle_dir / "fuzz").is_dir():
            _copy_tree(bundle_dir / "fuzz", crate_dir / "fuzz")

        corpus_dir = crate_dir / "fuzz" / "corpus" / target_name
        corpus_dir.mkdir(parents=True, exist_ok=True)
        seeds_dir = bundle_dir / "seeds"
        if seeds_dir.is_dir():
            _copy_tree(seeds_dir, corpus_dir)

        env = build_scrubbed_env(
            extra={
                "CARGO_HOME": str(cargo_home),
                "RUSTUP_HOME": str(rustup_home),
                "HOME": str(work_dir),
                "CARGO_NET_OFFLINE": "true",
                "PATH": str(cargo_home / "bin")
                + os.pathsep
                + os.environ.get("PATH", os.defpath),
            }
        )

        # Never bind ~/.cargo wholesale: it may contain credentials.toml.
        # Only bind the registry/git cache subdirs, and only when present.
        ro_binds: list[tuple[Path, str]] = []
        for sub in ("registry", "git"):
            subdir = cargo_home / sub
            if subdir.is_dir():
                ro_binds.append((subdir, str(subdir)))
        if rustup_home.is_dir():
            ro_binds.append((rustup_home, str(rustup_home)))

        argv = [
            "cargo",
            "+nightly",
            "fuzz",
            "run",
            target_name,
            "--",
            f"-max_total_time={seconds}",
            f"-max_len={max_len}",
            "-print_final_stats=1",
        ]
        active_policy = SandboxPolicy(
            timeout_seconds=timeout_seconds,
            allow_network=False,
        )
        bwrap_argv = build_bwrap_cmd(
            argv,
            work_dir=crate_dir,
            read_only_binds=ro_binds,
            env=env,
            policy=active_policy,
        )

        start = time.monotonic()
        timed_out = False
        stdout = ""
        stderr = ""
        exit_code: int | None = 0
        try:
            completed = subprocess.run(
                bwrap_argv,
                cwd=str(crate_dir),
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            stdout = _as_text(exc.stdout)
            stderr = _as_text(exc.stderr)
            exit_code = -9
        except OSError as exc:
            note = f"cargo-fuzz launch failed ({exc}); fell back to rustc smoke check"
            fallback = run_rust_smoke_in_bwrap(bundle_dir, src_dir=src_dir, policy=policy)
            fallback.diagnostics.append(note)
            return fallback
        else:
            stdout = completed.stdout or ""
            stderr = completed.stderr or ""
            exit_code = completed.returncode
        duration_s = time.monotonic() - start

        output = stdout + "\n" + stderr

        if (
            not timed_out
            and exit_code != 0
            and any(marker in output for marker in _OFFLINE_FAILURE_MARKERS)
        ):
            note = (
                "offline cargo-fuzz run failed (missing pre-cached crates such as "
                "libfuzzer-sys/arbitrary); fell back to rustc smoke check"
            )
            fallback = run_rust_smoke_in_bwrap(bundle_dir, src_dir=src_dir, policy=policy)
            fallback.diagnostics.append(note)
            return fallback

        stats = _parse_libfuzzer_stats(output)
        classification = _classify_output(output)
        crash_artifact = _extract_crash_artifact(output)

        blind_warning = bool(stats.get("blind_warning"))
        diagnostics: list[str] = []
        if classification is not None:
            status = "crash_candidate"
            error_kind = classification
            error_summary = _first_marker_hit(output) or classification
        elif timed_out:
            # A timeout is never a pass.
            status = "timeout"
            error_kind = "timeout"
            error_summary = f"cargo-fuzz exceeded {timeout_seconds}s sandbox limit"
        elif exit_code != 0:
            status = "runtime_error"
            error_kind = "nonzero_exit"
            error_summary = _tail(stderr) or f"cargo-fuzz exited with code {exit_code}"
        else:
            status = "passed_blind" if blind_warning else "passed_with_cov"
            error_kind = ""
            error_summary = ""

        return SmokeResult(
            status=status,
            language="rust",
            bundle_dir=str(bundle_dir),
            sandbox_tier="bwrap",
            exit_code=exit_code,
            duration_seconds=round(duration_s, 3),
            execs=int(stats.get("execs") or 0),
            exec_per_sec=float(stats.get("exec_per_sec") or 0.0),
            cov_edges=int(stats.get("cov_edges") or 0),
            features=int(stats.get("features") or 0),
            peak_rss_mb=int(stats.get("peak_rss_mb") or 0),
            blind_warning=blind_warning,
            error_kind=error_kind,
            error_summary=error_summary,
            crash_artifact=crash_artifact,
            stdout_tail=_tail(stdout),
            stderr_tail=_tail(stderr),
            diagnostics=diagnostics,
        )


def parse_rust_llvm_cov_json(raw_json: str) -> dict[str, int]:
    """Parse `llvm-cov export` JSON into summary coverage counters.

    Handles malformed JSON gracefully, returning all-zero counters.
    """
    zeros = {
        "lines_total": 0,
        "lines_covered": 0,
        "regions_total": 0,
        "regions_covered": 0,
        "cov_edges": 0,
    }
    try:
        payload = json.loads(raw_json)
    except (ValueError, TypeError, RecursionError):
        return zeros
    if not isinstance(payload, dict):
        return zeros

    data = payload.get("data")
    if not isinstance(data, list) or not data:
        return zeros
    first = data[0]
    if not isinstance(first, dict):
        return zeros
    totals = first.get("totals")
    if not isinstance(totals, dict):
        return zeros

    lines = totals.get("lines") if isinstance(totals.get("lines"), dict) else {}
    regions = totals.get("regions") if isinstance(totals.get("regions"), dict) else {}

    lines_total = _int(lines.get("count"))
    lines_covered = _int(lines.get("covered"))
    regions_total = _int(regions.get("count"))
    regions_covered = _int(regions.get("covered"))
    cov_edges = regions_covered or lines_covered
    return {
        "lines_total": lines_total,
        "lines_covered": lines_covered,
        "regions_total": regions_total,
        "regions_covered": regions_covered,
        "cov_edges": cov_edges,
    }


def collect_rust_llvm_cov_in_bwrap(
    binary_path: Path,
    corpus_dir: Path,
    *,
    dangerously_execute_created_code: bool = False,
    timeout_seconds: int = 30,
) -> dict[str, int]:
    """Collect Rust llvm-cov coverage for `binary_path` over `corpus_dir` inside zero-net bwrap.

    Refuses unless `dangerously_execute_created_code=True`. Returns all-zero counters if
    required tools or the binary are missing.
    """
    zeros = {
        "lines_total": 0,
        "lines_covered": 0,
        "regions_total": 0,
        "regions_covered": 0,
        "cov_edges": 0,
    }
    if not dangerously_execute_created_code:
        return zeros

    binary_path = Path(binary_path)
    corpus_dir = Path(corpus_dir)
    if not binary_path.is_file() or not corpus_dir.is_dir():
        return zeros

    if (
        shutil.which("bwrap") is None
        or shutil.which("llvm-profdata") is None
        or shutil.which("llvm-cov") is None
    ):
        return zeros

    with tempfile.TemporaryDirectory(prefix="fuzzer_llm_rust_cov_") as tmp:
        work_dir = Path(tmp)
        work_bin = work_dir / "target_bin"
        work_corpus = work_dir / "corpus"
        try:
            shutil.copy2(binary_path, work_bin)
            work_bin.chmod(work_bin.stat().st_mode | 0o111)
            _copy_tree(corpus_dir, work_corpus)
        except OSError:
            return zeros

        env = build_scrubbed_env(
            extra={
                "LLVM_PROFILE_FILE": "/work/cov_%p.profraw",
                "HOME": str(work_dir),
            }
        )
        policy = SandboxPolicy(
            timeout_seconds=timeout_seconds,
            allow_network=False,
        )

        # Run the target binary once per corpus file.
        for entry in sorted(work_corpus.rglob("*")):
            if not entry.is_file():
                continue
            rel = entry.relative_to(work_dir)
            argv = ["/work/target_bin", f"/work/{rel.as_posix()}"]
            bwrap_argv = build_bwrap_cmd(
                argv,
                work_dir=work_dir,
                env=env,
                policy=policy,
            )
            try:
                subprocess.run(
                    bwrap_argv,
                    cwd=str(work_dir),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=timeout_seconds,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError):
                continue

        profraw_files = sorted(work_dir.glob("cov_*.profraw"))
        if not profraw_files:
            return zeros

        # Merge profraw files inside bwrap.
        merge_argv = [
            "llvm-profdata",
            "merge",
            "-sparse",
            *[f"/work/{p.name}" for p in profraw_files],
            "-o",
            "/work/merged.profdata",
        ]
        merge_bwrap = build_bwrap_cmd(
            merge_argv,
            work_dir=work_dir,
            env=env,
            policy=policy,
        )
        try:
            subprocess.run(
                merge_bwrap,
                cwd=str(work_dir),
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return zeros

        merged = work_dir / "merged.profdata"
        if not merged.is_file():
            return zeros

        # Export coverage summary inside bwrap.
        export_argv = [
            "llvm-cov",
            "export",
            "--summary-only",
            "-instr-profile=/work/merged.profdata",
            "/work/target_bin",
        ]
        export_bwrap = build_bwrap_cmd(
            export_argv,
            work_dir=work_dir,
            env=env,
            policy=policy,
        )
        try:
            proc = subprocess.run(
                export_bwrap,
                cwd=str(work_dir),
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return zeros

        raw = proc.stdout or ""
        if not raw.strip():
            return zeros
        return parse_rust_llvm_cov_json(raw)


def minimize_rust_crash_in_bwrap(
    binary_path: Path,
    crash_file: Path,
    out_dir: Path,
    *,
    dangerously_execute_created_code: bool = False,
    timeout_seconds: int = 30,
) -> Path | None:
    """Minimize a crash input via libFuzzer inside zero-net bwrap.

    Refuses unless `dangerously_execute_created_code=True`. Returns the path to the minimized
    artifact if it is strictly smaller than the original; otherwise returns None.
    """
    if not dangerously_execute_created_code:
        return None

    binary_path = Path(binary_path)
    crash_file = Path(crash_file)
    out_dir = Path(out_dir)
    if not binary_path.is_file() or not crash_file.is_file():
        return None

    if shutil.which("bwrap") is None:
        return None

    out_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="fuzzer_llm_rust_minimize_") as tmp:
        work_dir = Path(tmp)
        work_bin = work_dir / "target_bin"
        work_crash = work_dir / "crash_input"
        try:
            shutil.copy2(binary_path, work_bin)
            work_bin.chmod(work_bin.stat().st_mode | 0o111)
            shutil.copy2(crash_file, work_crash)
        except OSError:
            return None

        env = build_scrubbed_env(
            extra={
                "HOME": str(work_dir),
                "LLVM_PROFILE_FILE": "/work/min_%p.profraw",
            }
        )
        policy = SandboxPolicy(
            timeout_seconds=timeout_seconds,
            allow_network=False,
        )
        argv = [
            "/work/target_bin",
            "/work/crash_input",
            "-minimize_crash=1",
            "-max_total_time=10",
            "-exact_artifact_path=/work/minimized.bin",
        ]
        bwrap_argv = build_bwrap_cmd(
            argv,
            work_dir=work_dir,
            env=env,
            policy=policy,
        )
        try:
            subprocess.run(
                bwrap_argv,
                cwd=str(work_dir),
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return None

        minimized = work_dir / "minimized.bin"
        if not minimized.is_file():
            return None

        try:
            original_size = crash_file.stat().st_size
            minimized_size = minimized.stat().st_size
        except OSError:
            return None
        if minimized_size >= original_size:
            return None

        dest = out_dir / f"min_{crash_file.name}"
        try:
            shutil.copy2(minimized, dest)
        except OSError:
            return None
        return dest


def _int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _nightly_toolchain_available() -> bool:
    rustup = shutil.which("rustup")
    if rustup is None:
        return False
    try:
        proc = subprocess.run(
            [rustup, "toolchain", "list"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0 and "nightly" in proc.stdout


def _copy_tree(src: Path, dst: Path) -> None:
    shutil.copytree(
        src,
        dst,
        ignore=shutil.ignore_patterns(".git", "target", "__pycache__"),
    )


def _as_text(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode(errors="replace")
    return value


def _tail(text: str, limit: int = _TAIL_LIMIT) -> str:
    if len(text) <= limit:
        return text
    return text[-limit:]


def _classify_output(output: str) -> str | None:
    for marker in _CRASH_MARKERS:
        if marker in output:
            return "crash_candidate"
    return None


def _first_marker_hit(output: str) -> str:
    for line in output.splitlines():
        if any(marker in line for marker in _CRASH_MARKERS):
            return line.strip()
    return ""


def _extract_crash_artifact(output: str) -> str:
    """Return an on-disk crash artifact path, never a bare artifact_prefix directory."""
    for line in output.splitlines():
        if "Test unit written to" not in line:
            continue
        candidate = line.split("Test unit written to", 1)[1].strip().strip("'\"")
        if candidate and Path(candidate).is_file():
            return candidate
    return ""


def _parse_libfuzzer_stats(output: str) -> dict[str, Any]:
    parsed: Any
    try:
        parsed = parse_libfuzzer_output(output)
    except TypeError:
        try:
            parsed = parse_libfuzzer_output(output=output)
        except TypeError:
            return {}
    if isinstance(parsed, dict):
        return dict(parsed)
    stats: dict[str, Any] = {}
    for key in (
        "cov_edges",
        "features",
        "execs",
        "exec_per_sec",
        "peak_rss_mb",
        "blind_warning",
        "crash_artifact",
    ):
        if hasattr(parsed, key):
            stats[key] = getattr(parsed, key)
    return stats