from __future__ import annotations

import inspect
import os
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import fields as dataclass_fields
from dataclasses import is_dataclass
from pathlib import Path
from typing import Any

from fuzzer_llm.verification.js_rust_smoke import run_rust_smoke_in_bwrap
from fuzzer_llm.verification.sandbox import SandboxPolicy, build_bwrap_cmd
from fuzzer_llm.verification.smoke_runner import (
    SmokeResult,
    parse_libfuzzer_output,
)

__all__ = ["find_rust_fuzz_target", "run_rust_cargo_fuzz_in_bwrap"]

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

_ARTIFACT_PREFIX_RE = re.compile(r"artifact_prefix='(?P<prefix>[^']+)'")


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
    rustup_home = Path(os.environ.get("RUSTUP_HOME", str(Path.home() / ".rustup"))).expanduser()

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
        return _with_note(
            run_rust_smoke_in_bwrap(bundle_dir, src_dir=src_dir, policy=policy),
            note,
        )

    target_name, _target_path = target
    with tempfile.TemporaryDirectory(prefix="fuzzer_llm_cargo_fuzz_") as tmp:
        work_dir = Path(tmp)
        crate_dir = work_dir / "crate"
        _copy_tree(src_dir, crate_dir)
        _copy_tree(bundle_dir / "fuzz", crate_dir / "fuzz")

        corpus_dir = crate_dir / "fuzz" / "corpus" / target_name
        corpus_dir.mkdir(parents=True, exist_ok=True)
        seeds_dir = bundle_dir / "seeds"
        if seeds_dir.is_dir():
            _copy_tree(seeds_dir, corpus_dir)

        env = dict(os.environ)
        env["CARGO_HOME"] = str(cargo_home)
        env["RUSTUP_HOME"] = str(rustup_home)
        env["HOME"] = str(work_dir)
        env["CARGO_NET_OFFLINE"] = "true"
        env["PATH"] = str(cargo_home / "bin") + os.pathsep + env.get("PATH", os.defpath)

        ro_binds = [(cargo_home, str(cargo_home)), (rustup_home, str(rustup_home))]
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
        bwrap_argv = _build_bwrap_argv(argv, policy, crate_dir, ro_binds, env)

        start = time.monotonic()
        timed_out = False
        stdout = ""
        stderr = ""
        exit_code = 0
        try:
            completed = subprocess.run(
                bwrap_argv,
                cwd=str(crate_dir),
                env=env,
                capture_output=True,
                text=True,
                timeout=max(30, seconds + 30),
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            stdout = _as_text(exc.stdout)
            stderr = _as_text(exc.stderr)
            exit_code = -9
        except OSError as exc:
            note = f"cargo-fuzz launch failed ({exc}); fell back to rustc smoke check"
            return _with_note(
                run_rust_smoke_in_bwrap(bundle_dir, src_dir=src_dir, policy=policy),
                note,
            )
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
            return _with_note(
                run_rust_smoke_in_bwrap(bundle_dir, src_dir=src_dir, policy=policy),
                note,
            )

        stats = _parse_libfuzzer_stats(output)
        classification = _classify_output(output)
        crash_artifact = stats.get("crash_artifact") or _extract_artifact(output)

        values: dict[str, Any] = {
            "passed": classification is None and (exit_code == 0 or timed_out),
            "runner": "cargo-fuzz",
            "exit_code": exit_code,
            "stdout": stdout,
            "stderr": stderr,
            "duration_s": round(duration_s, 3),
            "cov_edges": stats.get("cov_edges"),
            "features": stats.get("features"),
            "execs": stats.get("execs"),
            "exec_per_sec": stats.get("exec_per_sec"),
            "peak_rss_mb": stats.get("peak_rss_mb"),
            "blind_warning": stats.get("blind_warning"),
            "crash_artifact": crash_artifact,
            "timed_out": timed_out,
            "note": "",
        }
        if classification is not None:
            values["classification"] = classification
        return _make_smoke_result(**values)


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


def _classify_output(output: str) -> str | None:
    for marker in _CRASH_MARKERS:
        if marker in output:
            return "crash_candidate"
    return None


def _extract_artifact(output: str) -> str | None:
    for line in output.splitlines():
        if "Test unit written to" in line:
            return line.split("Test unit written to", 1)[1].strip().strip("'\"")
    match = _ARTIFACT_PREFIX_RE.search(output)
    if match is not None:
        return match.group("prefix")
    return None


def _parse_libfuzzer_stats(output: str) -> dict[str, Any]:
    try:
        signature = inspect.signature(parse_libfuzzer_output)
        first_param = next(iter(signature.parameters), None)
        if first_param in {"output", "text", "log", "data", "stdout", "s"}:
            parsed = parse_libfuzzer_output(**{first_param: output})
        else:
            parsed = parse_libfuzzer_output(output)
    except (TypeError, ValueError):
        parsed = parse_libfuzzer_output(output)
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


def _build_bwrap_argv(
    argv: list[str],
    policy: SandboxPolicy | None,
    cwd: Path,
    ro_binds: list[tuple[Path, str]],
    env: dict[str, str],
) -> list[str]:
    candidates: dict[str, Any] = {
        "cmd": argv,
        "argv": argv,
        "args": argv,
        "command": argv,
        "command_line": argv,
        "policy": policy,
        "cwd": cwd,
        "workdir": cwd,
        "ro_binds": ro_binds,
        "readonly_binds": ro_binds,
        "extra_ro_binds": ro_binds,
        "binds": [],
        "env": env,
        "env_overrides": env,
        "extra_env": env,
        "home": cwd,
    }
    try:
        signature = inspect.signature(build_bwrap_cmd)
    except (TypeError, ValueError):
        return list(build_bwrap_cmd(argv))
    parameters = signature.parameters
    if any(param.kind is inspect.Parameter.VAR_KEYWORD for param in parameters.values()):
        kwargs = {
            key: candidates[key] for key in ("cmd", "policy", "cwd", "ro_binds", "env")
        }
        return list(build_bwrap_cmd(**kwargs))
    kwargs = {name: candidates[name] for name in parameters if name in candidates}
    return list(build_bwrap_cmd(**kwargs))


def _with_note(result: SmokeResult, note: str) -> SmokeResult:
    """Attach a diagnostic note to a SmokeResult."""
    if is_dataclass(result):
        # We can't easily mutate dataclasses if they are frozen, but SmokeResult is not.
        # However, to be safe and clean, we use the field-based approach.
        for field in dataclass_fields(result):
            if field.name == "note":
                result.note = note
                break
        return result
    return result


def _make_smoke_result(**kwargs: Any) -> SmokeResult:
    """Helper to instantiate SmokeResult from dict."""
    return SmokeResult(**kwargs)
