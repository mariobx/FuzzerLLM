from __future__ import annotations

import contextlib
import os
import re
import resource
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from fuzzer_llm.verification.sandbox import (
    SandboxPolicy,
    SandboxUnavailableError,
    build_bwrap_cmd,
    build_container_cmd,
    build_scrubbed_env,
    select_sandbox,
)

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


def parse_libfuzzer_output(output: str) -> dict[str, int | float | bool | str]:
    """Extract structured libFuzzer metrics from raw output."""
    result: dict[str, int | float | bool | str] = {
        "execs": 0,
        "exec_per_sec": 0.0,
        "new_units": 0,
        "slowest_unit_sec": 0.0,
        "peak_rss_mb": 0,
        "cov_edges": 0,
        "features": 0,
        "blind_warning": False,
        "crash_artifact": "",
    }

    execs_match = re.search(r"stat::number_of_executed_units:\s*(\d+)", output)
    if execs_match is None:
        done_match = re.search(r"Done (\d+) runs", output)
        if done_match is not None:
            result["execs"] = int(done_match.group(1))
    else:
        result["execs"] = int(execs_match.group(1))

    exec_rate_match = re.search(r"stat::average_exec_per_sec:\s*(\d+)", output)
    if exec_rate_match is None:
        exec_rate_match = re.search(r"exec/s:\s*(\d+)", output)
    if exec_rate_match is not None:
        result["exec_per_sec"] = float(exec_rate_match.group(1))

    new_units_match = re.search(r"stat::new_units_added:\s*(\d+)", output)
    if new_units_match is not None:
        result["new_units"] = int(new_units_match.group(1))

    slowest_match = re.search(r"stat::slowest_unit_time_sec:\s*(\d+(?:\.\d+)?)", output)
    if slowest_match is not None:
        result["slowest_unit_sec"] = float(slowest_match.group(1))

    rss_match = re.search(r"stat::peak_rss_mb:\s*(\d+)", output)
    if rss_match is not None:
        result["peak_rss_mb"] = int(rss_match.group(1))

    cov_matches = re.findall(r"\bcov:\s*(\d+)", output)
    if cov_matches:
        result["cov_edges"] = max(int(value) for value in cov_matches)

    feature_matches = re.findall(r"\bft:\s*(\d+)", output)
    if feature_matches:
        result["features"] = max(int(value) for value in feature_matches)

    result["blind_warning"] = "no interesting inputs were found so far" in output.lower()

    crash_match = re.search(r"Test unit written to (\S+)", output)
    if crash_match is not None:
        result["crash_artifact"] = crash_match.group(1)

    return result


def classify_python_smoke_result(
    exit_code: int | None,
    combined_output: str,
    *,
    timed_out: bool = False,
) -> tuple[SmokeStatus, str, str]:
    """Classify a Python smoke run into a SmokeStatus."""
    lines = combined_output.splitlines()

    for line in lines:
        if "ParseDictionaryFile: error" in line:
            return "dict_error", "ParseDictionaryFile", line.strip()

    if timed_out or "libFuzzer: timeout" in combined_output or "ALARM: working on the last Unit" in combined_output:
        if timed_out:
            return "timeout", "timeout", "wall/unit timeout"
        for line in lines:
            if "libFuzzer: timeout" in line or "ALARM: working on the last Unit" in line:
                return "timeout", "timeout", line.strip()

    for line in lines:
        if "out-of-memory" in line or "MemoryError" in line:
            return "oom", "oom", line.strip()

    for line in lines:
        if "SyntaxError" in line or "IndentationError" in line:
            return "compile_error", "SyntaxError", line.strip()

    runtime_exceptions = (
        "NameError",
        "ImportError",
        "ModuleNotFoundError",
        "AttributeError",
        "TypeError",
    )
    for line in lines:
        for exc_name in runtime_exceptions:
            if exc_name in line:
                return "runtime_error", exc_name, line.strip()

    for line in lines:
        if "AssertionError" in line:
            return "oracle_failure", "AssertionError", line.strip()

    if exit_code not in (0, None):
        if "Uncaught Python exception" in combined_output:
            exc_line = ""
            for idx, line in enumerate(lines):
                if "Uncaught Python exception" in line:
                    for nxt in lines[idx + 1 : idx + 6]:
                        stripped = nxt.strip()
                        if stripped and not stripped.startswith("Traceback"):
                            exc_line = stripped
                            break
                    if not exc_line:
                        exc_line = line.strip()
                    break
            exc_kind = exc_line.split(":", 1)[0].strip() if ":" in exc_line else "exception"
            if not exc_kind.isidentifier():
                exc_kind = "exception"
            return "crash_candidate", exc_kind, exc_line
        for line in reversed(lines):
            if line.strip():
                return "runtime_error", f"exit_{exit_code}", line.strip()

    if "no interesting inputs were found so far" in combined_output and parse_libfuzzer_output(combined_output)["new_units"] == 0:
        return "passed_blind", "", "zero coverage growth (check instrument_imports order)"

    return "passed_with_cov", "", ""


def _build_python_env(
    *,
    src_dir: Path | None,
    site_packages: Path | None,
) -> dict[str, str]:
    extra: dict[str, str] = {"PYTHONDONTWRITEBYTECODE": "1"}
    py_parts: list[str] = []
    if site_packages is not None:
        py_parts.append(str(site_packages))
    if src_dir is not None:
        py_parts.append(str(src_dir))
    if py_parts:
        extra["PYTHONPATH"] = os.pathsep.join(py_parts)
    return build_scrubbed_env(extra)


def _apply_rlimits(policy: SandboxPolicy) -> None:
    """Apply POSIX resource caps inside the child process before exec."""
    cpu = max(1, int(policy.timeout_seconds) + 2)
    mem_bytes = max(64, int(policy.max_memory_mb)) * 1024 * 1024
    fsize_bytes = max(4, int(policy.max_file_size_mb)) * 1024 * 1024
    for lim, val in (
        (resource.RLIMIT_CPU, (cpu, cpu)),
        (resource.RLIMIT_AS, (mem_bytes, mem_bytes)),
        (resource.RLIMIT_NPROC, (max(8, int(policy.max_procs)), max(8, int(policy.max_procs)))),
        (resource.RLIMIT_FSIZE, (fsize_bytes, fsize_bytes)),
        (resource.RLIMIT_CORE, (0, 0)),
    ):
        with contextlib.suppress(ValueError, OSError):
            resource.setrlimit(lim, val)


def _is_under_system_dirs(path: Path) -> bool:
    s = str(path.resolve())
    return any(s == p or s.startswith(p + "/") for p in ("/usr", "/lib", "/lib64", "/bin", "/sbin"))


def _venv_root(python_bin: str) -> Path | None:
    p = Path(python_bin)
    if not p.is_absolute():
        resolved = shutil.which(python_bin)
        if not resolved:
            return None
        p = Path(resolved)
    # Check standard venv layout (<venv>/bin/python*)
    if p.parent.name == "bin" and (p.parent.parent / "pyvenv.cfg").is_file():
        return p.parent.parent.resolve()
    return None


def _decode_output(val: str | bytes | None) -> str:
    if val is None:
        return ""
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace")
    return val


def _persist_crash_artifact(tmp_dir: Path, bundle_dir: Path, raw_artifact: str) -> str:
    """Copy a sandbox crash artifact out of tmp_dir into bundle_dir/crashes/ before cleanup."""
    if not raw_artifact:
        return ""
    name = Path(raw_artifact).name
    src = tmp_dir / name
    if not src.is_file():
        return raw_artifact
    dest_dir = bundle_dir / "crashes"
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / name
    shutil.copy2(src, dest)
    return str(dest)


def _find_site_packages(python_bin: str) -> Path | None:
    try:
        result = subprocess.run(
            [python_bin, "-c", "import site; print(site.getsitepackages()[0])"],
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    candidate = result.stdout.strip()
    if candidate and Path(candidate).is_dir():
        return Path(candidate)
    return None


def _classify_c_smoke_result(
    exit_code: int | None,
    combined_output: str,
    *,
    timed_out: bool = False,
) -> tuple[SmokeStatus, str, str]:
    lines = combined_output.splitlines()
    for line in lines:
        if "ParseDictionaryFile: error" in line:
            return "dict_error", "ParseDictionaryFile", line.strip()
    if timed_out or "libFuzzer: timeout" in combined_output or "ALARM: working on the last Unit" in combined_output:
        return "timeout", "timeout", "wall/unit timeout"
    for marker, kind in (
        ("ERROR: AddressSanitizer:", "AddressSanitizer"),
        ("ERROR: LeakSanitizer:", "LeakSanitizer"),
        ("runtime error:", "UBSan"),
        ("SUMMARY: UndefinedBehaviorSanitizer:", "UBSan"),
        ("ERROR: libFuzzer: deadly signal", "deadly_signal"),
    ):
        for line in lines:
            if marker in line:
                return "crash_candidate", kind, line.strip()
    if "error:" in combined_output and exit_code not in (0, None):
        for line in lines:
            if "error:" in line:
                return "compile_error", "compile_error", line.strip()
    if exit_code not in (0, None):
        for line in reversed(lines):
            if line.strip():
                return "crash_candidate", f"exit_{exit_code}", line.strip()
    return "passed_with_cov", "", ""


def _run_c_smoke_in_sandbox(
    bundle_dir: Path,
    *,
    language: str,
    src_dir: Path | None,
    seconds: int,
    max_len: int,
    sandbox_tier: str,
    policy: SandboxPolicy,
    use_dict: bool,
    max_tail_chars: int,
) -> SmokeResult:
    harness_name = "fuzz_target.cc" if language == "cpp" else "fuzz_target.c"
    harness_path = bundle_dir / harness_name
    if not harness_path.is_file():
        return SmokeResult(
            status="compile_error",
            language=language,
            bundle_dir=str(bundle_dir),
            sandbox_tier=sandbox_tier,
            error_kind="missing_harness",
            error_summary=f"Missing {harness_name}",
        )
    compiler = "clang++" if language == "cpp" else "clang"
    if shutil.which(compiler) is None:
        return SmokeResult(
            status="unsupported_language",
            language=language,
            bundle_dir=str(bundle_dir),
            sandbox_tier=sandbox_tier,
            error_summary=f"Compiler {compiler!r} not installed on host.",
        )
    with tempfile.TemporaryDirectory(prefix="fuzzerllm-csmoke-") as tmp_str:
        tmp_dir = Path(tmp_str)
        corpus_dir = tmp_dir / "corpus"
        corpus_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(harness_path, tmp_dir / harness_name)
        seeds_dir = bundle_dir / "seeds"
        if seeds_dir.is_dir():
            for sf in seeds_dir.iterdir():
                if sf.is_file():
                    shutil.copy2(sf, corpus_dir / sf.name)
        dict_path: Path | None = None
        if use_dict and (bundle_dir / "fuzz.dict").is_file():
            dict_path = tmp_dir / "fuzz.dict"
            shutil.copy2(bundle_dir / "fuzz.dict", dict_path)

        from fuzzer_llm.verification.c_compile_helper import (
            build_c_compile_argv,
            suggest_retry_flags,
        )

        ro_binds: list[tuple[Path, str]] = []
        if src_dir is not None and src_dir.is_dir():
            ro_binds.append((src_dir.resolve(), "/src"))

        in_sb = sandbox_tier != "rlimit-unsandboxed"
        bin_path = "/work/fuzz_bin" if in_sb else str(tmp_dir / "fuzz_bin")
        h_arg = f"/work/{harness_name}" if in_sb else str(tmp_dir / harness_name)
        c_arg = "/work/corpus" if in_sb else str(corpus_dir)
        art_arg = "/work/" if in_sb else f"{tmp_dir}/"

        compile_argv = build_c_compile_argv(
            compiler=compiler,
            harness_arg=h_arg,
            out_bin_arg=bin_path,
            src_dir=src_dir if src_dir is not None and src_dir.is_dir() else None,
            language=language,
            in_sandbox=in_sb,
        )
        env = build_scrubbed_env()
        t0 = time.monotonic()

        def _wrap(argv: list[str]) -> list[str]:
            if sandbox_tier == "bwrap":
                return build_bwrap_cmd(argv, work_dir=tmp_dir, read_only_binds=ro_binds, env=env, policy=policy)
            if sandbox_tier in ("incus", "docker", "podman"):
                return build_container_cmd(sandbox_tier, argv, work_dir=tmp_dir, read_only_binds=ro_binds, env=env, policy=policy)  # type: ignore[arg-type]
            return argv

        if sandbox_tier == "rlimit-unsandboxed" and not policy.allow_unsandboxed:
            return SmokeResult(
                status="sandbox_unavailable",
                language=language,
                bundle_dir=str(bundle_dir),
                sandbox_tier=sandbox_tier,
                error_summary="Refusing unsandboxed C execution without allow_unsandboxed=True.",
            )

        try:
            cproc = subprocess.run(
                _wrap(compile_argv),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
                env=build_scrubbed_env() if sandbox_tier == "rlimit-unsandboxed" else None,
                preexec_fn=(lambda: _apply_rlimits(policy)) if sandbox_tier == "rlimit-unsandboxed" and os.name == "posix" else None,
            )
            if cproc.returncode != 0:
                retry_flags = suggest_retry_flags(_decode_output(cproc.stderr), [])
                if retry_flags:
                    retry_argv = build_c_compile_argv(
                        compiler=compiler,
                        harness_arg=h_arg,
                        out_bin_arg=bin_path,
                        src_dir=src_dir if src_dir is not None and src_dir.is_dir() else None,
                        language=language,
                        in_sandbox=in_sb,
                        extra_link_flags=retry_flags,
                    )
                    cproc = subprocess.run(
                        _wrap(retry_argv),
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                        timeout=60,
                        check=False,
                        env=build_scrubbed_env() if sandbox_tier == "rlimit-unsandboxed" else None,
                        preexec_fn=(lambda: _apply_rlimits(policy)) if sandbox_tier == "rlimit-unsandboxed" and os.name == "posix" else None,
                    )
        except (subprocess.TimeoutExpired, OSError):
            return SmokeResult(
                status="compile_error",
                language=language,
                bundle_dir=str(bundle_dir),
                sandbox_tier=sandbox_tier,
                error_kind="compile_error",
                error_summary="Compile step failed with timeout or OS error.",
            )

        if cproc.returncode != 0:
            comb = _decode_output(cproc.stdout) + "\n" + _decode_output(cproc.stderr)
            st, ek, es = _classify_c_smoke_result(cproc.returncode, comb)
            return SmokeResult(
                status="compile_error" if st != "dict_error" else st,
                language=language,
                bundle_dir=str(bundle_dir),
                sandbox_tier=sandbox_tier,
                exit_code=cproc.returncode,
                duration_seconds=round(time.monotonic() - t0, 3),
                error_kind=ek or "compile_error",
                error_summary=es,
                stdout_tail=_decode_output(cproc.stdout)[-max_tail_chars:],
                stderr_tail=_decode_output(cproc.stderr)[-max_tail_chars:],
            )

        run_argv = [
            bin_path,
            c_arg,
            f"-max_total_time={seconds}",
            f"-timeout={max(2, min(seconds, 5))}",
            f"-max_len={max_len}",
            f"-artifact_prefix={art_arg}",
            "-print_final_stats=1",
        ]
        if dict_path is not None:
            d_arg = "/work/fuzz.dict" if sandbox_tier != "rlimit-unsandboxed" else str(dict_path)
            run_argv.append(f"-dict={d_arg}")
        try:
            rproc = subprocess.run(
                _wrap(run_argv),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=seconds + 10,
                check=False,
            )
            exit_code = rproc.returncode
            out, err = _decode_output(rproc.stdout), _decode_output(rproc.stderr)
            timed_out = False
        except subprocess.TimeoutExpired as exc:
            exit_code, timed_out = None, True
            out, err = _decode_output(exc.stdout), _decode_output(exc.stderr)
        comb = out + "\n" + err
        parsed = parse_libfuzzer_output(comb)
        st, ek, es = _classify_c_smoke_result(exit_code, comb, timed_out=timed_out)
        persisted_crash = _persist_crash_artifact(tmp_dir, bundle_dir, str(parsed["crash_artifact"]))
        return SmokeResult(
            status=st,
            language=language,
            bundle_dir=str(bundle_dir),
            sandbox_tier=sandbox_tier,
            exit_code=exit_code,
            duration_seconds=round(time.monotonic() - t0, 3),
            execs=int(parsed["execs"]),
            exec_per_sec=float(parsed["exec_per_sec"]),
            cov_edges=int(parsed["cov_edges"]),
            features=int(parsed["features"]),
            new_units=int(parsed["new_units"]),
            slowest_unit_sec=float(parsed["slowest_unit_sec"]),
            peak_rss_mb=int(parsed["peak_rss_mb"]),
            blind_warning=bool(parsed["blind_warning"]),
            error_kind=ek,
            error_summary=es,
            crash_artifact=persisted_crash,
            stdout_tail=out[-max_tail_chars:],
            stderr_tail=err[-max_tail_chars:],
        )


def run_smoke_verification(
    bundle_dir: Path,
    *,
    language: str = "python",
    src_dir: Path | None = None,
    python_bin: str | None = None,
    seconds: int = 5,
    max_len: int = 4096,
    sandbox_mode: str = "auto",
    policy: SandboxPolicy | None = None,
    use_dict: bool = True,
    max_tail_chars: int = 4000,
) -> SmokeResult:
    """Run a bounded smoke verification for a generated fuzz harness."""
    if policy is None:
        policy = SandboxPolicy()

    bundle_dir = Path(bundle_dir)
    diagnostics: list[str] = []

    try:
        sandbox_info = select_sandbox(
            sandbox_mode,
            allow_unsandboxed=policy.allow_unsandboxed,
        )
    except SandboxUnavailableError as exc:
        return SmokeResult(
            status="sandbox_unavailable",
            language=language,
            bundle_dir=str(bundle_dir),
            sandbox_tier=str(sandbox_info.tier) if "sandbox_info" in locals() else "unknown",
            error_kind="sandbox_unavailable",
            error_summary=str(exc),
            diagnostics=[exc.install_guide],
        )

    sandbox_tier = sandbox_info.tier
    exit_code: int | None = None
    duration_seconds = 0.0
    execs = 0
    exec_per_sec = 0.0
    cov_edges = 0
    features = 0
    new_units = 0
    slowest_unit_sec = 0.0
    peak_rss_mb = 0
    blind_warning = False
    error_kind = ""
    error_summary = ""
    crash_artifact = ""
    stdout_tail = ""
    stderr_tail = ""

    if language == "python":
        harness_path = bundle_dir / "atheris_harness.py"
        if not harness_path.is_file():
            return SmokeResult(
                status="compile_error",
                language=language,
                bundle_dir=str(bundle_dir),
                sandbox_tier=sandbox_tier,
                error_kind="compile_error",
                error_summary=f"Missing harness: {harness_path}",
                diagnostics=[f"Expected {harness_path} to exist."],
            )

        with tempfile.TemporaryDirectory(prefix="fuzzerllm-smoke-") as tmp_str:
            tmp_dir = Path(tmp_str)
            corpus_dir = tmp_dir / "corpus"
            corpus_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(harness_path, tmp_dir / "atheris_harness.py")
            seeds_dir = bundle_dir / "seeds"
            if seeds_dir.is_dir():
                for seed_file in seeds_dir.iterdir():
                    if seed_file.is_file():
                        shutil.copy2(seed_file, corpus_dir / seed_file.name)
            dict_path: Path | None = None
            if use_dict:
                candidate_dict = bundle_dir / "fuzz.dict"
                if candidate_dict.is_file():
                    dict_path = tmp_dir / "fuzz.dict"
                    shutil.copy2(candidate_dict, dict_path)

            chosen_py = python_bin or sys.executable
            read_only_binds: list[tuple[Path, str]] = []
            if src_dir is not None and src_dir.is_dir():
                read_only_binds.append((src_dir.resolve(), "/src"))

            site_packages: Path | None = None
            py_in_sandbox = chosen_py
            if sandbox_tier == "bwrap":
                vroot = _venv_root(chosen_py)
                if vroot is not None and not _is_under_system_dirs(vroot):
                    # Bind venv read-only at its own path so pyvenv.cfg/shebangs resolve cleanly.
                    read_only_binds.append((vroot, str(vroot)))
                resolved_py = Path(chosen_py).resolve()
                py_prefix = resolved_py.parent.parent
                if py_prefix.is_dir() and not _is_under_system_dirs(py_prefix) and (vroot is None or not py_prefix.is_relative_to(vroot)):
                    read_only_binds.append((py_prefix, str(py_prefix)))
                site_packages = _find_site_packages(chosen_py)
                if site_packages is not None and not _is_under_system_dirs(site_packages) and (vroot is None or not site_packages.resolve().is_relative_to(vroot)):
                    read_only_binds.append((site_packages.resolve(), str(site_packages.resolve())))
                py_in_sandbox = chosen_py if (vroot is not None or _is_under_system_dirs(Path(chosen_py))) else "python3"
            elif sandbox_tier in ("incus", "docker", "podman"):
                py_in_sandbox = "python3"

            harness_arg = "/work/atheris_harness.py" if sandbox_tier != "rlimit-unsandboxed" else str(tmp_dir / "atheris_harness.py")
            corpus_arg = "/work/corpus" if sandbox_tier != "rlimit-unsandboxed" else str(corpus_dir)
            artifact_prefix = "/work/" if sandbox_tier != "rlimit-unsandboxed" else f"{tmp_dir}/"
            argv: list[str] = [
                py_in_sandbox,
                "-s",
                harness_arg,
                corpus_arg,
                f"-max_total_time={seconds}",
                f"-timeout={max(2, min(seconds, 5))}",
                f"-max_len={max_len}",
                f"-artifact_prefix={artifact_prefix}",
                "-print_final_stats=1",
            ]
            if dict_path is not None:
                dict_arg = "/work/fuzz.dict" if sandbox_tier != "rlimit-unsandboxed" else str(dict_path)
                argv.append(f"-dict={dict_arg}")

            env = _build_python_env(
                src_dir=(Path("/src") if sandbox_tier != "rlimit-unsandboxed" else src_dir.resolve()) if src_dir is not None and src_dir.exists() else None,
                site_packages=site_packages if sandbox_tier == "bwrap" else None,
            )

            if sandbox_tier == "bwrap":
                cmd = build_bwrap_cmd(
                    argv,
                    work_dir=tmp_dir,
                    read_only_binds=read_only_binds,
                    env=env,
                    policy=policy,
                )
            elif sandbox_tier in ("incus", "docker", "podman"):
                cmd = build_container_cmd(
                    sandbox_tier,
                    argv,
                    work_dir=tmp_dir,
                    read_only_binds=read_only_binds,
                    env=env,
                    policy=policy,
                )
            else:
                if not policy.allow_unsandboxed:
                    return SmokeResult(
                        status="sandbox_unavailable",
                        language=language,
                        bundle_dir=str(bundle_dir),
                        sandbox_tier=sandbox_tier,
                        error_kind="sandbox_unavailable",
                        error_summary="Refusing unsandboxed execution without allow_unsandboxed=True.",
                    )
                cmd = argv

            t0 = time.monotonic()
            use_rlimits = os.name == "posix" and sandbox_tier == "rlimit-unsandboxed"
            try:
                completed = subprocess.run(
                    cmd,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=seconds + 5,
                    env=env if sandbox_tier == "rlimit-unsandboxed" else None,
                    cwd=str(tmp_dir) if sandbox_tier == "rlimit-unsandboxed" else None,
                    preexec_fn=(lambda: _apply_rlimits(policy)) if use_rlimits else None,
                )
                exit_code = completed.returncode
                stdout = _decode_output(completed.stdout)
                stderr = _decode_output(completed.stderr)
                timed_out = False
            except subprocess.TimeoutExpired as exc:
                exit_code = None
                stdout = _decode_output(exc.stdout)
                stderr = _decode_output(exc.stderr)
                timed_out = True
            duration_seconds = round(time.monotonic() - t0, 3)

            combined_output = stdout + "\n" + stderr
            parsed = parse_libfuzzer_output(combined_output)
            execs = int(parsed["execs"])
            exec_per_sec = float(parsed["exec_per_sec"])
            cov_edges = int(parsed["cov_edges"])
            features = int(parsed["features"])
            new_units = int(parsed["new_units"])
            slowest_unit_sec = float(parsed["slowest_unit_sec"])
            peak_rss_mb = int(parsed["peak_rss_mb"])
            blind_warning = bool(parsed["blind_warning"])
            crash_artifact = _persist_crash_artifact(tmp_dir, bundle_dir, str(parsed["crash_artifact"]))

            stdout_tail = stdout[-max_tail_chars:]
            stderr_tail = stderr[-max_tail_chars:]

            status, error_kind, error_summary = classify_python_smoke_result(
                exit_code,
                combined_output,
                timed_out=timed_out,
            )

            return SmokeResult(
                status=status,
                language=language,
                bundle_dir=str(bundle_dir),
                sandbox_tier=sandbox_tier,
                exit_code=exit_code,
                duration_seconds=duration_seconds,
                execs=execs,
                exec_per_sec=exec_per_sec,
                cov_edges=cov_edges,
                features=features,
                new_units=new_units,
                slowest_unit_sec=slowest_unit_sec,
                peak_rss_mb=peak_rss_mb,
                blind_warning=blind_warning,
                error_kind=error_kind,
                error_summary=error_summary,
                crash_artifact=crash_artifact,
                stdout_tail=stdout_tail,
                stderr_tail=stderr_tail,
                diagnostics=diagnostics,
            )

    if language in ("c", "cpp"):
        return _run_c_smoke_in_sandbox(
            bundle_dir,
            language=language,
            src_dir=src_dir,
            seconds=seconds,
            max_len=max_len,
            sandbox_tier=sandbox_tier,
            policy=policy,
            use_dict=use_dict,
            max_tail_chars=max_tail_chars,
        )

    if language in ("js", "javascript"):
        from fuzzer_llm.verification.js_rust_smoke import run_js_smoke_in_bwrap

        return run_js_smoke_in_bwrap(
            bundle_dir,
            src_dir=src_dir,
            timeout_seconds=max(4, seconds),
            policy=policy,
        )

    if language == "rust":
        from fuzzer_llm.verification.js_rust_smoke import run_rust_smoke_in_bwrap

        return run_rust_smoke_in_bwrap(
            bundle_dir,
            src_dir=src_dir,
            timeout_seconds=max(10, seconds * 2),
            policy=policy,
        )

    if language in ("ts", "typescript"):
        from fuzzer_llm.verification.js_ts_fuzz_runner import run_ts_smoke_in_bwrap

        return run_ts_smoke_in_bwrap(
            bundle_dir,
            src_dir=src_dir,
            timeout_seconds=max(10, seconds * 2),
            policy=policy,
        )

    if language == "go":
        if src_dir is not None and src_dir.is_dir():
            from fuzzer_llm.verification.go_fuzz_runner import run_go_fuzz_in_bwrap

            return run_go_fuzz_in_bwrap(
                bundle_dir,
                src_dir,
                seconds=seconds,
                policy=policy,
            )
        return SmokeResult(
            status="compile_error",
            language=language,
            bundle_dir=str(bundle_dir),
            sandbox_tier=sandbox_tier,
            error_kind="missing_src_dir",
            error_summary="Go smoke verification requires --src-dir",
        )

    if language == "kotlin":
        from fuzzer_llm.verification.kotlin_fuzz_runner import run_kotlin_smoke_in_bwrap

        return run_kotlin_smoke_in_bwrap(
            bundle_dir,
            src_dir=src_dir,
            timeout_seconds=max(15, seconds * 3),
            policy=policy,
        )

    if language == "swift":
        from fuzzer_llm.verification.swift_fuzz_runner import run_swift_smoke_in_bwrap

        return run_swift_smoke_in_bwrap(
            bundle_dir,
            src_dir=src_dir,
            seconds=seconds,
            timeout_seconds=max(15, seconds * 3),
            policy=policy,
        )

    return SmokeResult(
        status="unsupported_language",
        language=language,
        bundle_dir=str(bundle_dir),
        sandbox_tier=sandbox_tier,
        diagnostics=[
            f"Language {language!r} is not supported for smoke verification.",
            "No built binary or interpreter wrapper is available.",
        ],
    )
