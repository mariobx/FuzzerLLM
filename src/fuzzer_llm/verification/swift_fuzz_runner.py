from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from fuzzer_llm.verification.sandbox import (
    SandboxPolicy,
    build_bwrap_cmd,
    build_scrubbed_env,
)
from fuzzer_llm.verification.smoke_runner import SmokeResult


def find_swift_fuzz_target(bundle_dir: Path) -> Path | None:
    candidates = [
        bundle_dir / "fuzz_target.swift",
        bundle_dir / "harness" / "fuzz_target.swift",
    ]
    for pattern in ("Sources/*/*.swift", "Sources/*.swift"):
        candidates.extend(sorted(bundle_dir.glob(pattern)))
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def parse_swift_crash_kind(stderr: str) -> str:
    if "ERROR: libFuzzer: timeout" in stderr or "ALARM: working on the last Unit" in stderr:
        return "timeout"
    if "stack-overflow" in stderr:
        return "stack_overflow"
    if "AddressSanitizer" in stderr:
        return "asan"
    if "Fatal error: Unexpectedly found nil" in stderr:
        return "force_unwrap"
    if "Unexpectedly found nil while unwrapping" in stderr:
        return "force_unwrap"
    if "Index out of range" in stderr:
        return "bounds_trap"
    if "Swift runtime failure: Index out of range" in stderr:
        return "bounds_trap"
    if "Arithmetic overflow" in stderr:
        return "integer_overflow"
    if "Division by zero" in stderr:
        return "integer_overflow"
    if "preconditionFailure" in stderr:
        return "fatal_error"
    if "assertionFailure" in stderr:
        return "fatal_error"
    if "Fatal error:" in stderr:
        return "fatal_error"
    return "unknown"


def parse_swift_package_manifest(src_dir: Path) -> dict[str, object]:
    manifest_path = src_dir / "Package.swift"
    result: dict[str, object] = {
        "present": manifest_path.is_file(),
        "name": "",
        "libraries": [],
        "targets": [],
        "swift_tools_version": "",
    }
    if not result["present"]:
        return result
    try:
        content = manifest_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return result

    version_match = re.search(r"//\s*swift-tools-version:\s*([0-9.]+)", content)
    if version_match:
        result["swift_tools_version"] = version_match.group(1)

    name_match = re.search(r"\bPackage\s*\(\s*name:\s*\"([^\"]+)\"", content, re.DOTALL)
    if name_match:
        result["name"] = name_match.group(1)

    lib_matches = re.findall(r"\.library\s*\(\s*name:\s*\"([^\"]+)\"", content, re.DOTALL)
    result["libraries"] = lib_matches

    target_matches = re.findall(
        r"\.(?:target|executableTarget|testTarget)\s*\(\s*name:\s*\"([^\"]+)\"",
        content,
        re.DOTALL,
    )
    result["targets"] = target_matches

    return result


def run_swift_smoke_in_bwrap(
    bundle_dir: Path,
    *,
    src_dir: Path | None = None,
    seconds: int = 5,
    timeout_seconds: int = 60,
    policy: SandboxPolicy | None = None,
) -> SmokeResult:
    target = find_swift_fuzz_target(bundle_dir)
    if target is None:
        return SmokeResult(
            status="compile_error",
            language="swift",
            bundle_dir=str(bundle_dir),
            sandbox_tier="bwrap",
            error_kind="missing_harness",
            error_summary="No Swift fuzz target found",
        )
    if shutil.which("swiftc") is None:
        diagnostics = []
        if src_dir is not None and (src_dir / "Package.swift").is_file():
            manifest = parse_swift_package_manifest(src_dir)
            diag_parts = [
                f"present={manifest['present']}",
                f"name={manifest['name']}",
                f"libraries={manifest['libraries']}",
                f"targets={manifest['targets']}",
                f"swift_tools_version={manifest['swift_tools_version']}",
            ]
            diagnostics.append(" ".join(diag_parts))
        return SmokeResult(
            status="unsupported_language",
            language="swift",
            bundle_dir=str(bundle_dir),
            sandbox_tier="bwrap",
            error_kind="missing_toolchain",
            error_summary="swiftc not installed",
            diagnostics=diagnostics,
        )
    if shutil.which("bwrap") is None:
        return SmokeResult(
            status="sandbox_unavailable",
            language="swift",
            bundle_dir=str(bundle_dir),
            sandbox_tier="none",
            error_kind="missing_bwrap",
            error_summary="bwrap not installed",
        )

    ro_binds: list[tuple[Path, str]] = []
    if src_dir is not None:
        resolved_src = src_dir.resolve()
        if resolved_src.is_dir():
            ro_binds.append((resolved_src, "/src"))

    env = build_scrubbed_env()
    work_dir = Path(tempfile.mkdtemp(prefix="swift_fuzz_"))
    fuzz_target = work_dir / "fuzz_target.swift"
    shutil.copy2(target, fuzz_target)

    compile_cmd = [
        "swiftc",
        "-sanitize=fuzzer,address",
        str(fuzz_target),
        "-o",
        "/work/fuzz_bin",
    ]
    compile_result = subprocess.run(
        compile_cmd,
        cwd=work_dir,
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
    )
    if compile_result.returncode != 0:
        stderr_tail = compile_result.stderr[-2000:]
        shutil.rmtree(work_dir, ignore_errors=True)
        return SmokeResult(
            status="compile_error",
            language="swift",
            bundle_dir=str(bundle_dir),
            sandbox_tier="bwrap",
            exit_code=compile_result.returncode,
            duration_seconds=0.0,
            error_kind="compile_error",
            error_summary="swiftc compilation failed",
            stderr_tail=stderr_tail,
        )

    fuzz_cmd = build_bwrap_cmd(
        [
            "/work/fuzz_bin",
            f"-max_total_time={seconds}",
            "-print_final_stats=1",
            "-artifact_prefix=/work/",
        ],
        work_dir=work_dir,
        read_only_binds=ro_binds,
        env=env,
        policy=policy,
    )

    start_time = time.monotonic()
    try:
        run_result = subprocess.run(
            fuzz_cmd,
            cwd=work_dir,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
        )
    except subprocess.TimeoutExpired:
        shutil.rmtree(work_dir, ignore_errors=True)
        return SmokeResult(
            status="timeout",
            language="swift",
            bundle_dir=str(bundle_dir),
            sandbox_tier="bwrap",
            exit_code=None,
            duration_seconds=time.monotonic() - start_time,
            error_kind="timeout",
            error_summary="Fuzz run timed out",
        )
    except OSError:
        shutil.rmtree(work_dir, ignore_errors=True)
        return SmokeResult(
            status="sandbox_unavailable",
            language="swift",
            bundle_dir=str(bundle_dir),
            sandbox_tier="bwrap",
            exit_code=None,
            duration_seconds=time.monotonic() - start_time,
            error_kind="os_error",
            error_summary="Failed to execute fuzz binary",
        )

    duration_seconds = time.monotonic() - start_time
    stderr = run_result.stderr
    stdout = run_result.stdout
    combined_output = stdout + "\n" + stderr

    cov_match = re.search(r"cov:(\d+)", combined_output)
    ft_match = re.search(r"ft:(\d+)", combined_output)
    exec_match = re.search(r"exec/s:([\d.]+)", combined_output)
    runs_match = re.search(r"stat::number_of_executed_units:(\d+)", combined_output)
    runs_match_stdout = re.search(r"runs:(\d+)", stdout)

    cov_edges = int(cov_match.group(1)) if cov_match else 0
    features = int(ft_match.group(1)) if ft_match else 0
    execs = int(runs_match.group(1)) if runs_match else (int(runs_match_stdout.group(1)) if runs_match_stdout else 0)
    exec_per_sec = float(exec_match.group(1)) if exec_match else 0.0

    artifact_path: Path | None = None
    for line in combined_output.splitlines():
        if "Test unit written to" in line:
            match = re.search(r"Test unit written to\s+(\S+)", line)
            if match:
                candidate = Path(match.group(1))
                if candidate.is_symlink():
                    continue
                try:
                    candidate.resolve().relative_to(work_dir.resolve())
                    artifact_path = candidate
                except (ValueError, OSError):
                    continue

    crash_kind = parse_swift_crash_kind(stderr)
    returncode = run_result.returncode

    if returncode != 0 or crash_kind != "unknown":
        return SmokeResult(
            status="crash_candidate",
            language="swift",
            bundle_dir=str(bundle_dir),
            sandbox_tier="bwrap",
            exit_code=returncode,
            duration_seconds=duration_seconds,
            execs=execs,
            exec_per_sec=exec_per_sec,
            cov_edges=cov_edges,
            features=features,
            new_units=0,
            slowest_unit_sec=0.0,
            peak_rss_mb=0,
            error_kind=crash_kind,
            error_summary=f"Swift crash detected: {crash_kind}",
            stdout_tail=stdout[-2000:],
            stderr_tail=stderr[-2000:],
            crash_artifact=str(artifact_path) if artifact_path else "",
        )

    if cov_edges > 0:
        status = "passed_with_cov"
    else:
        status = "passed_blind"
    blind_warning = cov_edges == 0

    return SmokeResult(
        status=status,
        language="swift",
        bundle_dir=str(bundle_dir),
        sandbox_tier="bwrap",
        exit_code=returncode,
        duration_seconds=duration_seconds,
        execs=execs,
        exec_per_sec=exec_per_sec,
        cov_edges=cov_edges,
        features=features,
        new_units=0,
        slowest_unit_sec=0.0,
        peak_rss_mb=0,
        blind_warning=blind_warning,
        stdout_tail=stdout[-2000:],
        stderr_tail=stderr[-2000:],
        crash_artifact=str(artifact_path) if artifact_path else "",
    )
