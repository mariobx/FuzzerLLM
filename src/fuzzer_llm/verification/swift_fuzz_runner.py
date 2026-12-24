from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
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
        bundle_dir / "Sources",
    ]
    if candidates[2].is_dir():
        candidates.append(candidates[2])
    for pattern in ("fuzz_*.swift",):
        candidates.extend(sorted(bundle_dir.glob(pattern)))
        candidates.extend(sorted((bundle_dir / "harness").glob(pattern)))
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def parse_swift_crash_kind(stderr: str) -> str:
    if "stack-overflow" in stderr:
        return "stack_overflow"
    if "AddressSanitizer" in stderr:
        return "asan"
    if "alarm" in stderr or "timeout" in stderr:
        return "timeout"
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
    if "Fatal error:" in stderr:
        return "fatal_error"
    if "preconditionFailure" in stderr:
        return "fatal_error"
    if "assertionFailure" in stderr:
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

    # 1. swift-tools-version
    version_match = re.search(r"//\s*swift-tools-version:\s*([0-9.]+)", content)
    if version_match:
        result["swift_tools_version"] = version_match.group(1)

    # 2. Package name
    name_match = re.search(r"\bPackage\s*\(\s*name:\s*\"([^\"]+)\"", content, re.DOTALL)
    if name_match:
        result["name"] = name_match.group(1)

    # 3. Libraries
    lib_matches = re.findall(r"\.library\s*\(\s*name:\s*\"([^\"]+)\"", content, re.DOTALL)
    result["libraries"] = lib_matches

    # 4. Targets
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
            # Include name and non-empty lists in diagnostics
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
    with tempfile.TemporaryDirectory() as tmp:
        work_dir = Path(tmp)
        fuzz_target = work_dir / "fuzz_target.swift"
        shutil.copy2(target, fuzz_target)
        ro_binds: list[tuple[Path, str]] = []
        if src_dir is not None:
            ro_binds.append((src_dir, "/src"))
        env = build_scrubbed_env()
        cmd = build_bwrap_cmd(
            [
                "/work/fuzz_bin",
                f"-max_total_time={seconds}",
                "-print_final_stats=1",
            ],
            work_dir=work_dir,
            read_only_binds=ro_binds,
            env=env,
            policy=policy,
        )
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
        run_result = subprocess.run(
            cmd,
            cwd=work_dir,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
        )
        stderr = run_result.stderr
        stdout = run_result.stdout
        cov_match = re.search(r"cov:(\d+)", stdout)
        ft_match = re.search(r"ft:(\d+)", stdout)
        exec_match = re.search(r"exec/s:([\d.]+)", stdout)
        runs_match = re.search(r"runs:(\d+)", stdout)
        cov_edges = int(cov_match.group(1)) if cov_match else 0
        features = int(ft_match.group(1)) if ft_match else 0
        execs = int(runs_match.group(1)) if runs_match else 0
        exec_per_sec = float(exec_match.group(1)) if exec_match else 0.0
        crash_kind = parse_swift_crash_kind(stderr)
        if run_result.returncode != 0 or crash_kind != "unknown":
            return SmokeResult(
                status="crash_candidate",
                language="swift",
                bundle_dir=str(bundle_dir),
                sandbox_tier="bwrap",
                exit_code=run_result.returncode,
                duration_seconds=0.0,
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
            exit_code=run_result.returncode,
            duration_seconds=0.0,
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
        )
