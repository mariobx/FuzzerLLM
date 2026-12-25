from __future__ import annotations

import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from fuzzer_llm.verification.sandbox import SandboxPolicy, build_bwrap_cmd, build_scrubbed_env
from fuzzer_llm.verification.smoke_runner import SmokeResult


def find_kotlin_fuzz_target(bundle_dir: Path) -> Path | None:
    """Return first Kotlin fuzz target (*.kt) in bundle_dir or harness/."""
    if not bundle_dir.is_dir():
        return None

    # Check bundle_dir directly
    targets = sorted(list(bundle_dir.glob("*.kt")))
    if targets:
        return targets[0]

    # Check harness/ subdirectory
    harness_dir = bundle_dir / "harness"
    if harness_dir.is_dir():
        targets = sorted(list(harness_dir.glob("*.kt")))
        if targets:
            return targets[0]

    return None


def run_kotlin_smoke_in_bwrap(
    bundle_dir: Path,
    *,
    src_dir: Path | None = None,
    timeout_seconds: int = 30,
    policy: SandboxPolicy | None = None,
) -> SmokeResult:
    """Compile Kotlin fuzz target with kotlinc inside zero-network bwrap."""
    if not shutil.which("bwrap"):
        return SmokeResult(
            status="sandbox_unavailable",
            language="kotlin",
            bundle_dir=str(bundle_dir),
            sandbox_tier="none",
            error_kind="missing_bwrap",
        )

    kotlinc_path_str = shutil.which("kotlinc")
    if not kotlinc_path_str:
        return SmokeResult(
            status="unsupported_language",
            language="kotlin",
            bundle_dir=str(bundle_dir),
            sandbox_tier="bwrap",
        )

    kotlinc_path = Path(kotlinc_path_str)
    target_path = find_kotlin_fuzz_target(bundle_dir)
    if not target_path:
        return SmokeResult(
            status="compile_error",
            language="kotlin",
            bundle_dir=str(bundle_dir),
            sandbox_tier="bwrap",
            error_kind="missing_harness",
            error_summary="No Kotlin fuzz target found",
        )

    ro_binds: list[tuple[Path, str]] = []
    if src_dir and src_dir.exists():
        ro_binds.append((src_dir.resolve(), "/src"))

    # Fix for OpenJDK security symlinks on Arch/Linux.
    seen: set[str] = set()
    for java_dir in sorted(Path("/etc").glob("*java*")):
        if java_dir.is_dir() and str(java_dir) not in seen:
            seen.add(str(java_dir))
            ro_binds.append((java_dir, str(java_dir)))
    for extra_dir in (Path("/etc/ssl/certs/java"), Path("/etc/alternatives")):
        if extra_dir.is_dir() and str(extra_dir) not in seen:
            seen.add(str(extra_dir))
            ro_binds.append((extra_dir, str(extra_dir)))

    env = build_scrubbed_env(
        extra={"HOME": "/work", "JAVA_TOOL_OPTIONS": "-Djava.io.tmpdir=/work"}
    )

    # Enforce no network
    if policy is not None:
        policy.allow_network = False

    start_time = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="fuzzerllm-kt-") as tmp_dir:
        work_dir = Path(tmp_dir)

        # Copy target to work dir to ensure it's accessible in sandbox
        target_in_work = work_dir / target_path.name
        shutil.copy2(target_path, target_in_work)

        # Build command: kotlinc /work/target.kt -d /work/out.jar
        argv = [
            str(kotlinc_path),
            f"/work/{target_path.name}",
            "-d",
            "/work/out.jar",
        ]

        cmd = build_bwrap_cmd(
            argv=argv,
            work_dir=work_dir,
            read_only_binds=ro_binds if ro_binds else None,
            env=env,
            policy=policy,
        )

        try:
            process = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
            )
            duration = time.monotonic() - start_time

            if process.returncode == 0:
                return SmokeResult(
                    status="passed_with_cov",
                    language="kotlin",
                    bundle_dir=str(bundle_dir),
                    sandbox_tier="bwrap",
                    exit_code=0,
                    duration_seconds=duration,
                )

            # Compilation failed (non-zero exit)
            combined_output = process.stdout + "\n" + process.stderr
            stderr_tail = process.stderr[-2000:]

            # Extract meaningful error summary
            error_summary = combined_output.strip()[:200]
            for line in combined_output.splitlines():
                clean_line = line.strip()
                if "Caused by:" in clean_line or "error:" in clean_line.lower():
                    error_summary = clean_line
                    break

            return SmokeResult(
                status="compile_error",
                language="kotlin",
                bundle_dir=str(bundle_dir),
                sandbox_tier="bwrap",
                exit_code=process.returncode,
                duration_seconds=duration,
                stderr_tail=stderr_tail,
                error_summary=error_summary,
            )

        except subprocess.TimeoutExpired as e:
            duration = time.monotonic() - start_time
            # Capture partial output if available
            stdout_tail = (e.stdout.decode() if e.stdout else "")[-1000:]
            stderr_tail = (e.stderr.decode() if e.stderr else "")[-1000:]
            return SmokeResult(
                status="timeout",
                language="kotlin",
                bundle_dir=str(bundle_dir),
                sandbox_tier="bwrap",
                duration_seconds=duration,
                error_summary=f"Compilation timed out after {timeout_seconds}s",
                stdout_tail=stdout_tail,
                stderr_tail=stderr_tail,
            )
        except Exception as e:
            return SmokeResult(
                status="runtime_error",
                language="kotlin",
                bundle_dir=str(bundle_dir),
                sandbox_tier="bwrap",
                error_summary=str(e),
            )
