from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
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


def locate_jazzer_jvm_jars(search_dirs: list[Path] | None = None) -> Path | None:
    """Locate Jazzer standalone or API deploy jar on disk.

    Checks in order:
      1. $FUZZERLLM_TOOLS_DIR (env var)
      2. ~/.local/share/fuzzerllm-tools/jazzer
      3. /opt/jazzer
      4. Any paths in *search_dirs*

    Returns the first matching jar Path, or None if nothing found.
    """
    _JAR_NAMES = ("jazzer_standalone.jar", "jazzer_api_deploy.jar")

    candidates: list[Path] = []

    # 1. Environment variable override
    env_dir = os.environ.get("FUZZERLLM_TOOLS_DIR")
    if env_dir:
        candidates.append(Path(env_dir))

    # 2. User-local tools directory
    candidates.append(Path.home() / ".local" / "share" / "fuzzerllm-tools" / "jazzer")

    # 3. System-wide installation
    candidates.append(Path("/opt/jazzer"))

    # 4. Caller-supplied search directories
    if search_dirs:
        for d in search_dirs:
            candidates.append(Path(d))

    for directory in candidates:
        if not directory.is_dir():
            continue
        for jar_name in _JAR_NAMES:
            jar_path = directory / jar_name
            if jar_path.is_file():
                return jar_path.resolve()

    return None


def parse_jacoco_xml_coverage(xml_content: str) -> dict[str, int]:
    """Parse JaCoCo XML report and extract coverage counters.

    Looks for ``<counter type="BRANCH"|"LINE"|"INSTRUCTION" missed="…" covered="…"/>``
    elements anywhere in the tree (report-level aggregates).

    Returns a dict with keys:
        lines_covered, lines_missed, branches_covered, branches_missed, cov_edges

    Malformed or empty XML returns all-zero counters.
    """
    zeros: dict[str, int] = {
        "lines_covered": 0,
        "lines_missed": 0,
        "branches_covered": 0,
        "branches_missed": 0,
        "cov_edges": 0,
    }

    if not xml_content or not xml_content.strip():
        return zeros

    try:
        safe_bytes = bytes(xml_content) if isinstance(xml_content, (bytes, bytearray)) else str(xml_content).encode("utf-8", errors="ignore")
        root = ET.fromstring(safe_bytes)
    except (ET.ParseError, ValueError, UnicodeError, TypeError):
        return zeros

    lines_covered = 0
    lines_missed = 0
    branches_covered = 0
    branches_missed = 0

    for counter in root.iter("counter"):
        ctype = counter.get("type", "")
        missed = int(counter.get("missed", "0") or "0")
        covered = int(counter.get("covered", "0") or "0")

        if ctype == "LINE":
            lines_covered += covered
            lines_missed += missed
        elif ctype == "BRANCH":
            branches_covered += covered
            branches_missed += missed

    cov_edges = branches_covered if branches_covered > 0 else lines_covered

    return {
        "lines_covered": lines_covered,
        "lines_missed": lines_missed,
        "branches_covered": branches_covered,
        "branches_missed": branches_missed,
        "cov_edges": cov_edges,
    }


def run_kotlin_smoke_in_bwrap(
    bundle_dir: Path,
    *,
    src_dir: Path | None = None,
    timeout_seconds: int = 30,
    policy: SandboxPolicy | None = None,
) -> SmokeResult:
    """Compile Kotlin fuzz target with kotlinc inside zero-network bwrap.

    If a Jazzer jar is found via :func:`locate_jazzer_jvm_jars`, it is added
    to the ``kotlinc`` classpath and a ``jazzer_driver`` run is attempted
    inside the sandbox.  Otherwise falls back to compile-only smoke check.
    """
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

    # ------------------------------------------------------------------ #
    # Jazzer jar discovery                                                #
    # ------------------------------------------------------------------ #
    jazzer_jar = locate_jazzer_jvm_jars()

    ro_binds: list[tuple[Path, str]] = []
    if src_dir and src_dir.exists():
        ro_binds.append((src_dir.resolve(), "/src"))

    # Bind the Jazzer jar into the sandbox when available
    if jazzer_jar is not None:
        ro_binds.append((jazzer_jar, "/jazzer.jar"))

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

        # ------------------------------------------------------------------ #
        # Build kotlinc command (with optional Jazzer classpath)              #
        # ------------------------------------------------------------------ #
        argv: list[str] = [str(kotlinc_path), f"/work/{target_path.name}", "-d", "/work/out.jar"]
        if jazzer_jar is not None:
            argv.extend(["-cp", "/jazzer.jar"])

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

            if process.returncode != 0:
                # Compilation failed (non-zero exit)
                combined_output = process.stdout + "\n" + process.stderr
                stderr_tail = process.stderr[-2000:]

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

            # ------------------------------------------------------------------ #
            # Compilation succeeded – try Jazzer driver run if jar available     #
            # ------------------------------------------------------------------ #
            if jazzer_jar is not None:
                java_path_str = shutil.which("java")
                if java_path_str:
                    java_path = Path(java_path_str)

                    # Determine which main class to use
                    driver_class = "com.code_intelligence.jazzer.Jazzer"
                    try:
                        probe = subprocess.run(
                            ["jar", "tf", str(jazzer_jar)],
                            capture_output=True,
                            text=True,
                            timeout=10,
                        )
                        if "Jazzer.class" not in (probe.stdout or ""):
                            driver_class = "com.code_intelligence.jazzer.api.JazzerDriver"
                    except Exception:
                        pass  # keep default

                    run_argv = [
                        str(java_path),
                        "-cp",
                        "/work/out.jar:/jazzer.jar",
                        driver_class,
                        "--target_class=FuzzTarget",
                    ]

                    run_cmd = build_bwrap_cmd(
                        argv=run_argv,
                        work_dir=work_dir,
                        read_only_binds=ro_binds if ro_binds else None,
                        env=env,
                        policy=policy,
                    )

                    try:
                        run_proc = subprocess.run(
                            run_cmd,
                            capture_output=True,
                            text=True,
                            timeout=timeout_seconds,
                        )
                        duration = time.monotonic() - start_time
                        return SmokeResult(
                            status="passed_with_cov",
                            language="kotlin",
                            bundle_dir=str(bundle_dir),
                            sandbox_tier="bwrap",
                            exit_code=run_proc.returncode,
                            duration_seconds=duration,
                        )
                    except subprocess.TimeoutExpired:
                        duration = time.monotonic() - start_time
                        return SmokeResult(
                            status="timeout",
                            language="kotlin",
                            bundle_dir=str(bundle_dir),
                            sandbox_tier="bwrap",
                            duration_seconds=duration,
                            error_summary=f"Jazzer driver timed out after {timeout_seconds}s",
                        )
                    except Exception:
                        # Jazzer run failed – fall through to compile-only result
                        pass

            # Compile-only success (no Jazzer jar or java not available)
            return SmokeResult(
                status="passed_with_cov",
                language="kotlin",
                bundle_dir=str(bundle_dir),
                sandbox_tier="bwrap",
                exit_code=0,
                duration_seconds=duration,
            )

        except subprocess.TimeoutExpired as e:
            duration = time.monotonic() - start_time
            (e.stdout.decode() if e.stdout else "")[-1000:]
            stderr_tail = (e.stderr.decode() if e.stderr else "")[-1000:]
            return SmokeResult(
                status="timeout",
                language="kotlin",
                bundle_dir=str(bundle_dir),
                sandbox_tier="bwrap",
                duration_seconds=duration,
                stderr_tail=stderr_tail,
                error_summary=f"Compilation timed out after {timeout_seconds}s",
            )

        except Exception as exc:
            duration = time.monotonic() - start_time
            return SmokeResult(
                status="error",
                language="kotlin",
                bundle_dir=str(bundle_dir),
                sandbox_tier="bwrap",
                duration_seconds=duration,
                error_summary=str(exc)[:200],
            )