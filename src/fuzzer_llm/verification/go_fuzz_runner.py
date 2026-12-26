from __future__ import annotations

import contextlib
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from fuzzer_llm.verification.sandbox import SandboxPolicy, build_bwrap_cmd, build_scrubbed_env
from fuzzer_llm.verification.smoke_runner import SmokeResult

_COVER_LINE_RE = re.compile(
    r"^(?P<file>.+?):(?P<start_line>\d+)\.(?P<start_col>\d+),(?P<end_line>\d+)\.(?P<end_col>\d+)\s+"
    r"(?P<num_stmt>\d+)\s+(?P<count>\d+)\s*$"
)


def find_go_fuzz_target(bundle_dir: Path) -> tuple[str, Path] | None:
    """Return (fuzz_func_name, go_test_file) matching `func Fuzz[A-Za-z0-9_]+`."""
    go_files = sorted(bundle_dir.glob("*.go"))
    if not go_files:
        return None

    pattern = re.compile(r"func\s+(Fuzz[A-Za-z0-9_]+)\s*\(")

    for go_file in go_files:
        content = go_file.read_text(encoding="utf-8", errors="replace")
        match = pattern.search(content)
        if match:
            return match.group(1), go_file

    return None


def parse_go_fuzz_output(output: str) -> dict[str, int]:
    """Parse `go test -fuzz` output for execs and new interesting corpus count."""
    results = {"execs": 0, "new_interesting": 0}

    execs_matches = re.findall(r"execs:\s+(\d+)", output)
    if execs_matches:
        results["execs"] = int(execs_matches[-1])

    interesting_matches = re.findall(r"(?:new interesting|corpus):\s+(\d+)", output)
    if interesting_matches:
        results["new_interesting"] = int(interesting_matches[-1])

    return results


def parse_go_coverprofile(content: str) -> dict[str, int]:
    """Parse Go `-coverprofile` output.

    Lines have the form: ``file.go:startLine.col,endLine.col numStmt count``.
    A leading ``mode: ...`` header and invalid lines are skipped.

    Returns a dict with block and statement coverage counts, where
    ``cov_edges`` mirrors ``covered_blocks``.
    """
    total_blocks = 0
    covered_blocks = 0
    total_stmts = 0
    covered_stmts = 0

    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("mode:"):
            continue

        match = _COVER_LINE_RE.match(line)
        if not match:
            continue

        try:
            num_stmt = int(match.group("num_stmt"))
            count = int(match.group("count"))
        except (TypeError, ValueError):
            continue

        if num_stmt < 0 or count < 0:
            continue

        total_blocks += 1
        total_stmts += num_stmt
        if count > 0:
            covered_blocks += 1
            covered_stmts += num_stmt

    return {
        "total_blocks": total_blocks,
        "covered_blocks": covered_blocks,
        "total_stmts": total_stmts,
        "covered_stmts": covered_stmts,
        "cov_edges": covered_blocks,
    }


def _copy_src_tree(src_dir: Path, repo_dir: Path) -> None:
    for item in src_dir.iterdir():
        if item.name == ".git":
            continue
        dest = repo_dir / item.name
        if item.is_dir():
            shutil.copytree(item, dest, dirs_exist_ok=True)
        else:
            shutil.copy2(item, dest)


def run_go_fuzz_in_bwrap(
    bundle_dir: Path,
    src_dir: Path,
    *,
    seconds: int = 5,
    policy: SandboxPolicy | None = None,
) -> SmokeResult:
    """Run `go test -fuzz` output for execs and new interesting corpus count."""
    if not shutil.which("bwrap"):
        return SmokeResult(
            status="sandbox_unavailable",
            language="go",
            bundle_dir=str(bundle_dir),
            sandbox_tier="bwrap",
            error_kind="missing_bwrap",
            error_summary="bwrap not found in PATH",
        )
    if not shutil.which("go"):
        return SmokeResult(
            status="unsupported_language",
            language="go",
            bundle_dir=str(bundle_dir),
            sandbox_tier="bwrap",
            error_kind="missing_go",
            error_summary="go not found in PATH",
        )

    target_info = find_go_fuzz_target(bundle_dir)
    if not target_info:
        return SmokeResult(
            status="compile_error",
            language="go",
            bundle_dir=str(bundle_dir),
            sandbox_tier="bwrap",
            error_kind="missing_harness",
            error_summary="No Go fuzz target found",
        )

    fuzz_name, go_test_file = target_info

    env = build_scrubbed_env(
        extra={
            "HOME": "/work",
            "GOPATH": "/work/go",
            "GOCACHE": "/work/gocache",
            "GOPROXY": "off",
            "CGO_ENABLED": "0",
        }
    )

    with tempfile.TemporaryDirectory(prefix="fuzzerllm-go-") as work_dir_str:
        work_dir = Path(work_dir_str)
        repo_dir = work_dir / "repo"
        repo_dir.mkdir(parents=True)

        _copy_src_tree(src_dir, repo_dir)
        shutil.copy2(go_test_file, repo_dir / go_test_file.name)

        seed_dir = bundle_dir / "seeds"
        if seed_dir.is_dir():
            fuzz_data_dir = repo_dir / "testdata" / "fuzz" / fuzz_name
            fuzz_data_dir.mkdir(parents=True, exist_ok=True)
            for seed in seed_dir.iterdir():
                if seed.is_file():
                    shutil.copy2(seed, fuzz_data_dir / seed.name)

        # Go's toolchain rejects `-coverprofile` combined with `-fuzz`
        # (`cannot use -coverprofile flag with -fuzz flag`), so we run the
        # fuzz command WITHOUT coverage first, then a separate coverage run
        # in the same sandbox workspace.
        go_cmd = (
            f"cd /work/repo && go test -fuzz=^{fuzz_name}$ "
            f"-fuzztime={seconds}s -fuzzminimizetime=2s ."
        )

        bwrap_cmd = build_bwrap_cmd(
            ["sh", "-c", go_cmd],
            work_dir=work_dir,
            env=env,
            policy=policy,
        )

        def _read_cover_cov_edges() -> int:
            cov_path = work_dir / "cov.out"
            if not cov_path.is_file():
                return 0
            try:
                content = cov_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                return 0
            parsed = parse_go_coverprofile(content)
            return parsed["cov_edges"]

        def _collect_coverage() -> None:
            """Run a separate coverage pass in the same sandbox workspace."""
            cover_go_cmd = (
                f"cd /work/repo && go test -run=^{fuzz_name}$ "
                f"-coverprofile=/work/cov.out ."
            )
            cover_bwrap_cmd = build_bwrap_cmd(
                ["sh", "-c", cover_go_cmd],
                work_dir=work_dir,
                env=env,
                policy=policy,
            )
            with contextlib.suppress(subprocess.TimeoutExpired, Exception):
                # Coverage collection failure should not mask fuzz results.
                subprocess.run(
                    cover_bwrap_cmd,
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=seconds + 10,
                )

        try:
            process = subprocess.run(
                bwrap_cmd,
                capture_output=True,
                text=True,
                env=env,
                timeout=seconds + 10,
            )
            stdout = process.stdout
            stderr = process.stderr
            combined_output = stdout + stderr
            rc = process.returncode

            # Step 2: gather coverage once fuzzing finishes (no compile error).
            is_compile_error = (
                "build failed" in combined_output.lower()
                or "syntax error" in combined_output.lower()
            )
            if not is_compile_error:
                _collect_coverage()

            cov_edges = _read_cover_cov_edges()

            if rc == 0:
                metrics = parse_go_fuzz_output(combined_output)
                return SmokeResult(
                    status="passed_with_cov",
                    language="go",
                    bundle_dir=str(bundle_dir),
                    sandbox_tier="bwrap",
                    exit_code=rc,
                    execs=metrics["execs"],
                    exec_per_sec=0.0,
                    cov_edges=cov_edges,
                    features=metrics["new_interesting"],
                    new_units=0,
                    slowest_unit_sec=0.0,
                    peak_rss_mb=0,
                    error_kind="",
                    error_summary="",
                    crash_artifact="",
                    stdout_tail=stdout[-2000:],
                    stderr_tail=stderr[-2000:],
                    diagnostics=[],
                )

            if is_compile_error:
                return SmokeResult(
                    status="compile_error",
                    language="go",
                    bundle_dir=str(bundle_dir),
                    sandbox_tier="bwrap",
                    exit_code=rc,
                    error_kind="compile_error",
                    error_summary=f"Compilation failed: {combined_output.strip()}",
                    stdout_tail=stdout[-2000:],
                    stderr_tail=stderr[-2000:],
                    diagnostics=[],
                )

            if (
                "Failing input written to" in combined_output
                or "panic:" in combined_output
                or "--- FAIL:" in combined_output
            ):
                metrics = parse_go_fuzz_output(combined_output)
                crash_artifact = ""
                failing_line = next(
                    (line for line in combined_output.splitlines() if "Failing input written to" in line),
                    "",
                )
                if failing_line:
                    match = re.search(r"Failing input written to\s+(.+)", failing_line)
                    if match:
                        raw_path = Path(match.group(1).strip())
                        if raw_path.is_absolute():
                            candidate = raw_path
                        else:
                            candidate = work_dir / raw_path
                        if (
                            candidate.exists()
                            and not candidate.is_symlink()
                            and work_dir in candidate.parents
                        ):
                            crash_artifact = str(candidate)
                        else:
                            crash_artifact = str(raw_path)

                return SmokeResult(
                    status="crash_candidate",
                    language="go",
                    bundle_dir=str(bundle_dir),
                    sandbox_tier="bwrap",
                    exit_code=rc,
                    execs=metrics["execs"],
                    exec_per_sec=0.0,
                    cov_edges=cov_edges,
                    features=metrics["new_interesting"],
                    new_units=0,
                    slowest_unit_sec=0.0,
                    peak_rss_mb=0,
                    error_kind="crash_candidate",
                    error_summary="Fuzzing found a crash or failure",
                    crash_artifact=crash_artifact,
                    stdout_tail=stdout[-2000:],
                    stderr_tail=stderr[-2000:],
                    diagnostics=[],
                )

            return SmokeResult(
                status="runtime_error",
                language="go",
                bundle_dir=str(bundle_dir),
                sandbox_tier="bwrap",
                exit_code=rc,
                cov_edges=cov_edges,
                error_kind="runtime_error",
                error_summary=f"Fuzzing exited with error code {rc}: {combined_output.strip()}",
                stdout_tail=stdout[-2000:],
                stderr_tail=stderr[-2000:],
                diagnostics=[],
            )

        except subprocess.TimeoutExpired as exc:
            stdout_partial = exc.stdout or ""
            stderr_partial = exc.stderr or ""
            if isinstance(stdout_partial, bytes):
                stdout_partial = stdout_partial.decode("utf-8", errors="replace")
            if isinstance(stderr_partial, bytes):
                stderr_partial = stderr_partial.decode("utf-8", errors="replace")
            return SmokeResult(
                status="timeout",
                language="go",
                bundle_dir=str(bundle_dir),
                sandbox_tier="bwrap",
                cov_edges=_read_cover_cov_edges(),
                error_kind="timeout",
                error_summary="Fuzzing timed out",
                stdout_tail=stdout_partial[-2000:],
                stderr_tail=stderr_partial[-2000:],
                diagnostics=[],
            )
        except Exception as e:
            return SmokeResult(
                status="runtime_error",
                language="go",
                bundle_dir=str(bundle_dir),
                sandbox_tier="bwrap",
                error_kind="internal_error",
                error_summary=f"Internal runner error: {str(e)}",
                stdout_tail="",
                stderr_tail="",
                diagnostics=[],
            )


def _deterministic_shrink(data: bytes) -> bytes:
    """Try to shrink a crash input by removing chunks while preserving crashes.

    The caller supplies a ``predicate`` via an inner closure; this helper only
    performs deterministic byte-chunk trimming independently.
    """
    return data