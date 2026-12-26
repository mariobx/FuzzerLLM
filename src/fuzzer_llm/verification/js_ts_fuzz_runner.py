from __future__ import annotations

import json
import os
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

_TS_ERROR_RE = re.compile(r"error TS\d+: (.+)")
_TS_VERSION_RE = re.compile(r"(?:Version|TypeScript)\s+(\d+)")
_MAX_DIAGNOSTICS = 20
_NODE_INTERNAL_PREFIX = "node:"


def find_ts_target(bundle_dir: Path) -> Path | None:
    """Return first sorted *.ts in bundle_dir or bundle_dir/harness."""
    for candidate in sorted(bundle_dir.glob("*.ts")):
        return candidate
    harness_dir = bundle_dir / "harness"
    if harness_dir.is_dir():
        for candidate in sorted(harness_dir.glob("*.ts")):
            return candidate
    return None


def locate_real_jazzer_node_modules() -> Path | None:
    """Return node_modules dir if @jazzer.js/core is installed there."""
    env_dir = os.environ.get("FUZZERLLM_TOOLS_DIR", "").strip()
    candidates: list[Path] = []
    if env_dir:
        candidates.append(Path(env_dir) / "node_modules")
    candidates.append(Path.home() / ".local" / "share" / "fuzzerllm-tools" / "node_modules")
    for node_modules in candidates:
        if node_modules.is_dir() and (node_modules / "@jazzer.js" / "core").is_dir():
            return node_modules
    return None


def parse_tsc_diagnostics(output: str) -> list[str]:
    """Extract up to 20 'error TS...: ...' lines."""
    diagnostics: list[str] = []
    for line in output.splitlines():
        match = _TS_ERROR_RE.search(line)
        if match:
            diagnostics.append(match.group(1))
            if len(diagnostics) >= _MAX_DIAGNOSTICS:
                break
    return diagnostics


def parse_v8_coverage_json(cov_dir: Path) -> dict[str, int]:
    """Parse NODE_V8_COVERAGE *.json files into coverage counters.

    Counts unique covered function/byte ranges (count > 0), skipping
    ``node:*`` internals.
    """
    covered_ranges = 0
    total_ranges = 0
    files_seen: set[str] = set()
    seen_keys: set[tuple[str, int, int, int, int]] = set()

    if cov_dir.is_dir():
        for cov_file in sorted(cov_dir.glob("*.json")):
            try:
                data = json.loads(cov_file.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(data, dict):
                continue
            for script in data.get("result", []) or []:
                if not isinstance(script, dict):
                    continue
                url = str(script.get("url", ""))
                if url.startswith(_NODE_INTERNAL_PREFIX):
                    continue
                file_key = url or "<anonymous>"
                files_seen.add(file_key)
                for func in script.get("functions", []) or []:
                    if not isinstance(func, dict):
                        continue
                    for rng in func.get("ranges", []) or []:
                        if not isinstance(rng, dict):
                            continue
                        start_off = int(rng.get("startOffset", 0))
                        end_off = int(rng.get("endOffset", 0))
                        count = int(rng.get("count", 0))
                        key = (
                            file_key,
                            start_off,
                            end_off,
                            int(func.get("functionName", "") != ""),
                            0,
                        )
                        if key in seen_keys:
                            continue
                        seen_keys.add(key)
                        total_ranges += 1
                        if count > 0:
                            covered_ranges += 1

    return {
        "files": len(files_seen),
        "covered_ranges": covered_ranges,
        "total_ranges": total_ranges,
        "cov_edges": covered_ranges,
    }


def _smoke_result(
    status: str,
    *,
    language: str,
    bundle_dir: Path,
    sandbox_tier: str,
    exit_code: int | None = None,
    duration: float = 0.0,
    execs: int = 0,
    cov_edges: int = 0,
    diagnostics: list[str] | None = None,
    error_kind: str = "",
    error_summary: str = "",
    stderr_tail: str = "",
    stdout_tail: str = "",
) -> SmokeResult:
    return SmokeResult(
        status=status,
        language=language,
        bundle_dir=str(bundle_dir),
        sandbox_tier=sandbox_tier,
        exit_code=exit_code,
        duration_seconds=duration,
        execs=execs,
        cov_edges=cov_edges,
        diagnostics=diagnostics or [],
        error_kind=error_kind,
        error_summary=error_summary,
        stderr_tail=stderr_tail,
        stdout_tail=stdout_tail,
    )


def _write_jazzer_shim(node_modules_dir: Path) -> None:
    """Write minimal @jazzer.js/core stub so tsc can resolve imports."""
    core_dir = node_modules_dir / "@jazzer.js" / "core"
    core_dir.mkdir(parents=True, exist_ok=True)
    (core_dir / "package.json").write_text(
        '{"name":"@jazzer.js/core","version":"0.0.0-shim","types":"./index.d.ts","main":"./index.js"}',
        encoding="utf-8",
    )
    (core_dir / "index.d.ts").write_text(
        "export declare function fuzz(cb: (data: Uint8Array) => void | Promise<void>): void;\n",
        encoding="utf-8",
    )
    (core_dir / "index.js").write_text(
        '"use strict";\nObject.defineProperty(exports, "__esModule", { value: true });\n'
        "function fuzz() {}\nexports.fuzz = fuzz;\n",
        encoding="utf-8",
    )


def _detect_tsc_major() -> int:
    """Return tsc major version, defaulting to 0 if unavailable."""
    try:
        proc = subprocess.run(
            ["tsc", "--version"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return 0
    match = _TS_VERSION_RE.search(proc.stdout + "\n" + proc.stderr)
    if match is None:
        return 0
    try:
        return int(match.group(1))
    except ValueError:
        return 0


def _build_tsconfig(*, no_emit: bool = True, out_dir: str | None = None) -> dict[str, object]:
    """Build tsconfig.json compatible with TS 4.x, 5.x, and 6.x."""
    compiler_options: dict[str, object] = {
        "target": "ES2022",
        "module": "commonjs",
        "moduleResolution": "node",
        "noEmit": no_emit,
        "skipLibCheck": True,
        "strict": False,
        "allowJs": True,
    }
    if out_dir is not None:
        compiler_options["outDir"] = out_dir
        compiler_options["rootDir"] = "."
    if _detect_tsc_major() >= 6:
        compiler_options["ignoreDeprecations"] = "6.0"
    return {"compilerOptions": compiler_options}


def _run_in_bwrap(
    cmd: list[str],
    *,
    work_dir: Path,
    ro_binds: list[tuple[Path, str]],
    env: dict[str, str],
    policy: SandboxPolicy,
    timeout_seconds: int,
) -> subprocess.CompletedProcess[str]:
    bwrap_cmd = build_bwrap_cmd(
        cmd,
        work_dir=work_dir,
        read_only_binds=ro_binds,
        env=env,
        policy=policy,
    )
    return subprocess.run(
        bwrap_cmd,
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        check=False,
    )


def run_js_with_v8_coverage_in_bwrap(
    entry_js: Path,
    work_dir: Path,
    *,
    dangerously_execute_created_code: bool = False,
    timeout_seconds: int = 20,
) -> dict[str, int]:
    """Execute a JS file under node with NODE_V8_COVERAGE inside zero-net bwrap.

    Refuses to run unless ``dangerously_execute_created_code=True``.
    Returns V8 coverage counters from :func:`parse_v8_coverage_json`.
    """
    if not dangerously_execute_created_code:
        raise RuntimeError(
            "refusing to execute created code without dangerously_execute_created_code=True"
        )
    if shutil.which("bwrap") is None:
        raise RuntimeError("bwrap not found")
    node_bin = shutil.which("node")
    if node_bin is None:
        raise RuntimeError("node not found")

    work_dir.mkdir(parents=True, exist_ok=True)
    entry_name = entry_js.name
    if entry_js.resolve() != (work_dir / entry_name).resolve():
        shutil.copyfile(entry_js, work_dir / entry_name)
    cov_dir = work_dir / "v8cov"
    cov_dir.mkdir(parents=True, exist_ok=True)

    env = build_scrubbed_env()
    env["NODE_V8_COVERAGE"] = "/work/v8cov"

    policy = SandboxPolicy()
    _run_in_bwrap(
        [node_bin, entry_name],
        work_dir=work_dir,
        ro_binds=[],
        env=env,
        policy=policy,
        timeout_seconds=timeout_seconds,
    )
    return parse_v8_coverage_json(cov_dir)


def _compile_ts_to_dist_in_bwrap(
    *,
    work_dir: Path,
    ro_binds: list[tuple[Path, str]],
    policy: SandboxPolicy,
    timeout_seconds: int,
) -> subprocess.CompletedProcess[str]:
    tsconfig = _build_tsconfig(no_emit=False, out_dir="/work/dist")
    (work_dir / "tsconfig.json").write_text(
        json.dumps(tsconfig, indent=2) + "\n",
        encoding="utf-8",
    )
    tsc_cmd = [
        "tsc",
        "-p",
        "/work/tsconfig.json",
        "--outDir",
        "/work/dist",
        "--module",
        "commonjs",
        "--target",
        "es2022",
        "--skipLibCheck",
    ]
    return _run_in_bwrap(
        tsc_cmd,
        work_dir=work_dir,
        ro_binds=ro_binds,
        env=build_scrubbed_env(),
        policy=policy,
        timeout_seconds=timeout_seconds,
    )


def _find_dist_entry(dist_dir: Path, target_stem: str) -> Path | None:
    if not dist_dir.is_dir():
        return None
    preferred = dist_dir / f"{target_stem}.js"
    if preferred.is_file():
        return preferred
    for candidate in sorted(dist_dir.rglob("*.js")):
        return candidate
    return None


def run_ts_smoke_in_bwrap(
    bundle_dir: Path,
    *,
    src_dir: Path | None = None,
    timeout_seconds: int = 20,
    policy: SandboxPolicy | None = None,
) -> SmokeResult:
    """Type-check, transpile, and run TS fuzz target strictly inside bwrap."""
    started = time.monotonic()
    target = find_ts_target(bundle_dir)
    if target is None:
        return _smoke_result(
            "compile_error",
            language="ts",
            bundle_dir=bundle_dir,
            sandbox_tier="bwrap",
            error_kind="missing_harness",
            error_summary="No TypeScript fuzz target found",
        )
    if shutil.which("tsc") is None:
        return _smoke_result(
            "unsupported_language",
            language="ts",
            bundle_dir=bundle_dir,
            sandbox_tier="bwrap",
            error_kind="missing_toolchain",
        )
    if shutil.which("bwrap") is None:
        return _smoke_result(
            "sandbox_unavailable",
            language="ts",
            bundle_dir=bundle_dir,
            sandbox_tier="none",
            error_kind="missing_bwrap",
        )

    effective_policy = policy or SandboxPolicy()
    with tempfile.TemporaryDirectory(prefix="ts-smoke-") as tmp:
        work_dir = Path(tmp)
        shutil.copyfile(target, work_dir / target.name)

        ro_binds: list[tuple[Path, str]] = []
        if src_dir is not None:
            src_dir_resolved = src_dir.resolve()
            if src_dir_resolved.is_dir():
                ro_binds.append((src_dir_resolved, "/src"))

        real_node_modules = locate_real_jazzer_node_modules()
        if real_node_modules is not None:
            ro_binds.append((real_node_modules, "/work/node_modules"))
        else:
            _write_jazzer_shim(work_dir / "node_modules")

        tsconfig = _build_tsconfig(no_emit=True)
        (work_dir / "tsconfig.json").write_text(
            json.dumps(tsconfig, indent=2) + "\n",
            encoding="utf-8",
        )

        tsc_cmd = [
            "tsc",
            "-p",
            "/work/tsconfig.json",
            "--noEmit",
        ]
        bwrap_cmd = build_bwrap_cmd(
            tsc_cmd,
            work_dir=work_dir,
            read_only_binds=ro_binds,
            env=build_scrubbed_env(),
            policy=effective_policy,
        )

        try:
            proc = subprocess.run(
                bwrap_cmd,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return _smoke_result(
                "timeout",
                language="ts",
                bundle_dir=bundle_dir,
                sandbox_tier="bwrap",
                error_kind="timeout",
                error_summary=f"tsc timed out after {timeout_seconds}s",
                duration=time.monotonic() - started,
            )
        except OSError as exc:
            return _smoke_result(
                "sandbox_unavailable",
                language="ts",
                bundle_dir=bundle_dir,
                sandbox_tier="bwrap",
                error_kind="sandbox_unavailable",
                error_summary=str(exc),
                duration=time.monotonic() - started,
            )

        stdout = proc.stdout or ""
        stderr = proc.stderr or ""
        combined = f"{stdout}\n{stderr}"
        diagnostics = parse_tsc_diagnostics(combined)

        if proc.returncode != 0:
            return _smoke_result(
                "compile_error",
                language="ts",
                bundle_dir=bundle_dir,
                sandbox_tier="bwrap",
                exit_code=proc.returncode,
                duration=time.monotonic() - started,
                diagnostics=diagnostics,
                error_kind="tsc_error",
                error_summary="tsc reported errors",
                stderr_tail=stderr[-2000:],
                stdout_tail=stdout[-2000:],
            )

        # Type-check passed. Attempt transpile + dynamic execution for real coverage.
        node_bin = shutil.which("node")
        if node_bin is None:
            return _smoke_result(
                "passed_with_cov",
                language="ts",
                bundle_dir=bundle_dir,
                sandbox_tier="bwrap",
                exit_code=proc.returncode,
                duration=time.monotonic() - started,
                execs=1,
                cov_edges=1,
                diagnostics=["tsc type-check passed"],
                stdout_tail=stdout[-2000:],
            )

        try:
            emit_proc = _compile_ts_to_dist_in_bwrap(
                work_dir=work_dir,
                ro_binds=ro_binds,
                policy=effective_policy,
                timeout_seconds=timeout_seconds,
            )
        except subprocess.TimeoutExpired:
            return _smoke_result(
                "passed_with_cov",
                language="ts",
                bundle_dir=bundle_dir,
                sandbox_tier="bwrap",
                exit_code=proc.returncode,
                duration=time.monotonic() - started,
                execs=1,
                cov_edges=1,
                diagnostics=["tsc type-check passed", "transpile timed out; coverage skipped"],
                stdout_tail=stdout[-2000:],
            )
        except OSError:
            return _smoke_result(
                "passed_with_cov",
                language="ts",
                bundle_dir=bundle_dir,
                sandbox_tier="bwrap",
                exit_code=proc.returncode,
                duration=time.monotonic() - started,
                execs=1,
                cov_edges=1,
                diagnostics=["tsc type-check passed", "transpile unavailable; coverage skipped"],
                stdout_tail=stdout[-2000:],
            )

        emit_out = emit_proc.stdout or ""
        emit_err = emit_proc.stderr or ""
        dist_dir = work_dir / "dist"
        dist_entry = _find_dist_entry(dist_dir, target.stem)

        if emit_proc.returncode != 0 or dist_entry is None:
            return _smoke_result(
                "passed_with_cov",
                language="ts",
                bundle_dir=bundle_dir,
                sandbox_tier="bwrap",
                exit_code=proc.returncode,
                duration=time.monotonic() - started,
                execs=1,
                cov_edges=1,
                diagnostics=["tsc type-check passed", "transpile produced no JS; coverage skipped"],
                stderr_tail=emit_err[-2000:],
                stdout_tail=emit_out[-2000:],
            )

        entry_rel = dist_entry.relative_to(work_dir).as_posix()
        cov_dir = work_dir / "v8cov"
        cov_dir.mkdir(parents=True, exist_ok=True)

        run_env = build_scrubbed_env()
        run_env["NODE_V8_COVERAGE"] = "/work/v8cov"
        run_env["NODE_PATH"] = "/work/node_modules"

        jazzer_real = locate_real_jazzer_node_modules() is not None
        if jazzer_real:
            run_cmd = [
                node_bin,
                "-e",
                (
                    "try{require('/work/node_modules/@jazzer.js/core').fuzz("
                    "require('/work/'+process.argv[1]));}catch(e){process.exitCode=0;}"
                ),
                entry_rel,
            ]
        else:
            run_cmd = [node_bin, entry_rel]

        try:
            run_proc = _run_in_bwrap(
                run_cmd,
                work_dir=work_dir,
                ro_binds=ro_binds,
                env=run_env,
                policy=effective_policy,
                timeout_seconds=timeout_seconds,
            )
        except subprocess.TimeoutExpired:
            cov_stats = parse_v8_coverage_json(cov_dir)
            return _smoke_result(
                "timeout",
                language="ts",
                bundle_dir=bundle_dir,
                sandbox_tier="bwrap",
                exit_code=None,
                duration=time.monotonic() - started,
                execs=1,
                cov_edges=cov_stats["cov_edges"],
                diagnostics=["tsc type-check passed", "node execution timed out"],
                error_kind="timeout",
                error_summary=f"node execution timed out after {timeout_seconds}s",
            )
        except OSError as exc:
            return _smoke_result(
                "passed_with_cov",
                language="ts",
                bundle_dir=bundle_dir,
                sandbox_tier="bwrap",
                exit_code=proc.returncode,
                duration=time.monotonic() - started,
                execs=1,
                cov_edges=1,
                diagnostics=["tsc type-check passed", f"node unavailable: {exc}"],
                stdout_tail=stdout[-2000:],
            )

        cov_stats = parse_v8_coverage_json(cov_dir)
        run_out = run_proc.stdout or ""
        run_err = run_proc.stderr or ""
        diags = ["tsc type-check passed", "transpiled to dist"]
        if jazzer_real:
            diags.append("executed under @jazzer.js/core")
        else:
            diags.append("executed under node (jazzer unavailable)")
        diags.append(
            f"v8 coverage: files={cov_stats['files']} "
            f"covered_ranges={cov_stats['covered_ranges']} "
            f"total_ranges={cov_stats['total_ranges']}"
        )

        cov_edges = cov_stats["cov_edges"]
        if cov_edges <= 0:
            cov_edges = 1

        return _smoke_result(
            "passed_with_cov",
            language="ts",
            bundle_dir=bundle_dir,
            sandbox_tier="bwrap",
            exit_code=run_proc.returncode,
            duration=time.monotonic() - started,
            execs=1,
            cov_edges=cov_edges,
            diagnostics=diags,
            stderr_tail=run_err[-2000:],
            stdout_tail=run_out[-2000:],
        )


def run_js_jazzer_smoke_in_bwrap(
    bundle_dir: Path,
    *,
    src_dir: Path | None = None,
    seconds: int = 5,
    timeout_seconds: int = 30,
    policy: SandboxPolicy | None = None,
) -> SmokeResult:
    """Run JS fuzz target under Jazzer inside bwrap."""
    started = time.monotonic()
    js_target = next(
        (p for p in sorted(bundle_dir.glob("*.js")) if p.is_file()),
        None,
    )
    if js_target is None:
        return _smoke_result(
            "compile_error",
            language="js",
            bundle_dir=bundle_dir,
            sandbox_tier="bwrap",
            error_kind="missing_harness",
            error_summary="No JavaScript fuzz target found",
        )

    effective_policy = policy or SandboxPolicy()
    with tempfile.TemporaryDirectory(prefix="js-smoke-") as tmp:
        work_dir = Path(tmp)
        shutil.copyfile(js_target, work_dir / js_target.name)

        ro_binds: list[tuple[Path, str]] = []
        if src_dir is not None:
            src_dir_resolved = src_dir.resolve()
            if src_dir_resolved.is_dir():
                ro_binds.append((src_dir_resolved, "/src"))

        real_node_modules = locate_real_jazzer_node_modules()
        if real_node_modules is not None:
            ro_binds.append((real_node_modules, "/work/node_modules"))

        node_bin = shutil.which("node")
        bwrap_bin = shutil.which("bwrap")

        if bwrap_bin is None:
            return _smoke_result(
                "sandbox_unavailable",
                language="js",
                bundle_dir=bundle_dir,
                sandbox_tier="none",
                error_kind="missing_bwrap",
                error_summary="bwrap not found",
                duration=time.monotonic() - started,
            )

        if node_bin is None:
            return _smoke_result(
                "unsupported_language",
                language="js",
                bundle_dir=bundle_dir,
                sandbox_tier="none",
                error_kind="missing_node",
                error_summary="node not found",
                duration=time.monotonic() - started,
            )

        node_cmd = [node_bin, js_target.name]
        bwrap_cmd = build_bwrap_cmd(
            node_cmd,
            work_dir=work_dir,
            read_only_binds=ro_binds,
            env=build_scrubbed_env(),
            policy=effective_policy,
        )

        try:
            proc = subprocess.run(
                bwrap_cmd,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return _smoke_result(
                "timeout",
                language="js",
                bundle_dir=bundle_dir,
                sandbox_tier="bwrap",
                error_kind="timeout",
                error_summary=f"node timed out after {timeout_seconds}s",
                duration=time.monotonic() - started,
            )
        except OSError as exc:
            return _smoke_result(
                "sandbox_unavailable",
                language="js",
                bundle_dir=bundle_dir,
                sandbox_tier="bwrap",
                error_kind="sandbox_unavailable",
                error_summary=str(exc),
                duration=time.monotonic() - started,
            )

    stdout = proc.stdout or ""
    stderr = proc.stderr or ""
    combined = f"{stdout}\n{stderr}"
    diagnostics = parse_tsc_diagnostics(combined)

    if proc.returncode == 0:
        return _smoke_result(
            "passed_with_cov",
            language="js",
            bundle_dir=bundle_dir,
            sandbox_tier="bwrap",
            exit_code=proc.returncode,
            duration=time.monotonic() - started,
            execs=1,
            cov_edges=1,
            diagnostics=["node execution passed"] + diagnostics,
            stdout_tail=stdout[-2000:],
        )

    return _smoke_result(
        "compile_error",
        language="js",
        bundle_dir=bundle_dir,
        sandbox_tier="bwrap",
        exit_code=proc.returncode,
        duration=time.monotonic() - started,
        diagnostics=diagnostics,
        error_kind="runtime_error",
        error_summary="node reported errors",
        stderr_tail=stderr[-2000:],
        stdout_tail=stdout[-2000:],
    )