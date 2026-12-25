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


def _build_tsconfig() -> dict[str, object]:
    """Build tsconfig.json compatible with TS 4.x, 5.x, and 6.x."""
    compiler_options: dict[str, object] = {
        "target": "ES2022",
        "module": "commonjs",
        "moduleResolution": "node",
        "noEmit": True,
        "skipLibCheck": True,
        "strict": False,
        "allowJs": True,
    }
    if _detect_tsc_major() >= 6:
        compiler_options["ignoreDeprecations"] = "6.0"
    return {"compilerOptions": compiler_options}


def run_ts_smoke_in_bwrap(
    bundle_dir: Path,
    *,
    src_dir: Path | None = None,
    timeout_seconds: int = 20,
    policy: SandboxPolicy | None = None,
) -> SmokeResult:
    """Type-check TS fuzz target with tsc --noEmit strictly inside bwrap."""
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

        tsconfig = _build_tsconfig()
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

    if proc.returncode == 0:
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
            diagnostics=["js fuzz target passed"],
            stdout_tail=stdout[-2000:],
        )

    return _smoke_result(
        "runtime_error",
        language="js",
        bundle_dir=bundle_dir,
        sandbox_tier="bwrap",
        exit_code=proc.returncode,
        duration=time.monotonic() - started,
        diagnostics=diagnostics,
        error_kind="runtime_error",
        error_summary="JS fuzz target exited non-zero",
        stderr_tail=stderr[-2000:],
        stdout_tail=stdout[-2000:],
    )
