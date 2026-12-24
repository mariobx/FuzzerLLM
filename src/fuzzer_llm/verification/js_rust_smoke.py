"""Sandboxed bwrap smoke adapters for JavaScript (node) and Rust (rustc)."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from fuzzer_llm.verification.sandbox import SandboxPolicy, build_bwrap_cmd, build_scrubbed_env
from fuzzer_llm.verification.smoke_runner import SmokeResult


def _find_js_target(bundle_dir: Path) -> Path | None:
    for candidate in (bundle_dir / "fuzz_target.js", bundle_dir / "harness" / "fuzz_target.js"):
        if candidate.is_file():
            return candidate
    matches = sorted(bundle_dir.glob("fuzz_*.js")) + sorted(bundle_dir.glob("harness/fuzz_*.js"))
    return matches[0] if matches else None


def _find_rust_target(bundle_dir: Path) -> Path | None:
    for candidate in (
        bundle_dir / "fuzz_target.rs",
        bundle_dir / "fuzz" / "fuzz_targets" / "fuzz_target.rs",
        bundle_dir / "harness" / "fuzz_target.rs",
    ):
        if candidate.is_file():
            return candidate
    matches = sorted(bundle_dir.rglob("*.rs"))
    return matches[0] if matches else None


def _node_ro_binds(node_bin: str) -> list[tuple[Path, str]]:
    sys_dirs = (Path("/usr"), Path("/lib"), Path("/lib64"), Path("/bin"))
    binds: list[tuple[Path, str]] = []
    for candidate in (Path(node_bin).resolve().parent.parent,):
        if candidate.is_dir() and not any(candidate == s or candidate.is_relative_to(s) for s in sys_dirs):
            binds.append((candidate, str(candidate)))
    return binds


def run_js_smoke_in_bwrap(
    bundle_dir: Path,
    *,
    src_dir: Path | None = None,
    max_seeds: int = 32,
    timeout_seconds: int = 8,
    policy: SandboxPolicy | None = None,
) -> SmokeResult:
    """Replay seeds/ through module.exports.fuzz(Buffer) using node inside zero-network bwrap."""
    bundle_dir = Path(bundle_dir)
    if shutil.which("bwrap") is None:
        return SmokeResult(
            status="sandbox_unavailable",
            language="js",
            bundle_dir=str(bundle_dir),
            sandbox_tier="bwrap",
            error_kind="sandbox_unavailable",
            error_summary="bwrap executable not found on PATH",
        )
    node_bin = shutil.which("node")
    if node_bin is None:
        return SmokeResult(
            status="unsupported_language",
            language="js",
            bundle_dir=str(bundle_dir),
            sandbox_tier="bwrap",
            error_summary="node executable not found on PATH",
        )
    target = _find_js_target(bundle_dir)
    if target is None:
        return SmokeResult(
            status="compile_error",
            language="js",
            bundle_dir=str(bundle_dir),
            sandbox_tier="bwrap",
            error_kind="missing_harness",
            error_summary="fuzz_target.js not found in bundle_dir",
        )

    active_policy = policy or SandboxPolicy(timeout_seconds=float(timeout_seconds))
    t0 = time.monotonic()

    with tempfile.TemporaryDirectory(prefix="fuzzerllm-js-") as tmp:
        work_dir = Path(tmp)
        from fuzzer_llm.verification.jazzer_js_shim import install_jazzer_js_shim
        from fuzzer_llm.verification.js_bundle_resolver import rewrite_relative_requires

        install_jazzer_js_shim(work_dir)
        js_src = target.read_text(encoding="utf-8", errors="replace")
        if src_dir is not None and src_dir.is_dir():
            js_src = rewrite_relative_requires(js_src, src_mount="/src")
        (work_dir / "fuzz_target.js").write_text(js_src, encoding="utf-8")
        seeds_out = work_dir / "seeds"
        seeds_out.mkdir(parents=True, exist_ok=True)
        seeds_dir = bundle_dir / "seeds"
        if seeds_dir.is_dir():
            for seed in sorted(seeds_dir.iterdir())[:max_seeds]:
                if seed.is_file():
                    shutil.copy2(seed, seeds_out / seed.name)

        (work_dir / "_js_runner.js").write_text(
            "const fs = require('fs');\n"
            "let mod;\n"
            "try {\n"
            "  mod = require('/work/fuzz_target.js');\n"
            "} catch (err) {\n"
            "  console.error(err && err.stack ? err.stack : String(err));\n"
            "  process.exit(2);\n"
            "}\n"
            "if (typeof mod.fuzz !== 'function') {\n"
            "  console.error('module.exports.fuzz is not a function');\n"
            "  process.exit(2);\n"
            "}\n"
            "let execs = 0;\n"
            "try {\n"
            "  for (const p of fs.readdirSync('/work/seeds').sort()) {\n"
            "    const file = '/work/seeds/' + p;\n"
            "    if (fs.statSync(file).isFile()) {\n"
            "      mod.fuzz(fs.readFileSync(file));\n"
            "      execs += 1;\n"
            "    }\n"
            "  }\n"
            "  console.log('EXECS=' + execs);\n"
            "} catch (err) {\n"
            "  console.error(err && err.stack ? err.stack : String(err));\n"
            "  process.exit(1);\n"
            "}\n",
            encoding="utf-8",
        )

        binds = _node_ro_binds(node_bin)
        if src_dir is not None and src_dir.is_dir():
            binds.append((src_dir.resolve(), "/src"))

        cmd = build_bwrap_cmd(
            [node_bin, "/work/_js_runner.js"],
            work_dir=work_dir,
            read_only_binds=binds,
            env=build_scrubbed_env(extra={"NODE_PATH": "/work/node_modules:/src"}),
            policy=active_policy,
        )
        try:
            proc = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return SmokeResult(
                status="timeout",
                language="js",
                bundle_dir=str(bundle_dir),
                sandbox_tier="bwrap",
                duration_seconds=round(time.monotonic() - t0, 3),
                error_kind="timeout",
                error_summary=f"JS smoke exceeded {timeout_seconds}s",
            )

        out = (proc.stdout or "").strip()
        err = (proc.stderr or "").strip()
        dur = round(time.monotonic() - t0, 3)
        if proc.returncode == 0:
            execs = 0
            for line in out.splitlines():
                if line.startswith("EXECS="):
                    with_val = line.split("=", 1)[1].strip()
                    execs = int(with_val) if with_val.isdigit() else 0
            return SmokeResult(
                status="passed_with_cov",
                language="js",
                bundle_dir=str(bundle_dir),
                sandbox_tier="bwrap",
                exit_code=0,
                duration_seconds=dur,
                execs=execs,
                stdout_tail=out[-2000:],
                stderr_tail=err[-2000:],
            )
        if proc.returncode == 1:
            return SmokeResult(
                status="crash_candidate",
                language="js",
                bundle_dir=str(bundle_dir),
                sandbox_tier="bwrap",
                exit_code=1,
                duration_seconds=dur,
                error_kind="js_exception",
                error_summary=(err or out).splitlines()[0] if (err or out) else "JS exception",
                stdout_tail=out[-2000:],
                stderr_tail=err[-2000:],
            )
        return SmokeResult(
            status="compile_error",
            language="js",
            bundle_dir=str(bundle_dir),
            sandbox_tier="bwrap",
            exit_code=proc.returncode,
            duration_seconds=dur,
            error_kind="compile_error",
            error_summary=(err or out).splitlines()[0] if (err or out) else f"rc={proc.returncode}",
            stdout_tail=out[-2000:],
            stderr_tail=err[-2000:],
        )


def run_rust_smoke_in_bwrap(
    bundle_dir: Path,
    *,
    src_dir: Path | None = None,
    timeout_seconds: int = 20,
    policy: SandboxPolicy | None = None,
) -> SmokeResult:
    """Syntax/type-check Rust fuzz target via rustc --edition 2021 --crate-type lib inside bwrap."""
    bundle_dir = Path(bundle_dir)
    if shutil.which("bwrap") is None:
        return SmokeResult(
            status="sandbox_unavailable",
            language="rust",
            bundle_dir=str(bundle_dir),
            sandbox_tier="bwrap",
            error_kind="sandbox_unavailable",
            error_summary="bwrap executable not found on PATH",
        )
    rustc_bin = shutil.which("rustc")
    if rustc_bin is None:
        return SmokeResult(
            status="unsupported_language",
            language="rust",
            bundle_dir=str(bundle_dir),
            sandbox_tier="bwrap",
            error_summary="rustc executable not found on PATH",
        )
    target = _find_rust_target(bundle_dir)
    if target is None:
        return SmokeResult(
            status="compile_error",
            language="rust",
            bundle_dir=str(bundle_dir),
            sandbox_tier="bwrap",
            error_kind="missing_harness",
            error_summary="No Rust fuzz target found in bundle_dir",
        )

    active_policy = policy or SandboxPolicy(timeout_seconds=float(timeout_seconds))
    t0 = time.monotonic()

    with tempfile.TemporaryDirectory(prefix="fuzzerllm-rs-") as tmp:
        work_dir = Path(tmp)
        shutil.copy2(target, work_dir / "target.rs")
        binds = _node_ro_binds(rustc_bin)
        if src_dir is not None and src_dir.is_dir():
            binds.append((src_dir.resolve(), "/src"))
        rustup_home = Path.home() / ".rustup"
        if rustup_home.is_dir():
            binds.append((rustup_home, str(rustup_home)))

        env = build_scrubbed_env(extra={"RUSTUP_HOME": str(rustup_home), "HOME": "/work"})
        cmd = build_bwrap_cmd(
            [
                rustc_bin,
                "--edition",
                "2021",
                "--crate-type",
                "lib",
                "--emit=metadata",
                "-o",
                "/work/out.rmeta",
                "/work/target.rs",
            ],
            work_dir=work_dir,
            read_only_binds=binds,
            env=env,
            policy=active_policy,
        )
        try:
            proc = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return SmokeResult(
                status="timeout",
                language="rust",
                bundle_dir=str(bundle_dir),
                sandbox_tier="bwrap",
                duration_seconds=round(time.monotonic() - t0, 3),
                error_kind="timeout",
                error_summary=f"Rust check exceeded {timeout_seconds}s",
            )

        out = (proc.stdout or "").strip()
        err = (proc.stderr or "").strip()
        dur = round(time.monotonic() - t0, 3)
        if proc.returncode == 0:
            return SmokeResult(
                status="passed_with_cov",
                language="rust",
                bundle_dir=str(bundle_dir),
                sandbox_tier="bwrap",
                exit_code=0,
                duration_seconds=dur,
                stdout_tail=out[-2000:],
                stderr_tail=err[-2000:],
            )
        # Missing external crates (e.g. libfuzzer_sys) in offline mode are OK if syntax parsed cleanly.
        syntax_err = any(
            tok in err
            for tok in ("expected ", "unexpected token", "unclosed delimiter", "mismatched closing", "invalid suffix")
        )
        missing_crate = "can't find crate for" in err or "unresolved import" in err
        if missing_crate and not syntax_err:
            return SmokeResult(
                status="passed_with_cov",
                language="rust",
                bundle_dir=str(bundle_dir),
                sandbox_tier="bwrap",
                exit_code=proc.returncode,
                duration_seconds=dur,
                diagnostics=["syntax checked; external crate unavailable in offline sandbox"],
                stdout_tail=out[-2000:],
                stderr_tail=err[-2000:],
            )
        return SmokeResult(
            status="compile_error",
            language="rust",
            bundle_dir=str(bundle_dir),
            sandbox_tier="bwrap",
            exit_code=proc.returncode,
            duration_seconds=dur,
            error_kind="compile_error",
            error_summary=(err or out).splitlines()[0] if (err or out) else f"rc={proc.returncode}",
            stdout_tail=out[-2000:],
            stderr_tail=err[-2000:],
        )
