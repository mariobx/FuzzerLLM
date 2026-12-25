from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from fuzzer_llm.ingestion.build_system_detector import primary_build_system
from fuzzer_llm.verification.sandbox import (
    SandboxPolicy,
    build_bwrap_cmd,
    build_scrubbed_env,
)

_SUPPORTED_BUILD_SYSTEMS: frozenset[str] = frozenset(
    {"cmake", "meson", "autotools", "make"}
)
_TAIL_LIMIT = 4000


@dataclass(frozen=True)
class SandboxBuildResult:
    ok: bool
    build_system: str
    build_dir: str
    compile_commands_path: str = ""
    static_libs: list[str] = field(default_factory=list)
    stdout_tail: str = ""
    stderr_tail: str = ""
    exit_code: int = -1
    error: str = ""


def _tail(text: str, limit: int = _TAIL_LIMIT) -> str:
    if len(text) <= limit:
        return text
    return text[-limit:]


def _resolve_build_system(src_dir: Path, build_system: str) -> tuple[str, str]:
    if build_system != "auto":
        return build_system, ""
    try:
        detected = primary_build_system(src_dir)
    except Exception as exc:  # noqa: BLE001 - detection must never crash the build
        return "auto", f"build system detection failed: {exc}"
    return detected.kind, ""


def _merge_cmake_flags(
    extras: list[str],
    sanitize: bool,
) -> list[str]:
    cmake_args = [
        "cmake",
        "-S",
        "/work/src",
        "-B",
        "/work/build",
        "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON",
        "-DBUILD_SHARED_LIBS=OFF",
        "-DCMAKE_C_COMPILER=clang",
        "-DCMAKE_CXX_COMPILER=clang++",
    ]
    if sanitize:
        has_c_flags = any(arg.startswith("-DCMAKE_C_FLAGS=") for arg in extras)
        has_cxx_flags = any(arg.startswith("-DCMAKE_CXX_FLAGS=") for arg in extras)
        if not has_c_flags:
            cmake_args.append(
                "-DCMAKE_C_FLAGS=-fsanitize=fuzzer-no-link,address,undefined"
            )
        if not has_cxx_flags:
            cmake_args.append(
                "-DCMAKE_CXX_FLAGS=-fsanitize=fuzzer-no-link,address,undefined"
            )
    return cmake_args + extras


def _merge_make_env_flags(
    env_extras: dict[str, str],
    sanitize: bool,
) -> dict[str, str]:
    merged = dict(env_extras)
    if sanitize:
        merged["CFLAGS"] = "-fsanitize=fuzzer-no-link,address,undefined"
        merged["CXXFLAGS"] = "-fsanitize=fuzzer-no-link,address,undefined"
    return merged


def _configure_argv(
    build_system: str,
    extra_args: list[str] | None,
    sanitize: bool = False,
) -> tuple[list[str] | None, str | None, dict[str, str] | None]:
    extras = list(extra_args or [])
    env_extras: dict[str, str] | None = None

    if build_system == "cmake":
        if shutil.which("cmake") is None:
            return None, "cmake unavailable", None
        return _merge_cmake_flags(extras, sanitize), None, None

    if build_system == "meson":
        if shutil.which("meson") is None:
            return None, "meson unavailable", None
        meson_args = [
            "meson",
            "setup",
            "/work/build",
            "/work/src",
            "--default-library=static",
        ]
        if sanitize:
            meson_args.append("-Db_sanitize=address,undefined")
            meson_args.append("-Dc_args=-fsanitize=fuzzer-no-link")
            meson_args.append("-Dcpp_args=-fsanitize=fuzzer-no-link")
        return meson_args + extras, None, None

    if build_system == "autotools":
        if sanitize:
            env_extras = {
                "CFLAGS": "-fsanitize=fuzzer-no-link,address,undefined",
                "CXXFLAGS": "-fsanitize=fuzzer-no-link,address,undefined",
            }
        configure_cmd = (
            "cd /work/build && /work/src/configure --disable-shared "
            "--enable-static"
        )
        return ["sh", "-c", configure_cmd], None, env_extras

    # Default to make
    make_args = ["make", "-C", "/work/src"] + extras
    if sanitize:
        env_extras = {
            "CFLAGS": "-fsanitize=fuzzer-no-link,address,undefined",
            "CXXFLAGS": "-fsanitize=fuzzer-no-link,address,undefined",
        }
    return make_args, None, env_extras


def _build_argv(build_system: str) -> list[str] | None:
    if build_system == "cmake":
        return ["cmake", "--build", "/work/build", "-j4"]
    if build_system == "meson":
        return ["meson", "compile", "-C", "/work/build"]
    if build_system == "autotools":
        return ["make", "-C", "/work/build", "-j4"]
    if build_system == "make":
        return ["make", "-C", "/work/src", "-j4"]
    return None


def _collect_artifacts(out_dir: Path) -> tuple[str, list[str]]:
    compile_commands_path = ""
    for candidate in (
        out_dir / "build" / "compile_commands.json",
        out_dir / "src" / "compile_commands.json",
    ):
        if candidate.is_file():
            compile_commands_path = str(candidate)
            break
    static_libs: list[str] = []
    build_root = out_dir / "build"
    if build_root.is_dir():
        static_libs.extend(str(path) for path in build_root.rglob("*.a"))
    return compile_commands_path, sorted(static_libs)


def _run_bwrap(
    argv: list[str],
    *,
    out_dir: Path,
    env: dict[str, str],
    policy: SandboxPolicy,
    timeout_seconds: int,
) -> tuple[int, str, str, str]:
    cmd = build_bwrap_cmd(argv, work_dir=out_dir, env=env, policy=policy)
    try:
        completed = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return -1, "", "", f"build timed out after {timeout_seconds}s"
    except OSError as exc:
        return -1, "", "", f"failed to launch bwrap build: {exc}"
    return (
        completed.returncode,
        _tail(completed.stdout or ""),
        _tail(completed.stderr or ""),
        "",
    )


def _sanitize_symlinks(src_dir: Path, work_src: Path) -> None:
    src_resolved = src_dir.resolve()
    for entry in work_src.rglob("*"):
        if entry.is_symlink():
            try:
                target = entry.resolve()
            except OSError:
                entry.unlink()
                continue
            try:
                target.relative_to(src_resolved)
            except ValueError:
                entry.unlink()


def build_project_in_bwrap(
    src_dir: Path,
    out_dir: Path,
    *,
    build_system: str = "auto",
    timeout_seconds: int = 120,
    extra_args: list[str] | None = None,
    policy: SandboxPolicy | None = None,
    sanitize: bool = False,
) -> SandboxBuildResult:
    """Copy src_dir into RW out_dir/src, build strictly inside zero-network bwrap, persist compile_commands.json & .a libs."""
    active_policy = policy if policy is not None else SandboxPolicy()
    build_dir = out_dir / "build"

    if shutil.which("bwrap") is None:
        return SandboxBuildResult(
            ok=False,
            build_system=build_system,
            build_dir=str(out_dir),
            error="bwrap unavailable",
        )

    if shutil.which("clang") is None:
        return SandboxBuildResult(
            ok=False,
            build_system=build_system,
            build_dir=str(out_dir),
            error="clang unavailable",
        )
    if shutil.which("make") is None:
        return SandboxBuildResult(
            ok=False,
            build_system=build_system,
            build_dir=str(out_dir),
            error="make unavailable",
        )

    if not active_policy.allow_network:
        active_policy = active_policy

    resolved_system, detect_error = _resolve_build_system(src_dir, build_system)
    if detect_error:
        return SandboxBuildResult(
            ok=False,
            build_system=build_system,
            build_dir=str(build_dir),
            error=detect_error,
        )
    if resolved_system not in _SUPPORTED_BUILD_SYSTEMS:
        return SandboxBuildResult(
            ok=False,
            build_system=resolved_system,
            build_dir=str(build_dir),
            error=f"unsupported build system: {resolved_system}",
        )

    configure_argv, tool_error, env_extras = _configure_argv(
        resolved_system, extra_args, sanitize=sanitize
    )
    if tool_error is not None or configure_argv is None:
        return SandboxBuildResult(
            ok=False,
            build_system=resolved_system,
            build_dir=str(build_dir),
            error=tool_error or "failed to configure build command",
        )

    work_src = out_dir / "src"
    try:
        if work_src.is_symlink() or work_src.exists():
            shutil.rmtree(work_src)
        shutil.copytree(
            src_dir,
            work_src,
            ignore=shutil.ignore_patterns(".git"),
            symlinks=True,
        )
        _sanitize_symlinks(src_dir, work_src)
        if build_dir.is_dir():
            shutil.rmtree(build_dir)
        build_dir.mkdir(parents=True)
    except OSError as exc:
        return SandboxBuildResult(
            ok=False,
            build_system=resolved_system,
            build_dir=str(build_dir),
            error=f"failed to stage build workspace: {exc}",
        )

    env = build_scrubbed_env(
        extra={"CC": "clang", "CXX": "clang++", "HOME": "/work"}
    )
    if env_extras:
        env.update(env_extras)

    stdout_tail = ""
    stderr_tail = ""
    exit_code = -1
    for step_argv in (configure_argv, _build_argv(resolved_system)):
        if step_argv is None:
            continue
        exit_code, stdout_tail, stderr_tail, run_error = _run_bwrap(
            step_argv,
            out_dir=out_dir,
            env=env,
            policy=active_policy,
            timeout_seconds=timeout_seconds,
        )
        if run_error:
            compile_commands_path, static_libs = _collect_artifacts(out_dir)
            return SandboxBuildResult(
                ok=False,
                build_system=resolved_system,
                build_dir=str(build_dir),
                compile_commands_path=compile_commands_path,
                static_libs=static_libs,
                stdout_tail=stdout_tail,
                stderr_tail=stderr_tail,
                exit_code=exit_code,
                error=run_error,
            )
        if exit_code != 0:
            compile_commands_path, static_libs = _collect_artifacts(out_dir)
            return SandboxBuildResult(
                ok=False,
                build_system=resolved_system,
                build_dir=str(build_dir),
                compile_commands_path=compile_commands_path,
                static_libs=static_libs,
                stdout_tail=stdout_tail,
                stderr_tail=stderr_tail,
                exit_code=exit_code,
                error=f"build step exited with code {exit_code}",
            )

    compile_commands_path, static_libs = _collect_artifacts(out_dir)
    return SandboxBuildResult(
        ok=True,
        build_system=resolved_system,
        build_dir=str(build_dir),
        compile_commands_path=compile_commands_path,
        static_libs=static_libs,
        stdout_tail=stdout_tail,
        stderr_tail=stderr_tail,
        exit_code=exit_code,
        error="",
    )
