from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from fuzzer_llm.verification.c_link_diag import diagnose_link_error
from fuzzer_llm.verification.sandbox import (
    SandboxPolicy,
    build_bwrap_cmd,
    build_scrubbed_env,
)


@dataclass(frozen=True)
class StaticLinkResult:
    ok: bool
    binary_path: str = ""
    link_flags_used: list[str] = field(default_factory=list)
    stderr_tail: str = ""
    exit_code: int = -1
    error: str = ""


def _build_argv(
    compiler: str,
    harness_name: str,
    libs: list[Path],
    final_extra: list[str],
    include_flags: list[str],
    def_flags: list[str],
) -> list[str]:
    return [
        compiler,
        f"/work/{harness_name}",
        *[f"/work/libs/{lib.name}" for lib in libs],
        *final_extra,
        "-fsanitize=fuzzer,address,undefined",
        *include_flags,
        *def_flags,
        "-o",
        "/work/fuzz_bin",
    ]


def link_harness_with_static_libs(
    harness_path: Path,
    static_libs: list[Path],
    out_dir: Path,
    *,
    src_dir: Path | None = None,
    include_dirs: list[Path] | None = None,
    defines: list[str] | None = None,
    language: str = "c",
    extra_link_flags: list[str] | None = None,
    timeout_seconds: int = 60,
    policy: SandboxPolicy | None = None,
) -> StaticLinkResult:
    normalized_language = language.lower()
    compiler = "clang++" if normalized_language in ("cpp", "c++", "cc", "cxx") else "clang"
    if shutil.which("bwrap") is None:
        return StaticLinkResult(
            ok=False,
            binary_path="",
            link_flags_used=[],
            stderr_tail="",
            exit_code=-1,
            error="bwrap not found",
        )
    if shutil.which(compiler) is None:
        return StaticLinkResult(
            ok=False,
            binary_path="",
            link_flags_used=[],
            stderr_tail="",
            exit_code=-1,
            error=f"{compiler} not found",
        )

    if not harness_path.is_file():
        return StaticLinkResult(
            ok=False,
            binary_path="",
            link_flags_used=[],
            stderr_tail="",
            exit_code=-1,
            error="harness not found",
        )
    if harness_path.name == "fuzz_bin":
        return StaticLinkResult(
            ok=False,
            binary_path="",
            link_flags_used=[],
            stderr_tail="",
            exit_code=-1,
            error="harness name is fuzz_bin",
        )

    out_dir.mkdir(parents=True, exist_ok=True)
    libs_dir = out_dir / "libs"
    libs_dir.mkdir(parents=True, exist_ok=True)

    harness_copy = out_dir / harness_path.name
    if harness_path.resolve() != harness_copy.resolve():
        shutil.copy2(harness_path, harness_copy)

    libs: list[Path] = []
    for idx, lib in enumerate(static_libs):
        lib_copy = libs_dir / f"{idx}_{lib.name}"
        if lib.resolve() != lib_copy.resolve():
            shutil.copy2(lib, lib_copy)
        libs.append(lib_copy)

    include_flags: list[str] = []
    seen_includes: set[str] = set()
    if src_dir is not None:
        resolved_src = src_dir.resolve()
        for inc in include_dirs or []:
            inc_resolved = inc.resolve()
            try:
                rel = inc_resolved.relative_to(resolved_src)
            except ValueError:
                continue
            flag = f"-I/src/{rel}" if str(rel) != "." else "-I/src"
            if flag not in seen_includes:
                seen_includes.add(flag)
                include_flags.append(flag)
        for flag in ("-I/src", "-I/src/include"):
            if flag not in seen_includes:
                seen_includes.add(flag)
                include_flags.append(flag)

    seen_defines: set[str] = set()
    deduped_defines: list[str] = []
    for d in defines or []:
        flag = f"-D{d.removeprefix('-D')}"
        if flag not in seen_defines:
            seen_defines.add(flag)
            deduped_defines.append(flag)

    final_extra: list[str] = []
    for flag in extra_link_flags or []:
        if flag not in final_extra:
            final_extra.append(flag)

    ro_binds = (
        [(src_dir.resolve(), "/src")]
        if src_dir is not None and src_dir.is_dir()
        else []
    )

    argv = _build_argv(
        compiler,
        harness_copy.name,
        libs,
        final_extra,
        include_flags,
        deduped_defines,
    )
    cmd = build_bwrap_cmd(
        argv,
        work_dir=out_dir,
        read_only_binds=ro_binds,
        env=build_scrubbed_env(),
        policy=policy,
    )

    try:
        completed = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
    except OSError:
        return StaticLinkResult(
            ok=False,
            binary_path="",
            link_flags_used=final_extra,
            stderr_tail="",
            exit_code=-1,
            error="timeout",
        )
    except subprocess.TimeoutExpired:
        return StaticLinkResult(
            ok=False,
            binary_path="",
            link_flags_used=final_extra,
            stderr_tail="",
            exit_code=-1,
            error="timeout",
        )

    stderr_tail = completed.stderr[-2000:] if completed.stderr else ""
    exit_code = completed.returncode

    if exit_code == 0:
        return StaticLinkResult(
            ok=True,
            binary_path=str(out_dir / "fuzz_bin"),
            link_flags_used=final_extra,
            stderr_tail=stderr_tail,
            exit_code=exit_code,
            error="",
        )

    missing = diagnose_link_error(completed.stderr).missing_libs
    if missing:
        new_flags = [f for f in missing if f not in final_extra]
        if new_flags:
            final_extra = final_extra + new_flags
            argv = _build_argv(
                compiler,
                harness_copy.name,
                libs,
                final_extra,
                include_flags,
                deduped_defines,
            )
            cmd = build_bwrap_cmd(
                argv,
                work_dir=out_dir,
                read_only_binds=ro_binds,
                env=build_scrubbed_env(),
                policy=policy,
            )
            try:
                completed = subprocess.run(
                    cmd,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=timeout_seconds,
                    check=False,
                )
            except OSError:
                return StaticLinkResult(
                    ok=False,
                    binary_path="",
                    link_flags_used=final_extra,
                    stderr_tail="",
                    exit_code=-1,
                    error="timeout",
                )
            except subprocess.TimeoutExpired:
                return StaticLinkResult(
                    ok=False,
                    binary_path="",
                    link_flags_used=final_extra,
                    stderr_tail="",
                    exit_code=-1,
                    error="timeout",
                )
            stderr_tail = completed.stderr[-2000:] if completed.stderr else ""
            exit_code = completed.returncode

    return StaticLinkResult(
        ok=exit_code == 0,
        binary_path=str(out_dir / "fuzz_bin") if exit_code == 0 else "",
        link_flags_used=final_extra,
        stderr_tail=stderr_tail,
        exit_code=exit_code,
        error="link failed" if exit_code != 0 else "",
    )
