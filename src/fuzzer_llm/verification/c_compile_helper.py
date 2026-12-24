from __future__ import annotations

from pathlib import Path

from fuzzer_llm.verification.c_link_diag import diagnose_link_error
from fuzzer_llm.verification.c_source_filter import discover_c_library_sources


def build_c_compile_argv(
    *,
    compiler: str,
    harness_arg: str,
    out_bin_arg: str,
    src_dir: Path | None,
    language: str = "c",
    in_sandbox: bool = True,
    extra_link_flags: list[str] | None = None,
) -> list[str]:
    """Build clang/clang++ libFuzzer+ASan+UBSan compile argv excluding test/main sources."""
    argv = [compiler]

    # Base flags for fuzzing
    argv.extend(["-g", "-O1", "-fsanitize=fuzzer,address,undefined"])

    if src_dir is not None:
        # Discover valid library sources (skipping tests, unity, fuzz, and main functions)
        sources = discover_c_library_sources(src_dir, language=language)

        # Include directories
        if in_sandbox:
            argv.append("-I/src")
            inc_dir = src_dir / "include"
            if inc_dir.is_dir():
                argv.append("-I/src/include")
        else:
            src_resolved = src_dir.resolve()
            argv.append(f"-I{src_resolved}")
            inc_dir = src_dir / "include"
            if inc_dir.is_dir():
                argv.append(f"-I{inc_dir.resolve()}")

        # Map sources for sandbox or host
        for src_path in sources:
            if in_sandbox:
                # Map to /src/<rel_path> for bwrap RO mounts
                try:
                    rel_path = src_path.relative_to(src_dir)
                    argv.append(f"/src/{rel_path}")
                except ValueError:
                    argv.append(str(src_path))
            else:
                argv.append(str(src_path))

    # Add the harness file
    argv.append(harness_arg)

    # Output binary flag
    argv.extend(["-o", out_bin_arg])

    # Add extra link flags (e.g. from diagnose_link_error)
    if extra_link_flags:
        argv.extend(extra_link_flags)

    return argv


def suggest_retry_flags(stderr: str, existing_flags: list[str]) -> list[str]:
    """Return newly detected missing system link flags (e.g. ['-lm']) not already in existing_flags."""
    diag = diagnose_link_error(stderr)
    existing_set = set(existing_flags)
    return sorted(set(diag.missing_libs) - existing_set)
