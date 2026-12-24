"""Static generators for AFL++ CmpLog and LibAFL scaffolds.

This module emits pure static text templates and structured manifests for
setting up AFL++ CmpLog fuzzing and LibAFL harness crates. No target
execution, cargo, or gcc invocations are performed.
"""

from __future__ import annotations

from typing import Any


def render_afl_cmplog_sh(target_rel_path: str, target_name: str, *, language: str = "c") -> str:
    """Return a bash script compiling normal and CmpLog AFL++ binaries.

    The script builds a regular binary and a CmpLog-instrumented binary
    (using ``AFL_LLVM_CMPLOG=1``), then runs ``afl-fuzz`` invoking the
    cmplog variant with the provided dictionary.
    """
    cc = "afl-clang-fast++" if language == "cpp" else "afl-clang-fast"
    cmplog_cc = "afl-clang-fast++" if language == "cpp" else "afl-clang-fast"
    return (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n\n"
        f'TARGET_NAME="{target_name}"\n'
        f'TARGET_SRC="{target_rel_path}"\n'
        'SEED_DIR="seeds"\n'
        'FINDINGS_DIR="findings"\n'
        'DICT_FILE="fuzz.dict"\n\n'
        'mkdir -p "$SEED_DIR" "$FINDINGS_DIR"\n\n'
        'echo "[*] Building normal binary..."\n'
        f'{cc} -O2 -o "$TARGET_NAME" "$TARGET_SRC"\n\n'
        'echo "[*] Building CmpLog instrumented binary..."\n'
        'AFL_LLVM_CMPLOG=1 '
        f'{cmplog_cc} -O2 -o "${{TARGET_NAME}}_cmplog" "$TARGET_SRC"\n\n'
        'echo "[*] Starting afl-fuzz..."\n'
        'afl-fuzz -i "$SEED_DIR" -o "$FINDINGS_DIR" '
        '-c "./${TARGET_NAME}_cmplog" -x "$DICT_FILE" -- "$TARGET_NAME" @@\n'
    )


def render_libafl_cargo_toml(crate_name: str, target_name: str) -> str:
    """Return a Cargo.toml template for a standalone LibAFL harness crate."""
    return (
        "[package]\n"
        f'name = "{crate_name}"\n'
        'version = "0.1.0"\n'
        'edition = "2021"\n\n'
        '[dependencies]\n'
        'libafl = "0.15"\n'
        'libafl_bolts = "0.15"\n\n'
        '[[bin]]\n'
        f'name = "{target_name}"\n'
        'path = "src/main.rs"\n'
    )


def render_harness_manifest(
    target_id: str,
    language: str,
    engine: str,
    primary_file: str,
    *,
    extra_files: list[str] | None = None,
    oracle_mode: str = "auto",
) -> dict[str, Any]:
    """Return a structured manifest describing a fuzzing harness."""
    return {
        "schema_version": "1.0",
        "target_id": target_id,
        "language": language,
        "engine": engine,
        "primary_file": primary_file,
        "extra_files": list(extra_files) if extra_files else [],
        "oracle_mode": oracle_mode,
        "execution_mode": "static_only",
    }
