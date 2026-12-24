from __future__ import annotations

import re
from pathlib import Path


def has_c_main_entrypoint(source_text: str) -> bool:
    """Return True if source_text defines a C/C++ main() function (ignoring comments and calling-convention macros)."""
    # Remove block comments /* ... */
    text = re.sub(r"/\*.*?\*/", "", source_text, flags=re.DOTALL)
    # Remove line comments // ...
    text = re.sub(r"//.*", "", text)

    # Pattern explanation:
    # (?m) -> Multiline mode
    # ^\s* -> Start of line with optional whitespace
    # (?:int|signed) -> Return type
    # \s+ -> whitespace
    # (?:[A-Z_][A-Z0-9_]*\s+)? -> Optional calling convention macro (e.g., WINAPI)
    # main\s*\( -> function name and opening parenthesis
    # [^;]*? -> non-greedy match of arguments (avoiding semicolons)
    # \)\s*\{ -> closing parenthesis and opening brace to ensure it's a definition, not a declaration
    pattern = r"(?m)^\s*(?:int|signed)\s+(?:[A-Z_][A-Z0-9_]*\s+)?main\s*\([^;]*?\)\s*\{"

    return bool(re.search(pattern, text))


def discover_c_library_sources(src_dir: Path, *, language: str = "c") -> list[Path]:
    """Return sorted library .c (or .cc/.cpp) files excluding test/fuzz/bench/example/unity dirs and main() files."""
    if language == "c":
        extensions = {".c"}
    elif language == "cpp":
        extensions = {".cc", ".cpp"}
    else:
        extensions = set()

    exclude_patterns = [
        "/test/",
        "/tests/",
        "/fuzz/",
        "/fuzzing/",
        "/bench/",
        "/example/",
        "/examples/",
        "/unity/",
        "/test.c",
        "test_",
        "bench_",
        "_test.",
        "/test.",
    ]

    discovered_files: list[Path] = []

    for path in src_dir.rglob("*"):
        if path.suffix not in extensions:
            continue

        if not path.is_file():
            continue

        # Check path against exclusion rules
        rel_path_str = f"/{path.relative_to(src_dir).as_posix().lower()}"
        if any(pattern in rel_path_str for pattern in exclude_patterns):
            continue

        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
            if not has_c_main_entrypoint(content):
                discovered_files.append(path)
        except OSError:
            continue

    return sorted(discovered_files)
