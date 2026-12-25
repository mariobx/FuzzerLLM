from __future__ import annotations

import json
import shlex
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class CompileEntry:
    """Represents the parsed compilation flags for a single file."""

    file: str
    directory: str
    include_dirs: list[str] = field(default_factory=list)
    defines: list[str] = field(default_factory=list)
    standards: list[str] = field(default_factory=list)
    extra_flags: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class CompileDatabaseSummary:
    """Summary of all compilation information extracted from a database."""

    path: str
    entry_count: int
    entries: list[CompileEntry] = field(default_factory=list)
    all_include_dirs: list[str] = field(default_factory=list)
    all_defines: list[str] = field(default_factory=list)
    standards: list[str] = field(default_factory=list)


def load_compile_commands(path: Path) -> CompileDatabaseSummary:
    """Parse compile_commands.json safely using shlex.split (zero execution)."""
    if not path.exists():
        return CompileDatabaseSummary(path=str(path), entry_count=0)

    try:
        with path.open("r", encoding="utf-8") as f:
            data = json.load(f)
    except (json.JSONDecodeError, OSError, TypeError, UnicodeDecodeError):
        return CompileDatabaseSummary(path=str(path), entry_count=0)

    if not isinstance(data, list):
        return CompileDatabaseSummary(path=str(path), entry_count=0)

    entries: list[CompileEntry] = []
    all_includes: set[str] = set()
    all_defines: set[str] = set()
    all_standards: set[str] = set()

    for item in data:
        if not isinstance(item, dict) or "file" not in item or "directory" not in item:
            continue

        file_path = item["file"]
        directory = item["directory"]

        if not isinstance(file_path, str) or not isinstance(directory, str):
            continue

        args: list[str] = []

        if "arguments" in item and isinstance(item["arguments"], list):
            args = item["arguments"]
        elif "command" in item and isinstance(item["command"], str):
            try:
                args = shlex.split(item["command"])
            except ValueError:
                continue

        if not args:
            continue

        if not all(isinstance(a, str) for a in args):
            continue

        inc_dirs: list[str] = []
        defs: list[str] = []
        stds: list[str] = []
        extras: list[str] = []

        idx = 0
        while idx < len(args):
            arg = args[idx]

            if arg.startswith("-I") and len(arg) > 2:
                inc_dirs.append(arg[2:])
                idx += 1
            elif arg.startswith("-isystem") and len(arg) > len("-isystem"):
                inc_dirs.append(arg[len("-isystem"):])
                idx += 1
            elif arg == "-isystem" and idx + 1 < len(args):
                inc_dirs.append(args[idx + 1])
                idx += 2
            elif arg.startswith("-D") and len(arg) > 2:
                defs.append(arg[2:])
                idx += 1
            elif arg == "-D" and idx + 1 < len(args):
                defs.append(args[idx + 1])
                idx += 2
            elif arg.startswith("-std="):
                stds.append(arg.split("=", 1)[1])
                extras.append(arg)
                idx += 1
            else:
                extras.append(arg)
                idx += 1

        entry = CompileEntry(
            file=file_path,
            directory=directory,
            include_dirs=inc_dirs,
            defines=defs,
            standards=stds,
            extra_flags=extras,
        )
        entries.append(entry)

        all_includes.update(inc_dirs)
        all_defines.update(defs)
        all_standards.update(stds)

    return CompileDatabaseSummary(
        path=str(path),
        entry_count=len(entries),
        entries=entries,
        all_include_dirs=sorted(list(all_includes)),
        all_defines=sorted(list(all_defines)),
        standards=sorted(list(all_standards)),
    )
