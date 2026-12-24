"""Pure-Python multi-target build-file indexer generators (CMake, Cargo, Go).

Zero execution: these helpers only render build-file *contents* as strings.
"""

from __future__ import annotations

import json
import re

__all__ = ["render_cargo_fuzz_manifest", "render_cmake_fuzz_targets", "render_go_mod"]

_SAFE_GO_MOD_RE = re.compile(r"^[A-Za-z0-9._/~+-]+$")


def _sanitize(name: str) -> str:
    """Return a filesystem-safe target name (alphanumerics and underscores)."""
    cleaned = "".join(ch if (ch.isalnum() or ch == "_") else "_" for ch in name)
    return cleaned or "fuzz_target"


def _dedupe_sanitized_names(target_names: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for raw in target_names:
        base = _sanitize(raw)
        candidate = base
        idx = 2
        while candidate in seen:
            candidate = f"{base}_{idx}"
            idx += 1
        seen.add(candidate)
        result.append(candidate)
    return result


def render_cmake_fuzz_targets(
    target_names: list[str], *, cxx_standard: int = 17
) -> str:
    """Render a CMakeLists.txt that builds one executable per fuzz target."""
    lines: list[str] = []
    lines.append("cmake_minimum_required(VERSION 3.16)")
    lines.append("project(fuzz_targets)")
    lines.append(f"set(CMAKE_CXX_STANDARD {int(cxx_standard)})")
    lines.append("set(CMAKE_CXX_STANDARD_REQUIRED ON)")
    for safe in _dedupe_sanitized_names(target_names):
        lines.append(f"add_executable({safe} {safe}.cpp)")
        lines.append(f"target_link_libraries({safe} PRIVATE $ENV{{LIB_FUZZING_ENGINE}})")
    return "\n".join(lines) + "\n"


def render_cargo_fuzz_manifest(package_name: str, target_names: list[str]) -> str:
    """Render a Cargo.toml manifest for a set of fuzz binaries."""
    clean_pkg = package_name.replace("\r", "").replace("\n", "")
    lines: list[str] = []
    lines.append("[package]")
    lines.append(f"name = {json.dumps(f'{clean_pkg}-fuzz')}")
    lines.append('version = "0.1.0"')
    lines.append('edition = "2021"')
    lines.append("publish = false")
    lines.append("")
    lines.append("[dependencies]")
    lines.append('libfuzzer-sys = "0.4"')
    lines.append("")
    for safe in _dedupe_sanitized_names(target_names):
        lines.append("[[bin]]")
        lines.append(f"name = {json.dumps(safe)}")
        lines.append(f"path = {json.dumps(f'fuzz_targets/{safe}.rs')}")
        lines.append("test = false")
        lines.append("doc = false")
        lines.append("bench = false")
        lines.append("")
    return "\n".join(lines).rstrip("\n") + "\n"


def render_go_mod(module_path: str, *, go_version: str = "1.22") -> str:
    """Render a go.mod file for the given module and Go version."""
    clean_mod = module_path.strip()
    if not clean_mod or not _SAFE_GO_MOD_RE.match(clean_mod):
        clean_mod = json.dumps(clean_mod.replace("\r", "").replace("\n", ""))
    clean_ver = str(go_version).strip().replace("\r", "").replace("\n", "")
    return f"module {clean_mod}\ngo {clean_ver}\n"
