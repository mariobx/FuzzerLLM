"""Pure-Python multi-target build-file indexer generators (CMake, Cargo, Go).

Zero execution: these helpers only render build-file *contents* as strings.
"""

from __future__ import annotations

__all__ = ["render_cargo_fuzz_manifest", "render_cmake_fuzz_targets", "render_go_mod"]


def _sanitize(name: str) -> str:
    """Return a filesystem-safe target name (alphanumerics and underscores)."""
    cleaned = "".join(ch if (ch.isalnum() or ch == "_") else "_" for ch in name)
    return cleaned or "fuzz_target"


def render_cmake_fuzz_targets(
    target_names: list[str], *, cxx_standard: int = 17
) -> str:
    """Render a CMakeLists.txt that builds one executable per fuzz target."""
    lines: list[str] = []
    lines.append("cmake_minimum_required(VERSION 3.16)")
    lines.append("project(fuzz_targets)")
    lines.append(f"set(CMAKE_CXX_STANDARD {cxx_standard})")
    lines.append("set(CMAKE_CXX_STANDARD_REQUIRED ON)")
    for target in target_names:
        safe = _sanitize(target)
        lines.append(f"add_executable({safe} {safe}.cpp)")
        lines.append(f"target_link_libraries({safe} PRIVATE $ENV{{LIB_FUZZING_ENGINE}})")
    return "\n".join(lines) + "\n"


def render_cargo_fuzz_manifest(package_name: str, target_names: list[str]) -> str:
    """Render a Cargo.toml manifest for a set of fuzz binaries."""
    lines: list[str] = []
    lines.append("[package]")
    lines.append(f"name = \"{package_name}-fuzz\"")
    lines.append("version = \"0.1.0\"")
    lines.append("edition = \"2021\"")
    lines.append("publish = false")
    lines.append("")
    lines.append("[dependencies]")
    lines.append("libfuzzer-sys = \"0.4\"")
    lines.append("")
    for target in target_names:
        safe = _sanitize(target)
        lines.append("[[bin]]")
        lines.append(f"name = \"{safe}\"")
        lines.append(f'path = "fuzz_targets/{safe}.rs"')
        lines.append("test = false")
        lines.append("doc = false")
        lines.append("bench = false")
        lines.append("")
    return "\n".join(lines).rstrip("\n") + "\n"


def render_go_mod(module_path: str, *, go_version: str = "1.22") -> str:
    """Render a go.mod file for the given module and Go version."""
    return f"module {module_path}\ngo {go_version}\n"
