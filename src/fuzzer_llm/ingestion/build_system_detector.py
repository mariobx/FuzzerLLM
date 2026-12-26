from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

BuildSystemKind = Literal[
    "cmake",
    "meson",
    "autotools",
    "make",
    "cargo",
    "go",
    "npm",
    "gradle",
    "swiftpm",
    "unknown",
]

_CMAKE_TARGET_RE = re.compile(r"add_library\(\s*([A-Za-z0-9_.-]+)")
_MESON_TARGET_RE = re.compile(
    r"(?:static_library|shared_library|library)\(\s*['\"]([^'\"]+)['\"]"
)
_CARGO_NAME_RE = re.compile(r"^name\s*=\s*\"([^\"]+)\"", re.MULTILINE)
_CARGO_LIB_NAME_RE = re.compile(
    r"^\[lib\][^\n]*\n(?:(?!^\[).)*?^name\s*=\s*\"([^\"]+)\"",
    re.MULTILINE | re.DOTALL,
)
_GO_MODULE_RE = re.compile(r"^module\s+(\S+)", re.MULTILINE)
_GRADLE_SETTINGS_NAME_RE = re.compile(
    r"^\s*rootProject\.name\s*=\s*[\"']([^\"']+)[\"']", re.MULTILINE
)
_SWIFTPM_LIB_RE = re.compile(r"\.library\(\s*name:\s*\"([^\"]+)\"")
_GRADLE_FILES = ("build.gradle.kts", "build.gradle")
_SETTINGS_FILES = ("settings.gradle.kts", "settings.gradle")


@dataclass(frozen=True)
class BuildSystemInfo:
    kind: BuildSystemKind
    root_dir: str
    manifest_path: str
    detected_targets: list[str] = field(default_factory=list)
    extra_build_files: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _find_first_existing(directory: Path, names: tuple[str, ...]) -> Path | None:
    for name in names:
        candidate = directory / name
        if candidate.is_file():
            return candidate
    return None


def _read_bounded(path: Path, max_bytes: int = 1_048_576) -> str:
    """Read up to *max_bytes* from *path*, decoding as UTF-8 with replacement."""
    with open(path, "rb") as f:
        raw = f.read(max_bytes)
    return raw.decode("utf-8", errors="replace")

def _detect_cmake(src_dir: Path) -> BuildSystemInfo | None:
    manifest = src_dir / "CMakeLists.txt"
    if not manifest.is_file():
        return None
    targets: list[str] = []
    try:
        content = _read_bounded(manifest)
    except (OSError, UnicodeDecodeError):
        content = ""
    for match in _CMAKE_TARGET_RE.finditer(content):
        target = match.group(1)
        if target not in targets:
            targets.append(target)
    return BuildSystemInfo(
        kind="cmake",
        root_dir=str(src_dir),
        manifest_path=str(manifest),
        detected_targets=targets,
        extra_build_files=[str(src_dir / "CMakeLists.txt")],
        notes=["Static detection of CMake build system."],
    )


def _detect_meson(src_dir: Path) -> BuildSystemInfo | None:
    manifest = src_dir / "meson.build"
    if not manifest.is_file():
        return None
    targets: list[str] = []
    try:
        content = _read_bounded(manifest)
    except (OSError, UnicodeDecodeError):
        content = ""
    for match in _MESON_TARGET_RE.finditer(content):
        target = match.group(1)
        if target not in targets:
            targets.append(target)
    return BuildSystemInfo(
        kind="meson",
        root_dir=str(src_dir),
        manifest_path=str(manifest),
        detected_targets=targets,
        extra_build_files=[str(manifest)],
        notes=["Static detection of Meson build system."],
    )


def _detect_autotools(src_dir: Path) -> BuildSystemInfo | None:
    manifest = _find_first_existing(src_dir, ("configure.ac", "configure"))
    if manifest is None:
        return None
    return BuildSystemInfo(
        kind="autotools",
        root_dir=str(src_dir),
        manifest_path=str(manifest),
        extra_build_files=[str(manifest)],
        notes=["Static detection of Autotools build system."],
    )


def _detect_make(src_dir: Path) -> BuildSystemInfo | None:
    manifest = _find_first_existing(src_dir, ("Makefile", "GNUmakefile"))
    if manifest is None:
        return None
    return BuildSystemInfo(
        kind="make",
        root_dir=str(src_dir),
        manifest_path=str(manifest),
        extra_build_files=[str(manifest)],
        notes=["Static detection of Make build system."],
    )


def _detect_cargo(src_dir: Path) -> BuildSystemInfo | None:
    manifest = src_dir / "Cargo.toml"
    if not manifest.is_file():
        return None
    targets: list[str] = []
    try:
        content = _read_bounded(manifest)
    except (OSError, UnicodeDecodeError):
        content = ""
    name_match = _CARGO_NAME_RE.search(content)
    if name_match:
        targets.append(name_match.group(1))
    lib_match = _CARGO_LIB_NAME_RE.search(content)
    if lib_match:
        lib_name = lib_match.group(1)
        if lib_name not in targets:
            targets.append(lib_name)
    return BuildSystemInfo(
        kind="cargo",
        root_dir=str(src_dir),
        manifest_path=str(manifest),
        detected_targets=targets,
        extra_build_files=[str(manifest)],
        notes=["Static detection of Cargo build system."],
    )


def _detect_go(src_dir: Path) -> BuildSystemInfo | None:
    manifest = src_dir / "go.mod"
    if not manifest.is_file():
        return None
    targets: list[str] = []
    try:
        content = _read_bounded(manifest)
    except (OSError, UnicodeDecodeError):
        content = ""
    for match in _GO_MODULE_RE.finditer(content):
        module_name = match.group(1)
        if module_name not in targets:
            targets.append(module_name)
    return BuildSystemInfo(
        kind="go",
        root_dir=str(src_dir),
        manifest_path=str(manifest),
        detected_targets=targets,
        extra_build_files=[str(manifest)],
        notes=["Static detection of Go build system."],
    )


def _detect_npm(src_dir: Path) -> BuildSystemInfo | None:
    manifest = src_dir / "package.json"
    if not manifest.is_file():
        return None
    name = ""
    main = ""
    exports = ""
    try:
        data = json.loads(_read_bounded(manifest))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        data = None
    if isinstance(data, dict):
        raw_name = data.get("name")
        name = raw_name if isinstance(raw_name, str) else ""
        raw_main = data.get("main")
        main = raw_main if isinstance(raw_main, str) else ""
        raw_exports = data.get("exports")
        exports = raw_exports if isinstance(raw_exports, str) else ""
    targets = [name] if name else []
    notes = ["Static detection of npm build system."]
    if main:
        notes.append(f"main entry: {main}")
    if exports:
        notes.append(f"exports field present: {exports}")
    return BuildSystemInfo(
        kind="npm",
        root_dir=str(src_dir),
        manifest_path=str(manifest),
        detected_targets=targets,
        extra_build_files=[str(manifest)],
        notes=notes,
    )


def _detect_gradle(src_dir: Path) -> BuildSystemInfo | None:
    settings = _find_first_existing(src_dir, _SETTINGS_FILES)
    manifest = _find_first_existing(src_dir, _GRADLE_FILES)
    if settings is None and manifest is None:
        return None
    project_name = ""
    if settings is not None:
        try:
            content = _read_bounded(settings)
        except (OSError, UnicodeDecodeError):
            content = ""
        match = _GRADLE_SETTINGS_NAME_RE.search(content)
        if match:
            project_name = match.group(1)
    if not project_name:
        project_name = src_dir.name
    detected_targets = [project_name] if project_name else []
    return BuildSystemInfo(
        kind="gradle",
        root_dir=str(src_dir),
        manifest_path=str(settings) if settings is not None else str(manifest),
        detected_targets=detected_targets,
        extra_build_files=[str(path) for path in (settings, manifest) if path is not None],
        notes=["Static detection of Gradle build system."],
    )


def _detect_swiftpm(src_dir: Path) -> BuildSystemInfo | None:
    manifest = src_dir / "Package.swift"
    if not manifest.is_file():
        return None
    targets: list[str] = []
    try:
        content = _read_bounded(manifest)
    except (OSError, UnicodeDecodeError):
        content = ""
    for match in _SWIFTPM_LIB_RE.finditer(content):
        target = match.group(1)
        if target not in targets:
            targets.append(target)
    return BuildSystemInfo(
        kind="swiftpm",
        root_dir=str(src_dir),
        manifest_path=str(manifest),
        detected_targets=targets,
        extra_build_files=[str(manifest)],
        notes=["Static detection of Swift Package Manager build system."],
    )


def _detect_unknown(src_dir: Path) -> BuildSystemInfo:
    return BuildSystemInfo(
        kind="unknown",
        root_dir=str(src_dir),
        manifest_path="",
        notes=["No recognized build system manifest found."],
    )


def detect_build_systems(src_dir: Path) -> list[BuildSystemInfo]:
    """Statically detect all build systems at src_dir (zero execution)."""
    results: list[BuildSystemInfo] = []
    seen_manifests: set[str] = set()

    for detector in (
        _detect_cmake,
        _detect_meson,
        _detect_autotools,
        _detect_cargo,
        _detect_go,
        _detect_npm,
        _detect_gradle,
        _detect_swiftpm,
        _detect_make,
    ):
        info = detector(src_dir)
        if info is None:
            continue
        manifest_key = info.manifest_path
        if manifest_key in seen_manifests:
            continue
        seen_manifests.add(manifest_key)
        results.append(info)

    return results


def primary_build_system(src_dir: Path) -> BuildSystemInfo:
    """Return the highest-priority BuildSystemInfo for src_dir (or kind='unknown')."""
    priority_order = (
        _detect_cmake,
        _detect_meson,
        _detect_autotools,
        _detect_cargo,
        _detect_go,
        _detect_npm,
        _detect_gradle,
        _detect_swiftpm,
        _detect_make,
    )
    for detector in priority_order:
        info = detector(src_dir)
        if info is not None:
            return info
    return _detect_unknown(src_dir)
