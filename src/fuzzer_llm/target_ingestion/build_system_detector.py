"""Wave S M631: Target Build-System Auto-Detector and Zero-Network bwrap Sanitizer Flag Matrix."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class BuildSystemSpec:
    """Immutable specification for a detected build system."""

    build_system: str = "unknown"
    language: str = "unknown"
    marker_files: tuple[str, ...] = ()
    offline_build_cmd: tuple[str, ...] = ()
    sanitizer_flags: tuple[str, ...] = ()
    coverage_flags: tuple[str, ...] = ()
    bwrap_notes: str = ""

    def to_dict(self) -> dict[str, object]:
        """Serialize to a plain dictionary."""
        return {
            "build_system": self.build_system,
            "language": self.language,
            "marker_files": list(self.marker_files),
            "offline_build_cmd": list(self.offline_build_cmd),
            "sanitizer_flags": list(self.sanitizer_flags),
            "coverage_flags": list(self.coverage_flags),
            "bwrap_notes": self.bwrap_notes,
        }


_UNKNOWN = BuildSystemSpec()

_BWRAP_BASE = "--unshare-all --die-with-parent"
_BWRAP_NET = f"{_BWRAP_BASE} --unshare-net"

_SPECS: list[tuple[tuple[str, ...], BuildSystemSpec]] = [
    (
        ("Cargo.toml",),
        BuildSystemSpec(
            build_system="cargo",
            language="rust",
            marker_files=("Cargo.toml",),
            offline_build_cmd=("cargo", "build", "--offline"),
            sanitizer_flags=("-Zsanitizer=address",),
            coverage_flags=("-Cinstrument-coverage",),
            bwrap_notes=f"{_BWRAP_NET} --ro-bind /usr /usr",
        ),
    ),
    (
        ("CMakeLists.txt",),
        BuildSystemSpec(
            build_system="cmake",
            language="c_cpp",
            marker_files=("CMakeLists.txt",),
            offline_build_cmd=(
                "cmake", "-B", "build",
                "-DCMAKE_C_COMPILER=clang",
            ),
            sanitizer_flags=("-fsanitize=fuzzer,address,undefined",),
            coverage_flags=("-fprofile-instr-generate", "-fcoverage-mapping"),
            bwrap_notes=f"{_BWRAP_NET} --ro-bind /usr /usr",
        ),
    ),
    (
        ("meson.build",),
        BuildSystemSpec(
            build_system="meson",
            language="c_cpp",
            marker_files=("meson.build",),
            offline_build_cmd=(
                "meson", "setup", "build",
                "-Db_sanitize=address,undefined",
            ),
            sanitizer_flags=("-fsanitize=fuzzer,address,undefined",),
            coverage_flags=("-fprofile-instr-generate", "-fcoverage-mapping"),
            bwrap_notes=f"{_BWRAP_NET} --ro-bind /usr /usr",
        ),
    ),
    (
        ("configure.ac", "Makefile.am", "configure"),
        BuildSystemSpec(
            build_system="autotools",
            language="c_cpp",
            marker_files=("configure.ac", "Makefile.am", "configure"),
            offline_build_cmd=("./configure", "CC=clang"),
            sanitizer_flags=("-fsanitize=fuzzer,address,undefined",),
            coverage_flags=("-fprofile-instr-generate", "-fcoverage-mapping"),
            bwrap_notes=f"{_BWRAP_NET} --ro-bind /usr /usr",
        ),
    ),
    (
        ("go.mod",),
        BuildSystemSpec(
            build_system="go_mod",
            language="go",
            marker_files=("go.mod",),
            offline_build_cmd=(
                "go", "test", "-fuzz=Fuzz", "-fuzztime=60s",
            ),
            sanitizer_flags=("-race",),
            coverage_flags=("-cover",),
            bwrap_notes=f"{_BWRAP_NET} --ro-bind /usr/local/go /usr/local/go",
        ),
    ),
    (
        ("Package.swift",),
        BuildSystemSpec(
            build_system="swiftpm",
            language="swift",
            marker_files=("Package.swift",),
            offline_build_cmd=("swift", "build", "--sanitize=address"),
            sanitizer_flags=("--sanitize=address",),
            coverage_flags=("--enable-code-coverage",),
            bwrap_notes=f"{_BWRAP_NET} --ro-bind /usr /usr",
        ),
    ),
    (
        ("build.gradle", "build.gradle.kts", "pom.xml"),
        BuildSystemSpec(
            build_system="gradle_maven",
            language="kotlin",
            marker_files=("build.gradle", "build.gradle.kts", "pom.xml"),
            offline_build_cmd=("./gradlew", "build", "--offline"),
            sanitizer_flags=("-fsanitize=address",),
            coverage_flags=("--coverage",),
            bwrap_notes=f"{_BWRAP_NET} --ro-bind /usr/lib/jvm /usr/lib/jvm",
        ),
    ),
    (
        ("pyproject.toml", "setup.py", "setup.cfg"),
        BuildSystemSpec(
            build_system="pyproject",
            language="python",
            marker_files=("pyproject.toml", "setup.py", "setup.cfg"),
            offline_build_cmd=("python3", "-m", "pytest", "-q"),
            sanitizer_flags=("atheris",),
            coverage_flags=("coverage",),
            bwrap_notes=f"{_BWRAP_NET} --ro-bind /usr/lib/python3 /usr/lib/python3",
        ),
    ),
    (
        ("package.json", "tsconfig.json"),
        BuildSystemSpec(
            build_system="npm",
            language="ts",
            marker_files=("package.json", "tsconfig.json"),
            offline_build_cmd=("npm", "run", "build", "--offline"),
            sanitizer_flags=("jazzer.js",),
            coverage_flags=("v8-coverage",),
            bwrap_notes=f"{_BWRAP_NET} --ro-bind /usr/lib/node_modules /usr/lib/node_modules",
        ),
    ),
    (
        ("Makefile",),
        BuildSystemSpec(
            build_system="make",
            language="c_cpp",
            marker_files=("Makefile",),
            offline_build_cmd=("make",),
            sanitizer_flags=("-fsanitize=fuzzer,address,undefined",),
            coverage_flags=("-fprofile-instr-generate", "-fcoverage-mapping"),
            bwrap_notes=f"{_BWRAP_NET} --ro-bind /usr /usr",
        ),
    ),
]


def _safe_entries(repo_root: Path) -> set[str]:
    """Return top-level entry names, or empty set on any failure."""
    try:
        if not repo_root.is_dir():
            return set()
        return {e.name for e in repo_root.iterdir()}
    except (OSError, PermissionError):
        return set()


def _match(entries: set[str], markers: tuple[str, ...]) -> bool:
    """Return True if *any* marker file exists among top-level entries."""
    return any(m in entries for m in markers)


def detect_build_system(repo_root: Path) -> BuildSystemSpec:
    """Detect the primary build system by deterministic priority order.

    Returns the ``_UNKNOWN`` spec when *repo_root* is missing, empty,
    or does not contain a recognised marker file.
    """
    entries = _safe_entries(repo_root)
    if not entries:
        return _UNKNOWN

    for markers, spec in _SPECS:
        if _match(entries, markers):
            return spec

    return _UNKNOWN


def detect_all_build_systems(repo_root: Path) -> list[BuildSystemSpec]:
    """Return every matched build system (useful for multi-language repos)."""
    entries = _safe_entries(repo_root)
    if not entries:
        return []

    results: list[BuildSystemSpec] = []
    seen_systems: set[str] = set()

    for markers, spec in _SPECS:
        if _match(entries, markers) and spec.build_system not in seen_systems:
            results.append(spec)
            seen_systems.add(spec.build_system)

    return results