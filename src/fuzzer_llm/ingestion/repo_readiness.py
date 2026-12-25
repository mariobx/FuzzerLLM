"""Multi-language repo fuzzing readiness scorer & onboarding wizard.

This module inspects an arbitrary repository and produces a 0-100 Fuzzing
Readiness Score along with detected languages, build systems, toolchains,
existing fuzz directories, recommended fuzzing targets, detected input
formats, Rust unsafe-site counts, and a concrete ``fuzzerllm`` onboarding
playbook.

The module is entirely static: it never executes target code. It only reads
files, runs lightweight scanners, and reports findings.
"""

from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fuzzer_llm.ingestion.callgraph_centrality import (
    build_callgraph_report,
)
from fuzzer_llm.ingestion.rust_unsafe_scanner import (
    scan_rust_unsafe_surface,
)
from fuzzer_llm.verification.format_seed_bank import (
    detect_formats_for_project,
)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_BUILDFILE_TO_SYSTEM: dict[str, str] = {
    "pyproject.toml": "pyproject.toml",
    "setup.py": "setup.py",
    "Cargo.toml": "Cargo.toml",
    "CMakeLists.txt": "CMakeLists.txt",
    "Makefile": "Makefile",
    "makefile": "Makefile",
    "go.mod": "go.mod",
    "package.json": "package.json",
}

_LANGUAGE_EXTENSIONS: dict[str, list[str]] = {
    "python": [".py"],
    "c": [".c", ".h"],
    "cpp": [".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx"],
    "rust": [".rs"],
    "go": [".go"],
}

_TOOLCHAIN_BINARIES: list[str] = ["clang", "bwrap", "cargo", "go", "node", "python3"]

_FUZZ_DIR_NAMES: set[str] = {
    "fuzz",
    "fuzzing",
    "oss-fuzz",
    ".clusterfuzzlite",
}

_CI_FUZZ_GLOB = ".github/workflows/*fuzz*"

_MAX_TARGETS = 5


@dataclass
class ToolchainStatus:
    """Status of a single local toolchain binary."""

    name: str
    available: bool
    path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the toolchain status to a plain dict."""
        return {
            "name": self.name,
            "available": self.available,
            "path": self.path,
        }


@dataclass
class RepoReadinessReport:
    """Comprehensive fuzzing readiness report for a repository."""

    root_dir: str
    readiness_score: int
    tier: str
    detected_languages: list[str]
    build_systems: list[str]
    existing_fuzz_dirs: list[str]
    toolchains: list[ToolchainStatus]
    detected_formats: list[str]
    top_targets: list[dict[str, Any]]
    rust_unsafe_sites: int
    onboarding_commands: list[str]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the readiness report to a plain dict."""
        return {
            "root_dir": self.root_dir,
            "readiness_score": self.readiness_score,
            "tier": self.tier,
            "detected_languages": list(self.detected_languages),
            "build_systems": list(self.build_systems),
            "existing_fuzz_dirs": list(self.existing_fuzz_dirs),
            "toolchains": [t.to_dict() for t in self.toolchains],
            "detected_formats": list(self.detected_formats),
            "top_targets": [dict(t) for t in self.top_targets],
            "rust_unsafe_sites": self.rust_unsafe_sites,
            "onboarding_commands": list(self.onboarding_commands),
        }

    def to_markdown(self) -> str:
        """Render the readiness report as a Markdown document."""
        lines: list[str] = []
        lines.append("# Fuzzing Readiness Report")
        lines.append("")
        lines.append(f"- **Root:** `{self.root_dir}`")
        lines.append(f"- **Readiness Score:** {self.readiness_score}/100")
        lines.append(f"- **Tier:** `{self.tier}`")
        lines.append("")
        lines.append("## Detected Languages")
        if self.detected_languages:
            for lang in self.detected_languages:
                lines.append(f"- {lang}")
        else:
            lines.append("- _none detected_")
        lines.append("")
        lines.append("## Build Systems")
        if self.build_systems:
            for bs in self.build_systems:
                lines.append(f"- `{bs}`")
        else:
            lines.append("- _none detected_")
        lines.append("")
        lines.append("## Existing Fuzz Directories")
        if self.existing_fuzz_dirs:
            for d in self.existing_fuzz_dirs:
                lines.append(f"- `{d}`")
        else:
            lines.append("- _none detected_")
        lines.append("")
        lines.append("## Toolchains")
        for tc in self.toolchains:
            status = "available" if tc.available else "missing"
            location = f" at `{tc.path}`" if tc.path else ""
            lines.append(f"- {tc.name}: {status}{location}")
        lines.append("")
        lines.append("## Detected Input Formats")
        if self.detected_formats:
            for fmt in self.detected_formats:
                lines.append(f"- {fmt}")
        else:
            lines.append("- _none detected_")
        lines.append("")
        lines.append("## Top Fuzzing Targets")
        if self.top_targets:
            for idx, target in enumerate(self.top_targets, start=1):
                lines.append(
                    f"{idx}. `{target.get('qualname', '?')}` "
                    f"(pagerank={target.get('pagerank', 0.0):.3f}, "
                    f"fuzz_roi={target.get('fuzz_roi_score', 0.0):.3f})"
                )
        else:
            lines.append("- _no fuzzable targets discovered_")
        lines.append("")
        lines.append("## Rust Unsafe Sites")
        lines.append(f"- {self.rust_unsafe_sites}")
        lines.append("")
        lines.append("## Onboarding Playbook")
        if self.onboarding_commands:
            for idx, cmd in enumerate(self.onboarding_commands, start=1):
                lines.append(f"{idx}. `{cmd}`")
        else:
            lines.append("- _no commands generated_")
        lines.append("")
        return "\n".join(lines)


def _detect_build_systems(root_dir: Path) -> list[str]:
    """Return the build systems detected at the repository root."""
    systems: list[str] = []
    for filename, system in _BUILDFILE_TO_SYSTEM.items():
        if (root_dir / filename).exists() and system not in systems:
            systems.append(system)
    return systems


def _detect_languages(root_dir: Path) -> list[str]:
    """Return the source languages detected by file extension."""
    detected: list[str] = []
    for language, extensions in _LANGUAGE_EXTENSIONS.items():
        for ext in extensions:
            for path in root_dir.rglob(f"*{ext}"):
                if path.is_file():
                    if language not in detected:
                        detected.append(language)
                    break
    return detected


def _detect_existing_fuzz_dirs(root_dir: Path) -> list[str]:
    """Return existing fuzz directories and CI fuzzing workflows."""
    found: list[str] = []
    for entry in _FUZZ_DIR_NAMES:
        if (root_dir / entry).exists():
            found.append(entry)
    for workflow in root_dir.glob(_CI_FUZZ_GLOB):
        rel = workflow.relative_to(root_dir).as_posix()
        if rel not in found:
            found.append(rel)
    return found


def _detect_toolchains() -> list[ToolchainStatus]:
    """Return the status of each local toolchain binary."""
    statuses: list[ToolchainStatus] = []
    for name in _TOOLCHAIN_BINARIES:
        path = shutil.which(name)
        statuses.append(
            ToolchainStatus(
                name=name,
                available=path is not None,
                path=path,
            )
        )
    return statuses


def _compute_readiness_score(
    build_systems: list[str],
    fuzzable_count: int,
    has_bwrap: bool,
    has_matching_toolchain: bool,
    has_fuzz_setup: bool,
    has_format_hints: bool,
) -> int:
    """Compute a 0-100 fuzzing readiness score from component signals."""
    score = 0
    if build_systems:
        score += 20
    if fuzzable_count > 0:
        score += 20
    if has_bwrap:
        score += 20
    if has_matching_toolchain:
        score += 20
    if has_fuzz_setup:
        score += 10
    if has_format_hints:
        score += 10
    return min(score, 100)


def _map_tier(score: int) -> str:
    """Map a numeric readiness score to a qualitative tier label."""
    if score >= 80:
        return "PRODUCTION_READY"
    if score >= 60:
        return "FUZZ_READY"
    if score >= 35:
        return "NEEDS_SETUP"
    return "EARLY"


def _build_onboarding_commands(
    detected_languages: list[str],
    build_systems: list[str],
    existing_fuzz_dirs: list[str],
    toolchains: list[ToolchainStatus],
    rust_unsafe_sites: int,
) -> list[str]:
    """Build a tailored list of ``fuzzerllm`` onboarding commands."""
    commands: list[str] = []
    has_bwrap = any(tc.name == "bwrap" and tc.available for tc in toolchains)

    commands.append("fuzzerllm introspect --root . --format json")

    if "rust" in detected_languages:
        commands.append("fuzzerllm rust-audit --root . --json")
        if rust_unsafe_sites > 0:
            commands.append("fuzzerllm rust-audit --root . --report")

    if existing_fuzz_dirs or has_bwrap:
        commands.append("fuzzerllm cifuzz --root . --ci")

    commands.append("fuzzerllm boost --root . --top 5")

    if "go" in detected_languages:
        commands.append("fuzzerllm arena --root . --dangerously-execute-created-code")

    if build_systems:
        commands.append("fuzzerllm harness --root . --build")

    return commands


def assess_repo_readiness(
    root_dir: Path, *, max_files: int = 200
) -> RepoReadinessReport:
    """Assess the fuzzing readiness of ``root_dir`` and build a report.

    This function is fully static: it never executes target code. It only
    inspects files, runs lightweight scanners, and reports findings.
    """
    root_str = str(root_dir.resolve())

    build_systems = _detect_build_systems(root_dir)
    detected_languages = _detect_languages(root_dir)
    existing_fuzz_dirs = _detect_existing_fuzz_dirs(root_dir)
    toolchains = _detect_toolchains()

    callgraph = build_callgraph_report(root_dir, max_files=max_files)
    fuzzable_count = len(callgraph.ranked_targets)

    formats = detect_formats_for_project(root_dir, max_files=max_files)
    detected_formats = [str(fmt) for fmt in formats]

    rust_unsafe_sites = 0
    if "rust" in detected_languages:
        surface = scan_rust_unsafe_surface(root_dir, max_files=max_files)
        rust_unsafe_sites = surface.total_unsafe_sites

    has_bwrap = any(tc.name == "bwrap" and tc.available for tc in toolchains)
    has_matching_toolchain = any(
        tc.available
        for tc in toolchains
        if tc.name in {"clang", "cargo", "go", "node", "python3"}
    )
    has_fuzz_setup = bool(existing_fuzz_dirs)
    has_format_hints = bool(detected_formats)

    score = _compute_readiness_score(
        build_systems=build_systems,
        fuzzable_count=fuzzable_count,
        has_bwrap=has_bwrap,
        has_matching_toolchain=has_matching_toolchain,
        has_fuzz_setup=has_fuzz_setup,
        has_format_hints=has_format_hints,
    )
    tier = _map_tier(score)

    top_targets = [t.to_dict() for t in callgraph.ranked_targets[:_MAX_TARGETS]]

    onboarding_commands = _build_onboarding_commands(
        detected_languages=detected_languages,
        build_systems=build_systems,
        existing_fuzz_dirs=existing_fuzz_dirs,
        toolchains=toolchains,
        rust_unsafe_sites=rust_unsafe_sites,
    )

    return RepoReadinessReport(
        root_dir=root_str,
        readiness_score=score,
        tier=tier,
        detected_languages=detected_languages,
        build_systems=build_systems,
        existing_fuzz_dirs=existing_fuzz_dirs,
        toolchains=toolchains,
        detected_formats=detected_formats,
        top_targets=top_targets,
        rust_unsafe_sites=rust_unsafe_sites,
        onboarding_commands=onboarding_commands,
    )
