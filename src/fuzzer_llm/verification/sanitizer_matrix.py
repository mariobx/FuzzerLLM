"""Multi-Sanitizer Compatibility & Preset Generator.

Pure-stdlib, fully offline, deterministic module that builds a Multi-Sanitizer
Flag Matrix, verifies compatibility of sanitizer combinations, and synthesizes
Arena ensemble lane configurations for fuzzing workloads.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

__all__ = [
    "SanitizerName",
    "SanitizerProfile",
    "SanitizerCompatibilityReport",
    "get_sanitizer_profile",
    "validate_sanitizer_combination",
    "recommend_ensemble_lanes",
]

SanitizerName = Literal["asan", "ubsan", "msan", "tsan", "lsan", "cfi", "coverage", "none"]

# Mutual-exclusion map: sanitizer -> set of sanitizers it cannot coexist with.
_INCOMPATIBILITY: dict[str, frozenset[str]] = {
    "asan": frozenset({"msan", "tsan"}),
    "ubsan": frozenset(),
    "msan": frozenset({"asan", "tsan", "lsan"}),
    "tsan": frozenset({"asan", "msan", "lsan"}),
    "lsan": frozenset({"msan", "tsan"}),
    "cfi": frozenset(),
    "coverage": frozenset(),
    "none": frozenset(),
}


@dataclass(frozen=True)
class SanitizerProfile:
    """Static profile describing a single sanitizer for a language."""

    sanitizer: SanitizerName
    language: str
    compile_flags: list[str] = field(default_factory=list)
    link_flags: list[str] = field(default_factory=list)
    runtime_env: dict[str, str] = field(default_factory=dict)
    estimated_cpu_overhead_x: float = 1.0
    estimated_ram_overhead_x: float = 1.0
    bug_classes_detected: list[str] = field(default_factory=list)
    incompatible_with: list[SanitizerName] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of this profile."""

        return {
            "sanitizer": self.sanitizer,
            "language": self.language,
            "compile_flags": list(self.compile_flags),
            "link_flags": list(self.link_flags),
            "runtime_env": dict(self.runtime_env),
            "estimated_cpu_overhead_x": self.estimated_cpu_overhead_x,
            "estimated_ram_overhead_x": self.estimated_ram_overhead_x,
            "bug_classes_detected": list(self.bug_classes_detected),
            "incompatible_with": list(self.incompatible_with),
        }


@dataclass(frozen=True)
class SanitizerCompatibilityReport:
    """Result of validating a sanitizer combination."""

    requested: list[str]
    compatible: bool
    conflicts: list[str]
    recommended_lanes: list[dict[str, Any]]
    total_estimated_ram_overhead_x: float

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of this report."""

        return {
            "requested": list(self.requested),
            "compatible": self.compatible,
            "conflicts": list(self.conflicts),
            "recommended_lanes": [dict(lane) for lane in self.recommended_lanes],
            "total_estimated_ram_overhead_x": self.total_estimated_ram_overhead_x,
        }

    def to_markdown(self) -> str:
        """Render this report as a Markdown document."""

        lines: list[str] = []
        lines.append("## Sanitizer Compatibility Report")
        lines.append("")
        lines.append(f"- **Requested:** {', '.join(self.requested) or 'none'}")
        lines.append(f"- **Compatible:** {'yes' if self.compatible else 'no'}")
        lines.append(
            f"- **Conflicts:** {', '.join(self.conflicts) or 'none'}",
        )
        lines.append(
            f"- **Total estimated RAM overhead:** {self.total_estimated_ram_overhead_x:.2f}x",
        )
        lines.append("")
        if self.recommended_lanes:
            lines.append("### Recommended Lanes")
            lines.append("")
            lines.append("| Lane | Sanitizers | RAM Overhead |")
            lines.append("| --- | --- | --- |")
            for lane in self.recommended_lanes:
                lines.append(
                    f"| {lane['lane']} | {', '.join(lane['sanitizers'])} | "
                    f"{lane['estimated_ram_overhead_x']:.2f}x |",
                )
            lines.append("")
        else:
            lines.append("No lanes were synthesized.")
            lines.append("")
        return "\n".join(lines)


def _profile_for(sanitizer: str, language: str) -> SanitizerProfile:
    """Return the profile for a sanitizer, raising on unknown input."""

    sanitizer = sanitizer.lower()
    if sanitizer not in _INCOMPATIBILITY:
        raise ValueError(f"Unknown sanitizer: {sanitizer!r}")

    if sanitizer == "asan":
        return SanitizerProfile(
            sanitizer="asan",
            language=language,
            compile_flags=["-fsanitize=address"],
            link_flags=["-fsanitize=address"],
            runtime_env={
                "ASAN_OPTIONS": "detect_leaks=0:abort_on_error=1:symbolize=1",
            },
            estimated_cpu_overhead_x=2.0,
            estimated_ram_overhead_x=2.0,
            bug_classes_detected=[
                "heap-buffer-overflow",
                "stack-buffer-overflow",
                "use-after-free",
                "use-after-return",
                "heap-use-after-free",
            ],
            incompatible_with=["msan", "tsan"],
        )
    if sanitizer == "ubsan":
        return SanitizerProfile(
            sanitizer="ubsan",
            language=language,
            compile_flags=[
                "-fsanitize=undefined",
                "-fno-sanitize-recover=all",
            ],
            link_flags=["-fsanitize=undefined"],
            runtime_env={
                "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1",
            },
            estimated_cpu_overhead_x=1.5,
            estimated_ram_overhead_x=1.25,
            bug_classes_detected=[
                "signed-integer-overflow",
                "out-of-bounds",
                "invalid-shift",
                "null-pointer",
                "alignment",
            ],
            incompatible_with=[],
        )
    if sanitizer == "msan":
        return SanitizerProfile(
            sanitizer="msan",
            language=language,
            compile_flags=[
                "-fsanitize=memory",
                "-fsanitize-memory-track-origins=2",
            ],
            link_flags=["-fsanitize=memory"],
            runtime_env={
                "MSAN_OPTIONS": "halt_on_error=1",
            },
            estimated_cpu_overhead_x=2.5,
            estimated_ram_overhead_x=2.0,
            bug_classes_detected=[
                "use-of-uninitialized-value",
                "heap-use-after-free",
            ],
            incompatible_with=["asan", "tsan", "lsan"],
        )
    if sanitizer == "tsan":
        return SanitizerProfile(
            sanitizer="tsan",
            language=language,
            compile_flags=["-fsanitize=thread"],
            link_flags=["-fsanitize=thread"],
            runtime_env={
                "TSAN_OPTIONS": "halt_on_error=1",
            },
            estimated_cpu_overhead_x=5.0,
            estimated_ram_overhead_x=2.0,
            bug_classes_detected=[
                "data-race",
                "lock-order-inversion",
                "thread-leak",
            ],
            incompatible_with=["asan", "msan", "lsan"],
        )
    if sanitizer == "lsan":
        return SanitizerProfile(
            sanitizer="lsan",
            language=language,
            compile_flags=["-fsanitize=leak"],
            link_flags=["-fsanitize=leak"],
            runtime_env={
                "LSAN_OPTIONS": "detect_leaks=1:symbolize=1",
            },
            estimated_cpu_overhead_x=1.25,
            estimated_ram_overhead_x=1.5,
            bug_classes_detected=[
                "leak",
                "possible-leak",
            ],
            incompatible_with=["msan", "tsan"],
        )
    if sanitizer == "cfi":
        return SanitizerProfile(
            sanitizer="cfi",
            language=language,
            compile_flags=[
                "-fsanitize=cfi",
                "-flto",
                "-fvisibility=hidden",
            ],
            link_flags=["-fsanitize=cfi", "-flto"],
            runtime_env={},
            estimated_cpu_overhead_x=1.75,
            estimated_ram_overhead_x=1.5,
            bug_classes_detected=[
                "cfi-type-mismatch",
                "cfi-unrelated-vtable",
            ],
            incompatible_with=[],
        )
    if sanitizer == "coverage":
        return SanitizerProfile(
            sanitizer="coverage",
            language=language,
            compile_flags=[
                "-fprofile-instr-generate",
                "-fcoverage-mapping",
            ],
            link_flags=["-fprofile-instr-generate"],
            runtime_env={
                "LLVM_PROFILE_FILE": "coverage-%p-%m.profraw",
            },
            estimated_cpu_overhead_x=1.1,
            estimated_ram_overhead_x=1.1,
            bug_classes_detected=[],
            incompatible_with=[],
        )
    # sanitizer == "none"
    return SanitizerProfile(
        sanitizer="none",
        language=language,
        compile_flags=[],
        link_flags=[],
        runtime_env={},
        estimated_cpu_overhead_x=1.0,
        estimated_ram_overhead_x=1.0,
        bug_classes_detected=[],
        incompatible_with=[],
    )


def get_sanitizer_profile(sanitizer: str, language: str = "c") -> SanitizerProfile:
    """Return the sanitizer profile for the given sanitizer and language.

    Raises:
        ValueError: If the sanitizer is not recognized.
    """

    return _profile_for(sanitizer, language)


def _detect_conflicts(sanitizers: list[str]) -> list[str]:
    """Return a deterministic, de-duplicated list of conflict descriptions.

    Only conflicts between sanitizers that are BOTH present in the requested
    list are reported. Symmetric pairs are de-duplicated so each conflict
    appears exactly once.
    """

    normalized_set = set(san.lower() for san in sanitizers)
    conflicts: list[str] = []
    seen: set[tuple[str, str]] = set()
    for sanitizer in sanitizers:
        lowered = sanitizer.lower()
        for other in _INCOMPATIBILITY.get(lowered, frozenset()):
            if other not in normalized_set:
                continue
            key = tuple(sorted((lowered, other)))
            if key not in seen:
                seen.add(key)
                conflicts.append(f"{key[0]} conflicts with {key[1]}")
    return conflicts


def _build_lane(
    lane_name: str,
    sanitizers: list[str],
    language: str,
) -> dict[str, Any]:
    """Build a single Arena ensemble lane config for the given sanitizers."""

    profiles = [_profile_for(san, language) for san in sanitizers]
    compile_flags: list[str] = []
    link_flags: list[str] = []
    runtime_env: dict[str, str] = {}
    ram_overhead = 1.0
    for profile in profiles:
        compile_flags.extend(profile.compile_flags)
        link_flags.extend(profile.link_flags)
        runtime_env.update(profile.runtime_env)
        ram_overhead *= profile.estimated_ram_overhead_x

    return {
        "lane": lane_name,
        "sanitizers": list(sanitizers),
        "language": language,
        "compile_flags": compile_flags,
        "link_flags": link_flags,
        "runtime_env": dict(runtime_env),
        "estimated_cpu_overhead_x": max(
            profile.estimated_cpu_overhead_x for profile in profiles
        ),
        "estimated_ram_overhead_x": round(ram_overhead, 4),
    }


def _split_into_lanes(
    sanitizers: list[str],
    language: str,
) -> list[dict[str, Any]]:
    """Split a sanitizer set into compatible Arena ensemble lanes.

    Conflicting sanitizers are placed in separate lanes while mutually
    compatible ones share a lane.
    """

    ordered = [san.lower() for san in sanitizers]
    assigned: set[str] = set()
    lanes: list[dict[str, Any]] = []
    lane_index = 0

    for sanitizer in ordered:
        if sanitizer in assigned:
            continue
        group = [sanitizer]
        assigned.add(sanitizer)
        for other in ordered:
            if other in assigned:
                continue
            if other in _INCOMPATIBILITY.get(sanitizer, frozenset()):
                continue
            if sanitizer in _INCOMPATIBILITY.get(other, frozenset()):
                continue
            group.append(other)
            assigned.add(other)
        lane_name = f"lane_{sanitizer}_{'_'.join(sorted(group[1:]))}".replace(
            "_", "_"
        )
        lane_index += 1
        lanes.append(_build_lane(lane_name, group, language))

    return lanes


def validate_sanitizer_combination(
    sanitizers: list[str],
    language: str = "c",
) -> SanitizerCompatibilityReport:
    """Validate a sanitizer combination and synthesize compatible lanes.

    Even when a single-binary combination conflicts, compatible lanes are
    synthesized so the conflicting sanitizers can run as separate Arena
    ensemble lanes.
    """

    normalized = [san.lower() for san in sanitizers]
    conflicts = _detect_conflicts(normalized)
    compatible = not conflicts
    lanes = _split_into_lanes(normalized, language)

    total_ram = 0.0
    for lane in lanes:
        total_ram += lane["estimated_ram_overhead_x"]

    return SanitizerCompatibilityReport(
        requested=list(normalized),
        compatible=compatible,
        conflicts=conflicts,
        recommended_lanes=lanes,
        total_estimated_ram_overhead_x=round(total_ram, 4),
    )


def recommend_ensemble_lanes(
    language: str,
    *,
    ram_gb: float = 16.0,
    include_coverage: bool = True,
) -> list[dict[str, Any]]:
    """Return production-ready Arena lane configs tailored to a language."""

    language = language.lower()

    if language in ("c", "cpp"):
        base_sanitizers = ["asan", "ubsan"]
        if ram_gb >= 16:
            base_sanitizers.append("msan")
    elif language == "rust":
        base_sanitizers = ["asan"]
    elif language == "go":
        base_sanitizers = ["tsan"]
    elif language in ("python", "js"):
        base_sanitizers = ["none"]
    else:
        base_sanitizers = ["none"]

    lanes: list[dict[str, Any]] = []
    if include_coverage:
        lanes.append(_build_lane("lane_coverage", ["coverage"], language))

    lanes.extend(_split_into_lanes(base_sanitizers, language))
    return lanes
