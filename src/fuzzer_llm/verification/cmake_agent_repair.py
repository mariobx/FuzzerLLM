from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class BuildRepairHint:
    """Represents suggested flags to fix a failed build configuration."""

    build_system: str
    suggested_args: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)


def suggest_build_repair_args(
    build_system: str,
    stderr: str,
    existing_args: list[str] | None = None,
) -> BuildRepairHint:
    """
    Analyze configure/build stderr and return non-duplicate retry flags.

    This function implements deterministic heuristics to suggest flags that
    disable problematic components (tests, examples, docs) or relax strict
    compiler requirements (Werror) to allow a successful static library build.
    """
    suggested: list[str] = []
    reasons: list[str] = []
    existing = set(existing_args) if existing_args is not None else set()

    # Normalize stderr for easier matching
    err_lower = stderr.lower()
    bs_lower = build_system.lower()

    if bs_lower == "cmake":
        # 1. Testing failures
        test_patterns = [r"\b(?:build_testing|unity|gtest|ctest|tests?)\b"]
        if any(re.search(p, err_lower) for p in test_patterns):
            for flag in ["-DBUILD_TESTING=OFF"]:
                if flag not in existing:
                    suggested.append(flag)
            reasons.append("Detected testing/unit-test failure; disabling tests.")

        # 2. Werror failures
        if "werror" in err_lower or "treated as error" in err_lower:
            for flag in ["-DCMAKE_C_FLAGS=-Wno-error", "-DCMAKE_CXX_FLAGS=-Wno-error"]:
                if flag not in existing:
                    suggested.append(flag)
            reasons.append("Detected compiler warnings treated as errors; relaxing Werror.")

        # 3. Policy version issues
        if "cmake_policy_version_minimum" in err_lower or "compatibility with cmake < 3.5" in err_lower:
            flag = "-DCMAKE_POLICY_VERSION_MINIMUM=3.5"
            if flag not in existing:
                suggested.append(flag)
            reasons.append("Detected CMake policy version incompatibility.")

        # 4. Examples failures
        if re.search(r"\bbuild_examples\b|\bexamples/", err_lower):
            flag = "-DBUILD_EXAMPLES=OFF"
            if flag not in existing:
                suggested.append(flag)
            reasons.append("Detected examples build failure; disabling examples.")

    elif bs_lower == "meson":
        # 1. Testing failures
        if any(p in err_lower for p in ["tests", "gtest", "cmocka"]):
            flag = "-Dtests=false"
            if flag not in existing:
                suggested.append(flag)
            reasons.append("Detected Meson test failure; disabling tests.")

        # 2. Werror failures
        if "werror" in err_lower or "treated as error" in err_lower:
            flag = "-Dwerror=false"
            if flag not in existing:
                suggested.append(flag)
            reasons.append("Detected Meson werror failure; disabling werror.")

    elif bs_lower in ("autotools", "make") and ("werror" in err_lower or "treated as error" in err_lower):
        # 1. Werror failures
        flag = "CFLAGS=-Wno-error"
        if flag not in existing:
            suggested.append(flag)
        reasons.append("Detected Autotools/Make Werror; relaxing CFLAGS.")

    # Deduplicate suggested args while preserving order
    seen_suggested = set()
    final_suggested: list[str] = []
    for s in suggested:
        if s not in seen_suggested:
            final_suggested.append(s)
            seen_suggested.add(s)

    return BuildRepairHint(
        build_system=build_system,
        suggested_args=final_suggested,
        reasons=reasons,
    )
