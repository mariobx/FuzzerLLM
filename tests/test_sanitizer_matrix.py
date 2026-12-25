import json
import subprocess
from pathlib import Path

import pytest

from fuzzer_llm.verification.sanitizer_matrix import (
    SanitizerCompatibilityReport,
    SanitizerProfile,
    get_sanitizer_profile,
    recommend_ensemble_lanes,
    validate_sanitizer_combination,
)


def test_compatible_vs_conflicting_sanitizer_combinations() -> None:
    report = validate_sanitizer_combination(["asan", "ubsan"], "c")
    assert report.compatible is True
    assert report.conflicts == []

    report = validate_sanitizer_combination(["asan", "msan"], "c")
    assert report.compatible is False
    assert len(report.conflicts) >= 1
    assert len(report.recommended_lanes) >= 2

    report = validate_sanitizer_combination(["asan", "tsan"], "cpp")
    assert report.compatible is False
    assert len(report.conflicts) >= 1

    assert isinstance(report, SanitizerCompatibilityReport)
    assert json.loads(json.dumps(report.to_dict())) == report.to_dict()
    assert isinstance(report.to_markdown(), str)
    assert report.to_markdown()


def test_profiles_and_unknown_sanitizer_and_live_clang_flags(tmp_path: Path) -> None:
    asan = get_sanitizer_profile("asan", "c")
    assert isinstance(asan, SanitizerProfile)
    assert any(flag == "-fsanitize=address" for flag in asan.compile_flags)
    assert "ASAN_OPTIONS" in asan.runtime_env

    ubsan = get_sanitizer_profile("ubsan", "c")
    assert isinstance(ubsan, SanitizerProfile)
    assert any(flag == "-fsanitize=undefined" for flag in ubsan.compile_flags)
    assert "UBSAN_OPTIONS" in ubsan.runtime_env

    with pytest.raises(ValueError):
        get_sanitizer_profile("does_not_exist", "c")

    source = tmp_path / "tiny.c"
    source.write_text("int main(void) { return 0; }\n")
    binary = tmp_path / "tiny.o"

    result = subprocess.run(
        ["clang", "-c", *asan.compile_flags, str(source), "-o", str(binary)],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert binary.exists()


def test_recommend_ensemble_lanes_all_languages() -> None:
    for language in ("c", "cpp", "rust", "go", "python", "js"):
        lanes = recommend_ensemble_lanes(language)
        assert lanes, language
        assert all(isinstance(lane, dict) for lane in lanes)
        assert any("sanitizers" in lane for lane in lanes)
