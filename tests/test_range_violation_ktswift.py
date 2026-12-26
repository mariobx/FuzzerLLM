from pathlib import Path

import pytest

from fuzzer_llm.ingestion.range_violation import analyze_project_range_violations


def test_kotlin_and_swift_range_hazards(tmp_path: Path) -> None:
    """Verify range hazard detection in Kotlin and Swift."""

    # Write Kotlin file with copyOfRange usage
    (tmp_path / "Parser.kt").write_text(
        "fun parse(a: ByteArray, n: Int) { a.copyOfRange(0, n) }"
    )

    # Write Swift file with advanced pointer usage
    (tmp_path / "Decoder.swift").write_text(
        """func decode(p: UnsafeMutablePointer<UInt8>, n: Int) {
            let q = p.advanced(by: n)
        }"""
    )

    # Analyze project for range violations
    profile = analyze_project_range_violations(tmp_path)

    # Verify both files were scanned
    assert profile.files_scanned == 2

    # Verify both languages detected with range hazards
    hint_languages = {h.language for h in profile.hints}
    assert {"kotlin", "swift"} <= hint_languages


if __name__ == "__main__":
    pytest.main([__file__, "-v"])