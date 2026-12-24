from __future__ import annotations

from pathlib import Path

from fuzzer_llm.verification.c_source_filter import (
    discover_c_library_sources,
    has_c_main_entrypoint,
)


def test_has_c_main_entrypoint_macros_and_comments() -> None:
    """Tests that main entrypoint detection handles macros, comments, and declarations."""
    assert has_c_main_entrypoint("int main(void) { return 0; }") is True
    assert has_c_main_entrypoint("int CJSON_CDECL main(void) { return 0; }") is True
    assert has_c_main_entrypoint("/* int main() {} */\nint foo() { return 0; }") is False
    assert has_c_main_entrypoint("int main(void);") is False


def test_discover_c_library_sources_skips_tests_and_main(tmp_path: Path) -> None:
    """Tests that discovery skips test files and files containing a main function."""
    (tmp_path / "cJSON.c").write_text("int foo() { return 0; }")
    (tmp_path / "test.c").write_text("int foo() { return 0; }")
    (tmp_path / "helper.c").write_text("int CJSON_CDECL main(void) { return 0; }")

    test_dir = tmp_path / "tests"
    test_dir.mkdir()
    (test_dir / "unity").mkdir()
    (test_dir / "unity" / "unity.c").write_text("int foo() { return 0; }")

    fuzz_dir = tmp_path / "fuzz"
    fuzz_dir.mkdir()
    (fuzz_dir / "f.c").write_text("int foo() { return 0; }")

    results = discover_c_library_sources(tmp_path, language="c")
    assert results == [tmp_path / "cJSON.c"]


def test_discover_cpp_library_sources(tmp_path: Path) -> None:
    """Tests that discovery works for C++ files when specified."""
    (tmp_path / "lib.cc").write_text("int foo() { return 0; }")
    (tmp_path / "lib2.cpp").write_text("int foo() { return 0; }")
    (tmp_path / "examples").mkdir()
    (tmp_path / "examples" / "ex.cpp").write_text("int foo() { return 0; }")

    results = discover_c_library_sources(tmp_path, language="cpp")
    assert results == [tmp_path / "lib.cc", tmp_path / "lib2.cpp"]
