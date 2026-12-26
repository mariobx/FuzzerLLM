import time

from fuzzer_llm.harness_synthesis import structured_driver_linter as linter

CLEAN_CPP = """
#include <cstdint>
#include <fuzzer/FuzzedDataProvider.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) return 0;
    FuzzedDataProvider fdp(data, size);
    auto value = fdp.ConsumeIntegral<int>();
    (void)value;
    return 0;
}
"""


def test_empty_and_whitespace_harness_return_empty_error():
    for source in ("", "   \n\t  "):
        issues = linter.lint_structured_harness(source, "cpp")
        assert [(i.code, i.severity) for i in issues] == [
            ("EMPTY_HARNESS", "error")
        ]


def test_clean_cpp_harness_has_no_error_issues():
    issues = linter.lint_structured_harness(CLEAN_CPP, "cpp")
    assert [i for i in issues if i.severity == "error"] == []


def test_cpp_system_call_is_flagged():
    source = CLEAN_CPP + "\nvoid run() { system(\"id\"); }\n"
    issues = linter.lint_structured_harness(source, "c++")
    matches = [i for i in issues if i.code == "RAW_DANGEROUS_CALL"]
    assert len(matches) == 1
    assert matches[0].severity == "error"


def test_rust_unsafe_and_unwrap_with_deduplicated_fixes():
    source = """
fn run(data: &[u8]) {
    fuzz_target!(|data: &[u8]| { run(data) });
    unsafe { consume(data) }.unwrap();
}
"""
    issues = linter.lint_structured_harness(source, "rust")
    by_code = {i.code: i for i in issues}
    assert by_code["UNSAFE_BLOCK_IN_HARNESS"].severity == "error"
    assert by_code["PANICKING_UNWRAP"].severity == "warning"

    hints = linter.suggest_fixes(issues + issues)
    assert hints == linter.suggest_fixes(issues)
    assert len(hints) == len(set(hints))
    assert all(h.startswith("[") and "] " in h for h in hints)


def test_python_surrogate_and_base_exception_issues():
    source = """
def TestOneInput(data):
    fdp = FuzzedDataProvider(data)
    try:
        fdp.ConsumeUnicode(10)
    except BaseException:
        pass
"""
    issues = linter.lint_structured_harness(source, "py")
    by_code = {i.code: i for i in issues}
    assert by_code["SURROGATE_UNICODE_RISK"].severity == "warning"
    assert by_code["BLANKET_BASE_EXCEPTION"].severity == "error"


def test_go_fuzz_harness_has_no_error_issues():
    source = """
package fuzz
func FuzzParser(f *testing.F) {
    f.Fuzz(func(t *testing.T, data []byte) {})
}
"""
    issues = linter.lint_structured_harness(source, "go")
    assert [i for i in issues if i.severity == "error"] == []


def test_redos_guard_large_input_is_fast():
    start = time.perf_counter()
    issues = linter.lint_structured_harness("A" * 200_000, "cpp")
    elapsed = time.perf_counter() - start
    assert elapsed < 0.5
    assert isinstance(issues, list)