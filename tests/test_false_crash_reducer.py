"""
Tests for M246 OSS-Fuzz-Gen FalseCrashReducer.

These tests verify the crash reduction logic that distinguishes between
real bugs (true bugs) and harness-induced false crashes.
"""

import json
import sys

import pytest

from fuzzer_llm.verification.false_crash_reducer import (
    CrashReductionVerdict,
    PreconditionViolation,
    analyze_crash_context,
    extract_target_preconditions,
    filter_crash_batch,
)

# Sample stack traces and harness code for testing

REAL_ASAN_OVERFLOW_STACK = """
#0 0x5555557a3c4d in parse_header parser.c:42
#1 0x5555557a4b8e in process_data parser.c:128
#2 0x5555557a5f2c in LLVMFuzzerTestOneInput fuzz_target.c:24
#3 0x7ffff7b2c843 in __asan::RunUserMain
"""

REAL_ASAN_STACK_2 = """
#0 0x5555558b2c4d in decode_buffer decoder.c:88
#1 0x5555558b3b8e in handle_message decoder.c:201
#2 0x5555558b4f2c in LLVMFuzzerTestOneInput fuzz_target.c:31
#3 0x7ffff7b2c843 in __asan::RunUserMain
"""

HARNESS_SEGV_STACK = """
#0 0x5555559c3c4d in LLVMFuzzerTestOneInput fuzz_target.c:12
#1 0x7ffff7b2c843 in __asan::RunUserMain
"""

HARNESS_SEGV_STACK_2 = """
#0 0x5555559d3c4d in LLVMFuzzerTestOneInput fuzz_target.c:15
#1 0x7ffff7b2c843 in __asan::RunUserMain
"""

HARNESS_CODE = """
extern "C" int LLVMFuzzerTestOneInput(uint8_t *Data, size_t Size) {
    // Clean bounded harness code
    if (Size < 4) return 0;
    process_data(Data, Size);
    return 0;
}
"""

HARNESS_NULL_CODE = """
extern "C" int LLVMFuzzerTestOneInput(uint8_t *Data, size_t Size) {
    // Harness passes NULL without checking
    parse_header(NULL);
    return 0;
}
"""

TARGET_SOURCE = """
// parser.c implementation
void parse_header(const char *buf) {
    // Real buffer overflow bug here
    char local[16];
    memcpy(local, buf, 64);  // BUG: overflow
}

void process_data(uint8_t *data, size_t size) {
    parse_header((const char *)data);
}
"""

TARGET_SOURCE_2 = """
// decoder.c implementation
void decode_buffer(const char *buf) {
    // Real buffer overflow bug here
    char local[32];
    memcpy(local, buf, 128);  // BUG: overflow
}

void handle_message(uint8_t *msg, size_t len) {
    decode_buffer((const char *)msg);
}
"""

PYTHON_HARNESS_NO_TRY = """
def LLVMFuzzerTestOneInput(data: bytes) -> None:
    # No try/except, will raise ValueError on bad input
    value = int(data.decode('utf-8'))
    process(value)
"""

C_HARNESS_OOM = """
extern "C" int LLVMFuzzerTestOneInput(uint8_t *Data, size_t Size) {
    // Allocates based on fuzzer-controlled size without bounds
    size_t n = *(size_t *)Data;
    char *buf = malloc(n);  // Can OOM with large n
    return 0;
}
"""


def test_true_target_memory_corruption_verdict():
    """Test that a real ASan heap-buffer-overflow in target code is flagged as true_bug."""
    stack_trace = REAL_ASAN_OVERFLOW_STACK
    harness_code = HARNESS_CODE
    target_source = TARGET_SOURCE

    verdict = analyze_crash_context(
        stack_trace=stack_trace,
        harness_code=harness_code,
        target_source=target_source,
        error_kind="heap-buffer-overflow",
        language="c",
    )

    assert isinstance(verdict, CrashReductionVerdict)
    assert verdict.verdict == "true_bug"
    assert verdict.crash_frame_in_harness is False
    assert verdict.false_crash_score <= 0.25
    assert "parse_header" in verdict.top_frame
    assert verdict.error_kind == "heap-buffer-overflow"
    assert verdict.confidence > 0.5


def test_harness_origin_crash_marked_likely_false_crash():
    """Test that a SEGV in the harness with NULL dereference is flagged as likely_false_crash."""
    stack_trace = HARNESS_SEGV_STACK
    harness_code = HARNESS_NULL_CODE
    target_source = ""

    verdict = analyze_crash_context(
        stack_trace=stack_trace,
        harness_code=harness_code,
        target_source=target_source,
        error_kind="SEGV",
        language="c",
    )

    assert isinstance(verdict, CrashReductionVerdict)
    assert verdict.verdict == "likely_false_crash"
    assert verdict.crash_frame_in_harness is True
    assert verdict.false_crash_score >= 0.60
    assert len(verdict.suggested_harness_guards) >= 1
    assert "LLVMFuzzerTestOneInput" in verdict.top_frame
    assert verdict.error_kind == "SEGV"


def test_python_uncaught_value_error_and_oom_alloc():
    """Test detection of Python uncaught exceptions and C harness OOM issues."""
    # Python harness with uncaught ValueError
    python_verdict = analyze_crash_context(
        stack_trace="ValueError: invalid literal for int()",
        harness_code=PYTHON_HARNESS_NO_TRY,
        target_source="",
        error_kind="uncaught_exception",
        language="python",
    )

    assert isinstance(python_verdict, CrashReductionVerdict)
    violation_rules = [v.rule_id for v in python_verdict.violations]
    assert "expected_exception_uncaught" in violation_rules

    # C harness OOM from unbounded malloc
    oom_verdict = analyze_crash_context(
        stack_trace="out-of-memory",
        harness_code=C_HARNESS_OOM,
        target_source="",
        error_kind="out-of-memory",
        language="c",
    )

    assert isinstance(oom_verdict, CrashReductionVerdict)
    violation_rules = [v.rule_id for v in oom_verdict.violations]
    assert "harness_oom_alloc" in violation_rules


def test_extract_preconditions_and_filter_crash_batch():
    """Test precondition extraction and crash batch filtering."""
    # Test precondition extraction
    preconditions = extract_target_preconditions(TARGET_SOURCE)
    assert isinstance(preconditions, list)
    combined_text = " ".join(preconditions)
    assert "non_null_pointer" in combined_text or "init_required_before_use" in combined_text

    # Build a mixed batch of 4 crashes: 2 real ASan bugs + 2 harness false crashes
    crashes = [
        {
            "stack_trace": REAL_ASAN_OVERFLOW_STACK,
            "harness_code": HARNESS_CODE,
            "target_source": TARGET_SOURCE,
            "error_kind": "heap-buffer-overflow",
            "language": "c",
        },
        {
            "stack_trace": REAL_ASAN_STACK_2,
            "harness_code": HARNESS_CODE,
            "target_source": TARGET_SOURCE_2,
            "error_kind": "heap-buffer-overflow",
            "language": "c",
        },
        {
            "stack_trace": HARNESS_SEGV_STACK,
            "harness_code": HARNESS_NULL_CODE,
            "target_source": "",
            "error_kind": "SEGV",
            "language": "c",
        },
        {
            "stack_trace": HARNESS_SEGV_STACK_2,
            "harness_code": HARNESS_NULL_CODE,
            "target_source": "",
            "error_kind": "SEGV",
            "language": "c",
        },
    ]

    result = filter_crash_batch(crashes)

    assert isinstance(result, dict)
    assert result["total"] == 4
    assert result["true_bugs"] >= 2
    assert result["likely_false_crashes"] >= 2
    assert result["reduction_rate_pct"] >= 40.0

    # Verify JSON serializability
    json_str = json.dumps(result)
    assert isinstance(json_str, str)
    assert len(json_str) > 0

    # Verify the structure contains expected keys
    assert "true_bugs" in result
    assert "likely_false_crashes" in result
    assert "needs_review" in result
    assert "reduction_rate_pct" in result


def test_verdict_to_dict_serializable():
    """Test that verdict objects can be converted to dicts and serialized."""
    verdict = analyze_crash_context(
        stack_trace=REAL_ASAN_OVERFLOW_STACK,
        harness_code=HARNESS_CODE,
        target_source=TARGET_SOURCE,
        error_kind="heap-buffer-overflow",
        language="c",
    )

    verdict_dict = verdict.to_dict()
    assert isinstance(verdict_dict, dict)
    assert "verdict" in verdict_dict
    assert "false_crash_score" in verdict_dict
    assert "confidence" in verdict_dict
    assert "crash_frame_in_harness" in verdict_dict

    # Verify full serialization
    json_str = json.dumps(verdict_dict)
    assert isinstance(json_str, str)
    assert len(json_str) > 0


def test_precondition_violation_to_dict():
    """Test PreconditionViolation serialization."""
    violation = PreconditionViolation(
        rule_id="test_rule",
        severity="high",
        weight=0.8,
        evidence="Test evidence",
        suggested_guard="Add NULL check",
    )

    violation_dict = violation.to_dict()
    assert isinstance(violation_dict, dict)
    assert violation_dict["rule_id"] == "test_rule"
    assert violation_dict["severity"] == "high"
    assert violation_dict["weight"] == 0.8
    assert violation_dict["evidence"] == "Test evidence"
    assert violation_dict["suggested_guard"] == "Add NULL check"


def test_multiple_harness_false_crashes():
    """Test filtering with multiple harness false crashes."""
    crashes = [
        {
            "stack_trace": HARNESS_SEGV_STACK,
            "harness_code": HARNESS_NULL_CODE,
            "target_source": "",
            "error_kind": "SEGV",
            "language": "c",
        },
        {
            "stack_trace": HARNESS_SEGV_STACK_2,
            "harness_code": HARNESS_NULL_CODE,
            "target_source": "",
            "error_kind": "SEGV",
            "language": "c",
        },
    ]

    result = filter_crash_batch(crashes)
    assert result["total"] == 2
    assert result["likely_false_crashes"] == 2
    assert result["true_bugs"] == 0
    assert result["reduction_rate_pct"] == 100.0


def test_multiple_real_bugs():
    """Test filtering with multiple real bugs."""
    crashes = [
        {
            "stack_trace": REAL_ASAN_OVERFLOW_STACK,
            "harness_code": HARNESS_CODE,
            "target_source": TARGET_SOURCE,
            "error_kind": "heap-buffer-overflow",
            "language": "c",
        },
        {
            "stack_trace": REAL_ASAN_STACK_2,
            "harness_code": HARNESS_CODE,
            "target_source": TARGET_SOURCE_2,
            "error_kind": "heap-buffer-overflow",
            "language": "c",
        },
    ]

    result = filter_crash_batch(crashes)
    assert result["total"] == 2
    assert result["true_bugs"] == 2
    assert result["likely_false_crashes"] == 0
    assert result["reduction_rate_pct"] == 0.0


def test_empty_crash_batch():
    """Test filtering with empty batch."""
    result = filter_crash_batch([])
    assert result["total"] == 0
    assert result["true_bugs"] == 0
    assert result["likely_false_crashes"] == 0
    assert result["reduction_rate_pct"] == 0.0


def test_mixed_python_and_c_crashes():
    """Test filtering with mixed Python and C crashes."""
    crashes = [
        {
            "stack_trace": REAL_ASAN_OVERFLOW_STACK,
            "harness_code": HARNESS_CODE,
            "target_source": TARGET_SOURCE,
            "error_kind": "heap-buffer-overflow",
            "language": "c",
        },
        {
            "stack_trace": "ValueError: bad input",
            "harness_code": PYTHON_HARNESS_NO_TRY,
            "target_source": "",
            "error_kind": "uncaught_exception",
            "language": "python",
        },
    ]

    result = filter_crash_batch(crashes)
    assert result["total"] == 2
    assert result["true_bugs"] >= 1
    assert result["likely_false_crashes"] >= 1


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
