"""Deterministic tests for fuzzer_llm.verification.stack_normalizer."""

import json
import time

from fuzzer_llm.verification.stack_normalizer import (
    NormalizedFrame,
    NormalizedStack,
    compute_stack_similarity,
    group_similar_crashes,
    normalize_stack_trace,
)


def _asan_trace(
    *,
    base_address: str,
    build_path: str,
    include_noise: bool = True,
) -> str:
    """Build an ASan stack trace with configurable ASLR address and build path."""
    frames = [
        f"    #0 0x{base_address} in crash_function {build_path}:10",
        f"    #1 0x{base_address} in parse_input {build_path}:20",
        f"    #2 0x{base_address} in main {build_path}:30",
    ]
    trace = "\n".join(frames)
    if include_noise:
        trace = (
            "    __asan_report_write\n"
            "    LLVMFuzzerTestOneInput\n"
            + trace
        )
    return trace


def test_aslr_and_build_path_invariance_and_noise_stripping() -> None:
    trace_a = _asan_trace(
        base_address="555555555555",
        build_path="/ci/build/src/parser.c",
    )
    trace_b = _asan_trace(
        base_address="7fffffff0000",
        build_path="/tmp/dev/parser.c",
    )

    stack_a = normalize_stack_trace(trace_a)
    stack_b = normalize_stack_trace(trace_b)

    # Identical signature hash and similarity despite different ASLR/build paths.
    assert stack_a.signature_hash == stack_b.signature_hash
    assert compute_stack_similarity(stack_a, stack_b) == 1.0

    # Noise frames excluded from significant frames.
    assert all(not f.is_runtime_noise for f in stack_a.significant_frames)
    assert all(not f.is_runtime_noise for f in stack_b.significant_frames)

    # Significant frames match across both traces.
    assert [f.function for f in stack_a.significant_frames] == [
        f.function for f in stack_b.significant_frames
    ]


def test_python_rust_go_jvm_normalization_and_clustering_and_redos() -> None:
    python_trace = (
        "Traceback (most recent call last):\n"
        '  File "parser.py", line 42, in parse_input\n'
        "    raise ValueError('boom')\n"
        "ValueError: boom"
    )
    rust_trace = (
        "thread 'main' panicked at 'index out of bounds',\n"
        "  src/parser.rs:45:10\n"
        "note: run with `RUST_BACKTRACE=1` environment variable"
    )
    go_trace = (
        "panic: runtime error: index out of range\n\n"
        "goroutine 1 [running]:\n"
        "main.parse_input(0xc000014000)\n"
        "\t./parser.go:50 +0x80"
    )
    jvm_trace = (
        "java.lang.ArrayIndexOutOfBoundsException: 5\n"
        "\tat com.example.parser.parseInput(Parser.java:55)\n"
        "\tat com.example.Main.main(Main.java:20)"
    )

    for raw in (python_trace, rust_trace, go_trace, jvm_trace):
        stack = normalize_stack_trace(raw)
        assert isinstance(stack, NormalizedStack)
        assert stack.language
        assert stack.error_kind
        assert stack.canonical_signature
        assert stack.signature_hash
        assert stack.significant_frames, f"empty significant_frames for {stack.language}"
        # to_dict must be JSON-serializable.
        json.dumps(stack.to_dict())

    # Clustering: two similar ASan crashes + one completely different crash.
    similar_a = _asan_trace(base_address="555555555555", build_path="/ci/a.c")
    similar_b = _asan_trace(base_address="7fffffff0000", build_path="/tmp/b.c")
    different = _asan_trace(
        base_address="555555559999",
        build_path="/ci/other.c",
    )
    # Different function names -> different signature.
    different = different.replace("crash_function", "totally_different_function")

    traces = [
        ("crash_a", similar_a),
        ("crash_b", similar_b),
        ("crash_c", different),
    ]

    clusters = group_similar_crashes(traces)
    assert len(clusters) == 2
    cluster_ids = [sorted(cluster) for cluster in clusters]
    assert ["crash_a", "crash_b"] in cluster_ids
    assert ["crash_c"] in cluster_ids

    # Adversarial input: 60KB single-line string with NULs, must be fast and safe.
    adversarial = ("A" * 60_000 + "\x00" * 100)
    start = time.perf_counter()
    stack = normalize_stack_trace(adversarial)
    elapsed = time.perf_counter() - start
    assert elapsed < 0.5
    assert isinstance(stack, NormalizedStack)
    assert isinstance(stack.significant_frames, list)
    assert all(isinstance(f, NormalizedFrame) for f in stack.significant_frames)
