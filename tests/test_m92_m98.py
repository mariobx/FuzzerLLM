"""Tests for offline crash triage: parsing, deduping, rendering, and CLI.

Covers:
- ``parse_stack_trace`` for ASan, Python, Rust, and Go traces.
- ``dedupe_crashes`` merging identical ASan traces and separating error types.
- ``render_crash_markdown`` / ``write_crash_reports`` output and JSON validity.
- ``format_clusterfuzz_issue`` severity and section headers.
- ``cli.triage`` exits 0 and writes both report files.

No target binaries are executed (zero target execution).
"""

from __future__ import annotations

import json

from typer.testing import CliRunner

from fuzzer_llm.cli.app import app
from fuzzer_llm.export.clusterfuzz_issue import format_clusterfuzz_issue
from fuzzer_llm.export.crash_report import render_crash_markdown, write_crash_reports
from fuzzer_llm.verification.crash_deduper import CrashBucket, dedupe_crashes
from fuzzer_llm.verification.stack_parser import ParsedCrash, StackFrame, parse_stack_trace

ASAN_HEAP_OVERFLOW = (
    "==123==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010\n"
    "#0 0x123 in parse_foo src/a.c:42\n"
    "#1 0x456 in main src/main.c:10\n"
    "SUMMARY: AddressSanitizer: heap-buffer-overflow src/a.c:42 in parse_foo\n"
)

PYTHON_TRACEBACK = (
    "Traceback (most recent call last):\n"
    '  File "a.py", line 10, in run\n'
    "    run()\n"
    "ValueError: bad value\n"
)

RUST_PANIC = (
    "panicked at 'index out of bounds':\n"
    "  ---- src/main.rs:5:9\n"
    "  note: run with `RUST_BACKTRACE=1` environment variable\n"
)

GO_PANIC = (
    "panic: runtime error: index out of range\n"
    "\n"
    "goroutine 1 [running]:\n"
    "main.process(0x4010)\n"
)


def test_parse_stack_trace_asan():
    crash = parse_stack_trace(ASAN_HEAP_OVERFLOW)
    assert crash.sanitizer == "asan"
    assert crash.error_type == "heap-buffer-overflow"
    assert crash.frames
    first = crash.frames[0]
    assert isinstance(first, StackFrame)
    assert first.function == "parse_foo"
    assert first.file == "src/a.c"
    assert first.line == 42
    assert "0x123" in first.raw
    assert "heap-buffer-overflow" in crash.summary


def test_parse_stack_trace_python():
    crash = parse_stack_trace(PYTHON_TRACEBACK)
    assert crash.sanitizer == "python"
    assert crash.frames
    first = crash.frames[0]
    assert first.function == "run"
    assert first.file == "a.py"
    assert first.line == 10
    assert crash.error_type == "ValueError"


def test_parse_stack_trace_rust():
    crash = parse_stack_trace(RUST_PANIC)
    assert crash.sanitizer == "rust"
    assert crash.error_type == "index-out-of-bounds"

    modern_panic = (
        "thread 'main' panicked at src/lib.rs:12:5:\n"
        "attempt to add with overflow\n"
    )
    modern_crash = parse_stack_trace(modern_panic)
    assert modern_crash.sanitizer == "rust"
    assert modern_crash.error_type == "integer-overflow"

    custom_modern = (
        "thread 'main' panicked at src/lib.rs:12:5:\n"
        "called Option::unwrap() on a None value\n"
    )
    custom_crash = parse_stack_trace(custom_modern)
    assert custom_crash.sanitizer == "rust"
    assert custom_crash.error_type == "src/lib.rs" or "unwrap" in custom_crash.summary


def test_parse_stack_trace_go():
    crash = parse_stack_trace(GO_PANIC)
    assert crash.sanitizer == "go"
    assert crash.error_type == "index-out-of-range"


def test_parse_stack_trace_ubsan_and_cpp_and_swift():
    ubsan_summary = (
        "src/foo.c:12:3: runtime error: member access within misaligned address\n"
        "SUMMARY: UndefinedBehaviorSanitizer: aligned-access src/foo.c:12:3\n"
    )
    c1 = parse_stack_trace(ubsan_summary)
    assert c1.sanitizer == "ubsan"
    assert c1.error_type == "aligned-access"
    assert c1.error_type != "UndefinedBehaviorSanitizer:"

    ubsan_no_summary = (
        "src/foo.c:12:3: runtime error: signed integer overflow: 2147483647 + 1 cannot be represented\n"
    )
    c2 = parse_stack_trace(ubsan_no_summary)
    assert c2.sanitizer == "ubsan"
    assert c2.error_type == "runtime-error"

    cpp_asan = (
        "==99==ERROR: AddressSanitizer: heap-buffer-overflow\n"
        "#0 0x100 in ns::Parser<int>::parse(char const*) src/parser.cpp:42\n"
        "#1 0x200 in main src/main.cpp:10\n"
        "SUMMARY: AddressSanitizer: heap-buffer-overflow src/parser.cpp:42\n"
    )
    c3 = parse_stack_trace(cpp_asan)
    assert c3.sanitizer == "asan"
    assert c3.error_type == "heap-buffer-overflow"
    assert [f.function for f in c3.frames] == ["ns::Parser<int>::parse(char const*)", "main"]

    swift_crash = (
        "Swift/ContiguousArrayBuffer.swift:600: Fatal error: Index out of range\n"
    )
    c4 = parse_stack_trace(swift_crash)
    assert c4.sanitizer == "swift"
    assert c4.error_type == "Index out of range"


def _asan_crash() -> ParsedCrash:
    return parse_stack_trace(ASAN_HEAP_OVERFLOW)


def test_dedupe_crashes_merges_identical():
    crashes = [
        ("crash1.txt", _asan_crash()),
        ("crash2.txt", _asan_crash()),
    ]
    buckets = dedupe_crashes(crashes)
    assert len(buckets) == 1
    bucket = buckets[0]
    assert isinstance(bucket, CrashBucket)
    assert bucket.count == 2
    assert len(bucket.crash_files) == 2
    assert bucket.sanitizer == "asan"
    assert bucket.error_type == "heap-buffer-overflow"
    assert bucket.top_frames


def test_dedupe_crashes_separates_error_types():
    crashes = [
        ("asan.txt", _asan_crash()),
        (
            "ubsan.txt",
            parse_stack_trace(
                "runtime error: member access within misaligned address\n"
                "SUMMARY: UndefinedBehaviorSanitizer: aligned-access\n"
            ),
        ),
    ]
    buckets = dedupe_crashes(crashes)
    assert len(buckets) == 2
    error_types = {b.error_type for b in buckets}
    assert error_types == {"heap-buffer-overflow", "aligned-access"}


def test_dedupe_crashes_normalizes_hex_addr_and_templates():
    c1 = ParsedCrash(
        sanitizer="asan",
        error_type="heap-buffer-overflow",
        summary="s1",
        frames=[
            StackFrame(function="ns::parse<std::vector<int>>@0xdeadbeef", file="a.cpp", line=10),
        ],
    )
    c2 = ParsedCrash(
        sanitizer="asan",
        error_type="heap-buffer-overflow",
        summary="s2",
        frames=[
            StackFrame(function="ns::parse<std::map<char, double>>@0x12345678", file="a.cpp", line=10),
        ],
    )
    buckets = dedupe_crashes([("c1.txt", c1), ("c2.txt", c2)])
    assert len(buckets) == 1
    assert buckets[0].count == 2
    assert buckets[0].top_frames == ["ns::parse@0xADDR"]


def test_render_crash_markdown_and_escaping():
    buckets = dedupe_crashes([("a.txt", _asan_crash())])
    md = render_crash_markdown(buckets)
    assert md.startswith("# Crash Triage Report")
    assert buckets[0].bucket_id in md
    assert str(buckets[0].count) in md

    pipe_bucket = CrashBucket(
        bucket_id="pipe|bucket",
        error_type="overflow|test",
        sanitizer="asan",
        representative_summary="summary|here",
        top_frames=["func|0"],
        crash_files=["f.txt"],
        count=1,
    )
    escaped = render_crash_markdown([pipe_bucket])
    assert "\\|" in escaped
    assert "||" not in escaped

    nl_bucket = CrashBucket(
        bucket_id="b\n1",
        error_type="err\r\ntype",
        sanitizer="asan",
        representative_summary="line1\nline2",
        top_frames=["fn1\nfn2"],
        crash_files=["f.txt"],
        count=1,
    )
    nl_md = render_crash_markdown([nl_bucket])
    data_rows = [ln for ln in nl_md.splitlines() if ln.startswith("| b")]
    assert len(data_rows) == 1
    assert "line1 line2" in data_rows[0]
    assert "err type" in data_rows[0]
    assert "fn1 fn2" in data_rows[0]


def test_write_crash_reports_writes_valid_json(tmp_path):
    buckets = dedupe_crashes([("a.txt", _asan_crash())])
    json_path, md_path = write_crash_reports(buckets, tmp_path)
    assert json_path.exists()
    assert md_path.exists()
    payload = json.loads(json_path.read_text())
    assert isinstance(payload, list)
    assert payload[0]["bucket_id"] == buckets[0].bucket_id
    assert payload[0]["count"] == buckets[0].count


def test_format_clusterfuzz_issue_asan_high():
    buckets = dedupe_crashes([("a.txt", _asan_crash())])
    issue = format_clusterfuzz_issue(buckets[0], project="myproj")
    assert issue.startswith("# [myproj]")
    assert "High" in issue
    assert "## Top Stack Frames" in issue


def test_format_clusterfuzz_issue_ubsan_medium():
    buckets = dedupe_crashes(
        [
            (
                "ubsan.txt",
                parse_stack_trace(
                    "runtime error: member access within misaligned address\n"
                    "SUMMARY: UndefinedBehaviorSanitizer: aligned-access\n"
                ),
            )
        ]
    )
    issue = format_clusterfuzz_issue(buckets[0], project="myproj")
    assert "Medium" in issue
    assert "High" not in issue
    assert "## Top Stack Frames" in issue


def test_format_clusterfuzz_issue_escapes_markdown():
    bucket = CrashBucket(
        bucket_id="id_1",
        error_type="overflow<script>*bold*",
        sanitizer="asan",
        representative_summary="line1\n# heading `code` [link](x)",
        top_frames=["fn[0](a|b)"],
        crash_files=["a b; rm -rf /"],
        count=3,
    )
    issue = format_clusterfuzz_issue(bucket, project="proj*1", target_name="fuzz_bin")
    assert r"proj\*1" in issue
    assert r"overflow\<script\>\*bold\*" in issue
    assert r"line1 \# heading \`code\` \[link\]\(x\)" in issue
    assert r"fn\[0\]\(a\|b\)" in issue
    assert "\n# heading" not in issue
    assert "'a b; rm -rf /'" in issue


def test_cli_triage_writes_reports(tmp_path):
    crashes_dir = tmp_path / "crashes"
    crashes_dir.mkdir()
    (crashes_dir / "crash1.txt").write_text(ASAN_HEAP_OVERFLOW)
    (crashes_dir / "crash2.txt").write_text(ASAN_HEAP_OVERFLOW)
    out_dir = tmp_path / "out"

    result = CliRunner().invoke(
        app,
        ["triage", str(crashes_dir), "--out-dir", str(out_dir)],
    )
    assert result.exit_code == 0, result.output
    assert (out_dir / "crash_buckets.json").exists()
    assert (out_dir / "crash_report.md").exists()
    issues_path = out_dir / "clusterfuzz_issues.md"
    assert issues_path.exists()
    issues_text = issues_path.read_text(encoding="utf-8")
    assert "heap-buffer-overflow" in issues_text
    assert "## Top Stack Frames" in issues_text
    payload = json.loads((out_dir / "crash_buckets.json").read_text())
    assert payload[0]["count"] == 2
