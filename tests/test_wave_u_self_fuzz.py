"""M651: Wave U Self-Fuzz v12 + Integration Tests."""

import json
import re
import time
from pathlib import Path

import typer
from typer.testing import CliRunner

from fuzzer_llm.cli.wave_u_cmd import register_wave_u_cmds
from fuzzer_llm.target_ingestion.sink_reachability import scan_source_for_reachability
from fuzzer_llm.verification.sanitizer_log_parser import parse_sanitizer_log


def test_sink_reachability_graph_and_redos_immunity() -> None:
    """Test 2-hop call graph and ReDoS immunity."""
    rust_source = """\
fn entry_parse(input: &[u8]) {
    mid_decode(input);
}

fn mid_decode(data: &[u8]) {
    raw_copy(data);
}

fn raw_copy(data: &[u8]) {
    unsafe { memcpy(data, 128); }
}
"""
    sources = {"lib.rs": rust_source}
    report = scan_source_for_reachability(sources)

    targets_by_name = {e.function_name: e for e in report.ranked_targets}
    assert "raw_copy" in targets_by_name
    assert "mid_decode" in targets_by_name
    assert "entry_parse" in targets_by_name

    raw_copy_entry = targets_by_name["raw_copy"]
    assert raw_copy_entry.hops_to_sink == 0
    assert "memcpy" in raw_copy_entry.direct_sinks

    mid_decode_entry = targets_by_name["mid_decode"]
    assert mid_decode_entry.hops_to_sink == 1

    entry_parse_entry = targets_by_name["entry_parse"]
    assert entry_parse_entry.hops_to_sink == 2
    assert entry_parse_entry.is_parser_boundary is True

    adversarial_input = "fn " + "a" * 50000 + "(" + "{" * 50000
    sources_redos = {"redos_test.rs": adversarial_input}
    start_time = time.perf_counter()
    scan_source_for_reachability(sources_redos)
    elapsed = time.perf_counter() - start_time
    assert elapsed < 1.0


def test_sanitizer_log_parser_all_formats_and_aslr_invariance() -> None:
    """Test 7+ sanitizer formats and ASLR invariance of canonical signatures."""
    asan_uaf_1 = """\
==12345==ERROR: AddressSanitizer: heap-use-after-free on address 0x6020001 at pc 0x00000042
READ of size 8 at 0x6020001 thread T0
    #0 0x42 in main src/main.c:42
"""
    asan_uaf_2 = """\
==54321==ERROR: AddressSanitizer: heap-use-after-free on address 0x7ff9999 at pc 0x00000099
READ of size 8 at 0x7ff9999 thread T0
    #0 0x99 in main src/main.c:99
"""

    report1 = parse_sanitizer_log(asan_uaf_1)
    report2 = parse_sanitizer_log(asan_uaf_2)

    assert report1.sanitizer == "asan"
    assert report2.sanitizer == "asan"
    assert report1.cwe_id == "CWE-416"
    assert report2.cwe_id == "CWE-416"
    assert report1.exploitability_tier == "critical"
    assert report2.exploitability_tier == "critical"
    assert report1.canonical_signature == report2.canonical_signature

    asan_hbo = """\
==99999==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6030000 at pc 0x00000042
WRITE of size 1 at 0x6030000 thread T0
"""
    report_hbo = parse_sanitizer_log(asan_hbo)
    assert report_hbo.sanitizer == "asan"
    assert report_hbo.cwe_id == "CWE-787"
    assert report_hbo.exploitability_tier == "critical"

    tsan_data_race = """\
WARNING: ThreadSanitizer: data race (pid=12345)
  Write of size 4 at 0x7f1234567890 by thread T1:
"""
    report_tsan = parse_sanitizer_log(tsan_data_race)
    assert report_tsan.sanitizer == "tsan"
    assert report_tsan.cwe_id == "CWE-362"
    assert report_tsan.exploitability_tier == "high"

    msan_uninit = """\
==12345==WARNING: MemorySanitizer: use-of-uninitialized-value
    #0 0x42 in main src/main.c:42
"""
    report_msan = parse_sanitizer_log(msan_uninit)
    assert report_msan.sanitizer == "msan"
    assert report_msan.cwe_id == "CWE-908"

    ubsan_overflow = """\
src/main.c:42:5: runtime error: signed integer overflow: 2147483647 + 1 cannot be represented in type 'int'
"""
    report_ubsan = parse_sanitizer_log(ubsan_overflow)
    assert report_ubsan.sanitizer == "ubsan"
    assert report_ubsan.cwe_id == "CWE-190"

    libfuzzer_oom = """\
INFO: seed: a sparse input has been detected
INFO: Running: ./fuzzer
ERROR: libFuzzer: out-of-memory (used: 4294967295; max_rss_limit: 2048)
"""
    report_libfuzzer = parse_sanitizer_log(libfuzzer_oom)
    assert report_libfuzzer.sanitizer == "libfuzzer"
    assert report_libfuzzer.cwe_id == "CWE-400"

    rust_panic = """\
thread 'main' panicked at 'index out of bounds: the len is 0 but the index is 1', src/main.rs:42:5
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
"""
    report_rust_panic = parse_sanitizer_log(rust_panic)
    assert report_rust_panic.sanitizer == "rust_panic"

    python_traceback = """\
Traceback (most recent call last):
  File "src/main.py", line 42, in <module>
    raise ValueError("test error")
ValueError: test error
"""
    report_python = parse_sanitizer_log(python_traceback)
    assert report_python.sanitizer == "python_traceback"

    go_panic = """\
panic: runtime error: index out of range [5] with length 0

goroutine 1 [running]:
main.main()
\t/src/main.go:42 +0x99
"""
    report_go = parse_sanitizer_log(go_panic)
    assert report_go.sanitizer == "go_panic"

    empty_report = parse_sanitizer_log("")
    assert empty_report.sanitizer == "unknown"

    binary_garbage = bytes(range(256)).decode("latin-1")
    binary_report = parse_sanitizer_log(binary_garbage)
    assert binary_report.sanitizer == "unknown"

    repeated_lines = "ERROR: test\n" * 10000
    repeated_report = parse_sanitizer_log(repeated_lines)
    assert repeated_report.sanitizer is not None


def test_wave_u_cli_round_trips(tmp_path: Path) -> None:
    """Test CLI round-trips for rank-sink-reachability and parse-crash-log."""
    app = typer.Typer()
    register_wave_u_cmds(app)
    runner = CliRunner()

    repo_dir = tmp_path / "test_repo"
    repo_dir.mkdir()
    rust_file = repo_dir / "main.rs"
    rust_file.write_text(
        """\
fn entry_parse(data: &[u8]) {
    mid_decode(data);
}

fn mid_decode(d: &[u8]) {
    raw_copy(d);
}

fn raw_copy(buf: &[u8]) {
    unsafe { memcpy(buf, 64); }
}
"""
    )

    result = runner.invoke(app, ["rank-sink-reachability", str(repo_dir)])
    assert result.exit_code == 0
    output = json.loads(result.stdout)
    assert "ranked_targets" in output
    assert isinstance(output["ranked_targets"], list)
    assert len(output["ranked_targets"]) > 0

    log_file = tmp_path / "crash.log"
    asan_log = """\
==12345==ERROR: AddressSanitizer: heap-use-after-free on address 0x6020001 at pc 0x00000042
READ of size 8 at 0x6020001 thread T0
    #0 0x42 in main src/main.c:42
"""
    log_file.write_text(asan_log)

    result = runner.invoke(app, ["parse-crash-log", str(log_file)])
    assert result.exit_code == 0
    output = json.loads(result.stdout)
    assert output["sanitizer"] == "asan"
    assert "canonical_signature" in output
    assert len(output["canonical_signature"]) > 0


def test_wave_u_antislop_and_rustglass_css() -> None:
    """Test antislop and rustGlass CSS constraints."""
    tsx_path = Path("arena/web/src/components/CorpusCminCard.tsx")
    css_path = Path("arena/web/src/styles/rustGlass.css")
    view_path = Path("arena/web/src/components/CorpusView.tsx")

    assert tsx_path.exists(), f"Missing file: {tsx_path}"
    assert css_path.exists(), f"Missing file: {css_path}"
    assert view_path.exists(), f"Missing file: {view_path}"

    tsx_content = tsx_path.read_text(encoding="utf-8")
    css_content = css_path.read_text(encoding="utf-8")
    view_content = view_path.read_text(encoding="utf-8")

    hex_color_pattern = re.compile(r"#[0-9A-Fa-f]{3,6}\b")
    tsx_hex_matches = hex_color_pattern.findall(tsx_content)
    assert len(tsx_hex_matches) == 0, (
        f"Found {len(tsx_hex_matches)} hex color literals in CorpusCminCard.tsx: "
        f"{tsx_hex_matches[:5]}"
    )

    dash_em_en = "\u2014\u2013"
    assert dash_em_en not in tsx_content, (
        "Found em/en dashes in CorpusCminCard.tsx"
    )
    assert dash_em_en not in css_content, (
        "Found em/en dashes in rustGlass.css"
    )

    assert "dangerouslySetInnerHTML" not in tsx_content, (
        "Found dangerouslySetInnerHTML in CorpusCminCard.tsx"
    )

    assert "CorpusCminCard" in view_content, (
        "CorpusCminCard not imported/rendered in CorpusView.tsx"
    )