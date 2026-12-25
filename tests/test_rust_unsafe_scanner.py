"""Tests for the Rust unsafe-code scanner (M250 deepSURF)."""

from __future__ import annotations

import json
from pathlib import Path

from fuzzer_llm.ingestion.rust_unsafe_scanner import (
    generate_rust_audit_report,
    scan_rust_unsafe_surface,
    synthesize_rust_unsafe_harness,
)


def test_scan_synthetic_unsafe_rust_crate(tmp_path: Path) -> None:
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "packet-parser"\nversion = "0.1.0"\n',
        encoding="utf-8",
    )
    src = tmp_path / "src"
    src.mkdir()
    (src / "lib.rs").write_text(
        "pub fn safe_len(b: &[u8]) -> usize { b.len() }\n"
        "pub fn parse_raw_packet(ptr: *const u8, len: usize) -> &[u8] {\n"
        "    unsafe { std::slice::from_raw_parts(ptr, len) }\n"
        "}\n"
        'pub unsafe extern "C" fn ffi_decode(p: *mut u8) {\n'
        "    let _x: u32 = std::mem::transmute(0u32);\n"
        "}\n"
        "fn fast_idx(s: &[u8]) -> u8 { unsafe { *s.get_unchecked(0) } }\n",
        encoding="utf-8",
    )

    surface = scan_rust_unsafe_surface(tmp_path)

    assert surface.crate_name == "packet-parser"
    assert surface.total_unsafe_sites >= 3
    scores = [f.risk_score for f in surface.findings]
    assert scores == sorted(scores, reverse=True)
    assert "parse_raw_packet" in surface.recommended_entrypoints
    assert "ffi_decode" in surface.recommended_entrypoints
    assert any(
        f.enclosing_fn == "ffi_decode" and "extern_c" in f.primitives and "unsafe_fn" in f.primitives
        for f in surface.findings
    )
    all_prims = {p for f in surface.findings for p in f.primitives}
    assert "from_raw_parts" in all_prims
    assert "transmute" in all_prims
    json.dumps(surface.to_dict())


def test_synthesize_rust_unsafe_harness_and_report(tmp_path: Path) -> None:
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "packet-parser"\nversion = "0.1.0"\n',
        encoding="utf-8",
    )
    src = tmp_path / "src"
    src.mkdir()
    (src / "lib.rs").write_text(
        "pub fn parse_raw_packet(ptr: *const u8, len: usize) -> &[u8] {\n"
        "    unsafe { std::slice::from_raw_parts(ptr, len) }\n"
        "}\n",
        encoding="utf-8",
    )
    surface = scan_rust_unsafe_surface(tmp_path)
    assert surface.findings, "expected at least one finding"

    harness = synthesize_rust_unsafe_harness(surface, surface.findings[0])
    assert "#![no_main]" in harness.code
    assert "fuzz_target!" in harness.code
    assert "packet_parser" in harness.code
    json.dumps(harness.to_dict())

    report = generate_rust_audit_report(surface)
    assert "packet-parser" in report
    assert "unsafe" in report


def test_ignores_comments_and_tests_dir(tmp_path: Path) -> None:
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "clean-crate"\nversion = "0.1.0"\n',
        encoding="utf-8",
    )
    src = tmp_path / "src"
    src.mkdir()
    (src / "clean.rs").write_text(
        "// unsafe { transmute }\n"
        "// from_raw_parts and get_unchecked are mentioned here\n"
        "pub fn ok() -> u8 { 0 }\n",
        encoding="utf-8",
    )
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "t.rs").write_text(
        "fn t() { unsafe { let _ = 1; } }\n",
        encoding="utf-8",
    )

    surface = scan_rust_unsafe_surface(tmp_path)
    assert surface.total_unsafe_sites == 0


def test_arena_crates_zero_unsafe_invariant() -> None:
    arena = Path("arena/crates")
    if not arena.is_dir():
        return
    surface = scan_rust_unsafe_surface(arena)
    assert surface.total_unsafe_sites == 0
