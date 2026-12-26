from pathlib import Path

from fuzzer_llm.ingestion.rust_unsafe_scanner import (
    generate_rust_audit_report,
    scan_rust_unsafe_surface,
    scan_rust_utf8_panic_sites,
)


def test_detects_utf8_string_slicing_and_split_at(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()

    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "utf8_test"\nversion = "0.1.0"\nedition = "2021"\n'
    )
    (src / "lib.rs").write_text(
        "pub fn slice_header(s: &str, n: usize) -> &str { &s[..n] }\n"
        "pub fn split_payload(s: &str, idx: usize) -> (&str, &str) { s.split_at(idx) }\n"
        "pub fn safe_len(s: &str) -> usize { s.len() }\n"
    )

    utf8_findings = scan_rust_utf8_panic_sites(tmp_path)
    surface = scan_rust_unsafe_surface(tmp_path)

    assert any(
        "utf8_slice_panic" in f.primitives
        and ("slice_header" in f.enclosing_fn or "split_payload" in f.enclosing_fn)
        for f in utf8_findings
    )
    assert surface.total_unsafe_sites == 0
    assert len(surface.utf8_panic_findings) >= 1
    assert isinstance(generate_rust_audit_report(surface), str)