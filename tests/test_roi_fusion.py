"""Deterministic offline tests for Wave H M540 roi_fusion module."""
from pathlib import Path

from fuzzer_llm.ingestion.roi_fusion import (
    RoiFusionBreakdown,
    fuse_wave_g_signals,
    rank_repository_fused,
)


def _score_repo(tmp_path: Path) -> list[RoiFusionBreakdown]:
    rust = tmp_path / "lib.rs"
    rust.write_text(
        'use std::sync::Mutex;\nfn parse(s:&str)->Vec<u8>{s.as_bytes().to_vec()}'
        '\nfn process(){let m=Mutex::new(Vec::new());{let mut g=m.lock().unwrap();'
        'g.push(1);}}\n', encoding="utf-8")
    util = tmp_path / "util.py"
    util.write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")

    class T:
        def __init__(self, p, lang):
            self.file_path, self.language, self.roi_score = str(p), lang, 0.0

    class R:
        targets = [T(rust, "rust"), T(util, "python")]

    return rank_repository_fused(R())


class TestParserConcurrencySuperiority:
    def test_rust_outranks_utility(self, tmp_path):
        ranked = _score_repo(tmp_path)
        assert len(ranked) == 2
        rust_b = next(b for b in ranked if b.file_path.endswith("lib.rs"))
        util_b = next(b for b in ranked if b.file_path.endswith("util.py"))
        assert rust_b.fused_roi > util_b.fused_roi

    def test_rust_has_explainability_tags(self, tmp_path):
        ranked = _score_repo(tmp_path)
        rust_b = next(b for b in ranked if b.file_path.endswith("lib.rs"))
        all_text = " ".join(rust_b.tags).lower() + " " + rust_b.summary.lower()
        assert any(w in all_text for w in ("parser", "boundary", "text_tokenizer"))
        assert any(w in all_text for w in ("concur", "mutex", "lock", "hazard"))


class TestClampingAndTiers:
    def test_fused_clamped(self):
        for src, base in [("", 0.0), ("x" * 50000, 200.0), ("x" * 100, -999.0)]:
            b = fuse_wave_g_signals(src, "f.py", "python", base_roi=base)
            assert 0.0 <= b.fused_roi <= 100.0

    def test_tier_labels(self):
        cases = [(80.0, "CRITICAL"), (55.0, "HIGH"), (30.0, "MEDIUM"), (5.0, "LOW")]
        for base, expected in cases:
            b = fuse_wave_g_signals("pass", "t.py", "python", base_roi=base)
            assert b.tier == expected


class TestRobustness:
    def test_empty_and_malformed(self):
        for src in ["", None, 12345, b"\x00\x01", "\ud800lone", "x" * 300_000]:
            b = fuse_wave_g_signals(src, "f.py", "python")
            assert isinstance(b, RoiFusionBreakdown) and 0.0 <= b.fused_roi <= 100.0

    def test_bad_base_roi(self):
        for base in [float("nan"), float("inf"), -1e9, None]:
            b = fuse_wave_g_signals("x", "f.py", "py", base_roi=base)
            assert 0.0 <= b.fused_roi <= 100.0

    def test_rank_empty_report(self):
        class R:
            targets = []
        assert rank_repository_fused(R()) == []