"""Regression tests for the grammar miner self-fuzz crash (IndexError)."""
from pathlib import Path

from fuzzer_llm.verification.grammar_miner import mine_corpus_grammar


def test_grammar_miner_whitespace_prefix_before_equals_no_index_error(tmp_path: Path):
    (tmp_path / "a.bin").write_bytes(b"\n==")
    (tmp_path / "b.bin").write_bytes(b"   :foo\n")
    g = mine_corpus_grammar(tmp_path)
    from fuzzer_llm.verification.grammar_miner import synthesize_infilled_seeds
    synthesize_infilled_seeds(g)


def test_seed_pipeline_with_existing_corpus_uses_synthesize_infilled_seeds(tmp_path: Path):
    (tmp_path / "a.bin").write_bytes(b"k=1\n")
    (tmp_path / "b.bin").write_bytes(b"\n==")
    grammar = mine_corpus_grammar(tmp_path)
    from fuzzer_llm.verification.grammar_miner import synthesize_infilled_seeds
    result = synthesize_infilled_seeds(grammar)
    assert result is not None


def test_arena_bridge_g2fuzz_fallback_reads_seed_path():
    arena_src = Path("src/fuzzer_llm/cli/arena_bridge.py").read_text(encoding="utf-8")
    assert "Path(seed.path).read_bytes()" in arena_src