"""Tests for fuzzer_llm.verification.grammar_miner (M259)."""

from __future__ import annotations

import json
from pathlib import Path

from fuzzer_llm.verification.grammar_miner import (
    InfilledSeed,
    mine_corpus_grammar,
    synthesize_infilled_seeds,
    write_infilled_seeds,
)


def test_mine_corpus_grammar_multiformat(tmp_path: Path) -> None:
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "s1.json").write_text(
        json.dumps({"user": "alice", "port": 8080, "active": True}),
        encoding="utf-8",
    )
    (corpus / "s2.xml").write_text(
        '<packet version="2"><payload>hello</payload></packet>',
        encoding="utf-8",
    )
    (corpus / "s3.http").write_bytes(
        b"GET /api/v1/items HTTP/1.1\r\nHost: example.local\r\nContent-Length: 42\r\n\r\n"
    )
    (corpus / "s4.kv").write_text("mode=fast\nretries=3\n", encoding="utf-8")

    grammar = mine_corpus_grammar(corpus, extra_tokens=["MAGIC_TOK"])

    assert grammar.seeds_analyzed == 4
    assert len(grammar.templates) >= 3
    assert "MAGIC_TOK" in grammar.tokens
    assert any("<MASK_0>" in t.skeleton for t in grammar.templates)
    json.dumps(grammar.to_dict())


def test_synthesize_infilled_seeds_deterministic_and_unique(tmp_path: Path) -> None:
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "a.json").write_text(
        json.dumps({"id": 7, "name": "x", "flag": True}),
        encoding="utf-8",
    )
    (corpus / "b.http").write_bytes(
        b"POST /submit HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nhello"
    )

    grammar = mine_corpus_grammar(corpus)
    seeds_a = synthesize_infilled_seeds(grammar, count=16, seed=42)
    seeds_b = synthesize_infilled_seeds(grammar, count=16, seed=42)

    assert seeds_a == seeds_b
    assert len(seeds_a) >= 4
    payloads = [s.payload for s in seeds_a]
    assert len(set(payloads)) == len(payloads)

    blob = b"\x00".join(payloads)
    assert b"2147483647" in blob
    assert b"-1" in blob
    assert b"0" in blob
    assert b"../" in blob


def test_write_infilled_seeds_safe_names(tmp_path: Path) -> None:
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    seeds = [
        InfilledSeed(
            name="../../escape",
            template_id="t1",
            payload=b"payload-one",
            filled_slots={"slot0": "x"},
        ),
        InfilledSeed(
            name="normal_seed",
            template_id="t2",
            payload=b"payload-two",
            filled_slots={"slot0": "y"},
        ),
    ]
    written = write_infilled_seeds(seeds, out_dir)

    assert len(written) == 2
    for p in written:
        assert p.resolve().is_relative_to(out_dir.resolve())
    assert written[0].read_bytes() == b"payload-one"
    assert written[1].read_bytes() == b"payload-two"


def test_empty_corpus_dir_safe(tmp_path: Path) -> None:
    grammar = mine_corpus_grammar(tmp_path)
    assert grammar.seeds_analyzed == 0
    assert synthesize_infilled_seeds(grammar) == []
