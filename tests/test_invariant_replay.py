"""Tests for Wave K M569 invariant replay runner."""

import tempfile
from pathlib import Path

from fuzzer_llm.verification.invariant_replay import (
    FailureWitness,
    run_invariant_replay,
)


def _corpus_dir() -> Path:
    d = Path(tempfile.mkdtemp())
    (d / "a").write_bytes(b"hello")
    (d / "b").write_bytes(b"world!!")
    return d


def test_all_passing():
    corpus = _corpus_dir()
    report = run_invariant_replay(
        corpus,
        round_trip=(lambda x: list(x), lambda e: bytes(e)),
        idempotent=lambda b: b,
        monotonic_metric=lambda b: float(len(b)),
        deterministic_fn=lambda b: len(b),
    )
    assert report.ok is True
    assert report.failed == 0
    assert report.witnesses == []


def test_broken_round_trip():
    corpus = _corpus_dir()
    report = run_invariant_replay(
        corpus, round_trip=(lambda x: list(x), lambda _: b"bad"),
    )
    assert not report.ok
    assert report.failed > 0
    assert all(isinstance(w, FailureWitness) for w in report.witnesses)


def test_non_idempotent_transform():
    corpus = _corpus_dir()

    def flip(b: bytes) -> bytes:
        return bytes([c ^ 0xFF for c in b])

    report = run_invariant_replay(corpus, idempotent=flip)
    assert not report.ok
    assert report.failed > 0


def test_non_monotonic_metric():
    corpus = _corpus_dir()

    def bad_metric(b: bytes) -> float:
        return -float(len(b))

    report = run_invariant_replay(corpus, monotonic_metric=bad_metric)
    assert not report.ok
    assert report.failed > 0


def test_nondeterministic_callable():
    corpus = _corpus_dir()
    counter = {"n": 0}

    def nondet(b: bytes) -> int:
        counter["n"] += 1
        return counter["n"]

    report = run_invariant_replay(corpus, deterministic_fn=nondet)
    assert not report.ok
    assert report.failed > 0


def test_raising_callable():
    corpus = _corpus_dir()

    def raiser(b: bytes):
        raise ValueError("boom")

    report = run_invariant_replay(corpus, deterministic_fn=raiser)
    assert not report.ok
    assert all(w.exception_type == "ValueError" for w in report.witnesses)


def test_to_dict_and_markdown_clean():
    corpus = _corpus_dir()
    report = run_invariant_replay(
        corpus, round_trip=(lambda x: list(x), lambda _: b"bad"),
    )
    d = report.to_dict()
    assert isinstance(d["witnesses"], list) and len(d["witnesses"]) > 0
    md = report.to_markdown()
    assert "\u2014" not in md and "\u2013" not in md