from __future__ import annotations

import pytest

from fuzzer_llm.verification.c_link_diag import LinkDiagnosis, diagnose_link_error
from fuzzer_llm.verification.seed_quality import (
    SeedCorpusMetrics,
    evaluate_seed_corpus,
    shannon_entropy,
)


def test_diagnose_link_error_missing_libs() -> None:
    stderr = (
        "undefined reference to `floor'\n"
        "undefined reference to `pthread_create'"
    )
    result = diagnose_link_error(stderr)
    assert isinstance(result, LinkDiagnosis)
    assert result.missing_libs == ["-lm", "-lpthread"]
    assert result.undefined_symbols == ["floor", "pthread_create"]
    assert result.duplicate_symbols == []


def test_diagnose_link_error_duplicate_symbol() -> None:
    stderr = "multiple definition of `main'"
    result = diagnose_link_error(stderr)
    assert isinstance(result, LinkDiagnosis)
    assert result.missing_libs == []
    assert result.undefined_symbols == []
    assert result.duplicate_symbols == ["main"]


def test_shannon_entropy() -> None:
    assert shannon_entropy(b"") == 0.0
    assert shannon_entropy(b"aaaa") == 0.0
    assert shannon_entropy(bytes(range(256))) == 8.0


def test_evaluate_seed_corpus_empty_or_missing_dir(tmp_path: pytest.TempPathFactory) -> None:
    missing = tmp_path / "does_not_exist"
    metrics = evaluate_seed_corpus(missing)
    assert isinstance(metrics, SeedCorpusMetrics)
    assert metrics.seed_count == 0
    assert metrics.unique_count == 0
    assert metrics.total_bytes == 0
    assert metrics.min_bytes == 0
    assert metrics.max_bytes == 0
    assert metrics.avg_entropy == 0.0
    assert metrics.duplicate_ratio == 0.0

    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    metrics = evaluate_seed_corpus(empty_dir)
    assert isinstance(metrics, SeedCorpusMetrics)
    assert metrics.seed_count == 0
    assert metrics.unique_count == 0
    assert metrics.total_bytes == 0
    assert metrics.min_bytes == 0
    assert metrics.max_bytes == 0
    assert metrics.avg_entropy == 0.0
    assert metrics.duplicate_ratio == 0.0


def test_evaluate_seed_corpus_with_files(tmp_path: pytest.TempPathFactory) -> None:
    bundle_dir = tmp_path / "bundle"
    bundle_dir.mkdir()
    seeds = bundle_dir / "seeds"
    seeds.mkdir()
    (seeds / "a.bin").write_bytes(b"abc")
    (seeds / "b.bin").write_bytes(b"abc")
    (seeds / "c.bin").write_bytes(b"xyz123")

    metrics = evaluate_seed_corpus(bundle_dir)
    assert isinstance(metrics, SeedCorpusMetrics)
    assert metrics.seed_count == 3
    assert metrics.unique_count == 2
    assert metrics.total_bytes == 12
    assert metrics.min_bytes == 3
    assert metrics.max_bytes == 6
    assert metrics.avg_entropy == pytest.approx(
        (2 * shannon_entropy(b"abc") + shannon_entropy(b"xyz123")) / 3
    )
    assert metrics.duplicate_ratio == pytest.approx(1 / 3)
