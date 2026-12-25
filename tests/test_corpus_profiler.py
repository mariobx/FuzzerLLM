"""Tests for fuzzer_llm.verification.corpus_profiler."""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from fuzzer_llm.verification.corpus_profiler import (
    CorpusProfileReport,
    profile_corpus_directory,
    shannon_entropy_bytes,
)

if TYPE_CHECKING:
    pass


def test_shannon_entropy_bounds() -> None:
    assert shannon_entropy_bytes(b"") == 0.0
    assert shannon_entropy_bytes(b"\x00" * 64) == 0.0
    # 256 distinct bytes each with probability 1/256 -> exactly 8 bits.
    assert abs(shannon_entropy_bytes(bytes(range(256))) - 8.0) < 1e-3


def test_profile_diverse_and_duplicate_and_oversized_corpus(tmp_path: Path) -> None:
    (tmp_path / "empty.bin").write_bytes(b"")
    (tmp_path / "dup1.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 64)
    (tmp_path / "dup2.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 64)
    (tmp_path / "uniform.bin").write_bytes(bytes(range(256)))
    (tmp_path / "oversized.bin").write_bytes(b"\x00" * 70 * 1024)

    rep = profile_corpus_directory(tmp_path)

    assert isinstance(rep, CorpusProfileReport)
    assert rep.seed_count == 5
    assert rep.empty_seed_count == 1
    assert rep.duplicate_sha256_count == 1
    assert rep.oversized_seed_count == 1
    assert rep.distinct_byte_values_seen == 256
    assert rep.byte_space_coverage_pct == 100.0
    assert len(rep.health_warnings) >= 2

    payload = json.loads(json.dumps(rep.to_dict()))
    assert payload["seed_count"] == 5

    assert rep.to_markdown()


def test_profile_empty_and_missing_dir(tmp_path: Path) -> None:
    empty_dir = tmp_path / "empty_corpus"
    empty_dir.mkdir()

    empty_report = profile_corpus_directory(empty_dir)
    assert empty_report.seed_count == 0
    assert empty_report.health_warnings

    missing_dir = tmp_path / "does_not_exist"
    with pytest.raises(FileNotFoundError):
        profile_corpus_directory(missing_dir)
