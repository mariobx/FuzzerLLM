"""Tests for M243 corpus quality & SimHash distillation."""

from __future__ import annotations

import json
import random
from pathlib import Path

from fuzzer_llm.verification.corpus_analytics import (
    analyze_corpus,
    compute_shannon_entropy,
    detect_seed_format,
    distill_corpus,
)


def test_detect_seed_format_and_entropy() -> None:
    """Verify format detection and Shannon entropy edge cases."""
    # Empty input
    assert detect_seed_format(b"") == "empty"
    assert compute_shannon_entropy(b"") == 0.0

    # Constant bytes -> zero entropy
    assert compute_shannon_entropy(b"AAAA") == 0.0
    assert compute_shannon_entropy(b"\x00" * 100) == 0.0

    # All 256 byte values -> entropy ~8.0
    all_bytes = bytes(range(256))
    entropy = compute_shannon_entropy(all_bytes)
    assert abs(entropy - 8.0) < 0.01

    # PNG magic
    png_seed = b"\x89PNG\r\n\x1a\n" + b"\x00" * 16
    assert detect_seed_format(png_seed) == "png"

    # ZIP magic
    zip_seed = b"PK\x03\x04" + b"\x00" * 16
    assert detect_seed_format(zip_seed) == "zip"

    # PDF magic
    pdf_seed = b"%PDF-1.7" + b"\n%%EOF"
    assert detect_seed_format(pdf_seed) == "pdf"

    # ELF magic
    elf_seed = b"\x7fELF" + b"\x02\x01\x01\x00" + b"\x00" * 12
    assert detect_seed_format(elf_seed) == "elf"

    # GZIP magic
    gzip_seed = b"\x1f\x8b\x08\x00" + b"\x00" * 16
    assert detect_seed_format(gzip_seed) == "gzip"

    # JSON
    json_seed = b'{"a": 1}'
    assert detect_seed_format(json_seed) == "json"

    # XML/HTML
    xml_seed = b"<root/>"
    assert detect_seed_format(xml_seed) == "xml_html"

    # ASCII text
    text_seed = b"Hello, world! This is plain text."
    assert detect_seed_format(text_seed) == "ascii_text"

    # Binary (high entropy, no known magic)
    rng = random.Random(42)
    binary_seed = bytes(rng.getrandbits(8) for _ in range(256))
    assert detect_seed_format(binary_seed) == "binary"


def test_simhash_near_duplicates_and_distillation(tmp_path: Path) -> None:
    """Verify exact/near-duplicate detection, report fields, and distillation."""
    corpus_dir = tmp_path / "corpus"
    corpus_dir.mkdir()

    # Two EXACT duplicates
    dup_bytes = b'{"key": "value", "num": 12345}'
    (corpus_dir / "dup_a.json").write_bytes(dup_bytes)
    (corpus_dir / "dup_b.json").write_bytes(dup_bytes)

    # Two NEAR-duplicate long JSON payloads (differ by 1 char at end)
    base_payload = b'{"data": "' + b"A" * 500 + b'"}'
    near_a = base_payload
    near_b = base_payload[:-1] + b"Z"  # last char differs
    (corpus_dir / "near_a.json").write_bytes(near_a)
    (corpus_dir / "near_b.json").write_bytes(near_b)

    # Distinct format seeds
    png_seed = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
    (corpus_dir / "seed.png").write_bytes(png_seed)

    elf_seed = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 32
    (corpus_dir / "seed.elf").write_bytes(elf_seed)

    random_seed = bytes(range(256))
    (corpus_dir / "seed.bin").write_bytes(random_seed)

    # Run analysis
    report = analyze_corpus(corpus_dir)

    # Total files
    assert report.total_files == 7

    # Exact duplicates: dup_a and dup_b share sha256 -> 1 duplicate
    assert report.exact_duplicate_count == 1

    # Recommended keep < total (some pruned)
    assert len(report.recommended_keep) < report.total_files

    # At least one file recommended for pruning
    assert len(report.recommended_prune) >= 1

    # Format histogram
    assert report.format_histogram["json"] >= 2
    assert report.format_histogram["png"] == 1
    assert report.format_histogram["elf"] == 1

    # Serialization
    report_dict = report.to_dict()
    serialized = json.dumps(report_dict)
    assert isinstance(serialized, str) and len(serialized) > 0

    # Markdown output
    md = report.to_markdown()
    assert isinstance(md, str) and len(md) > 0
    assert "#" in md  # contains a heading

    # Distillation
    distilled_dir = tmp_path / "distilled"
    distill_corpus(corpus_dir, distilled_dir)

    # Distilled dir has exactly the recommended_keep files
    distilled_files = list(distilled_dir.iterdir())
    assert len(distilled_files) == len(report.recommended_keep)

    # Original corpus dir still has all 7 files untouched
    original_files = list(corpus_dir.iterdir())
    assert len(original_files) == 7
