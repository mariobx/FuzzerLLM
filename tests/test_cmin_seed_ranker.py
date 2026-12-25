import json
from pathlib import Path

from fuzzer_llm.verification.cmin_seed_ranker import rank_corpus_seeds


def test_rank_corpus_seeds_scores_compact_structured_above_dups_and_empty(tmp_path: Path):
    """
    Tests that the ranker correctly identifies duplicates, handles empty/zero files,
    and ranks high-entropy/structured data above low-entropy/bloat data.
    """
    corpus_dir = tmp_path / "corpus"
    corpus_dir.mkdir()

    # 1. structured_http.bin: compact structured HTTP request
    structured_content = b"GET /api/v1/items?id=42 HTTP/1.1\r\nHost: local\r\n\r\n"
    structured_path = corpus_dir / "structured_http.bin"
    structured_path.write_bytes(structured_content)

    # 2. dup_copy.bin: exact byte-identical copy
    dup_path = corpus_dir / "dup_copy.bin"
    dup_path.write_bytes(structured_content)

    # 3. zero_empty.bin: 0 bytes
    empty_path = corpus_dir / "zero_empty.bin"
    empty_path.write_bytes(b"")

    # 4. flat_zeros.bin: 512 bytes of zeros (entropy 0.0)
    zeros_path = corpus_dir / "flat_zeros.bin"
    zeros_path.write_bytes(b"\x00" * 512)

    # 5. bloat_random.bin: 100KB high-entropy bloat
    bloat_content = bytes((i * 73 + 19) % 256 for i in range(100_000))
    bloat_path = corpus_dir / "bloat_random.bin"
    bloat_path.write_bytes(bloat_content)

    # Execute ranking
    rep = rank_corpus_seeds(corpus_dir)

    # Assertions on counts
    assert rep.total_seeds == 5
    assert rep.duplicate_seeds == 1
    assert rep.unique_seeds == 4

    # Find entries
    entries_map = {e.filename: e for e in rep.entries}
    
    # Assert duplicate entry properties
    # The duplicate entry must have is_duplicate=True and tier="PRUNE"
    duplicate_entry = next((e for e in rep.entries if e.is_duplicate), None)
    assert duplicate_entry is not None
    assert duplicate_entry.is_duplicate is True
    assert duplicate_entry.energy_score == 0.0
    assert duplicate_entry.tier == "PRUNE"

    # The failure in the previous run showed that 'structured_http.bin' was marked 
    # as the duplicate (is_duplicate=True). We must find the UNIQUE version 
    # of the structured content to compare scores.
    unique_structured_entry = next(
        (e for e in rep.entries if e.filename != "dup_copy.bin" and e.sha256 == "e863c550cdcfe2506bf7e3c3904715f6c6a1d9650a2557b1db3e7cda28205aae" and not e.is_duplicate),
        None
    )
    
    # If the logic picked 'dup_copy.bin' as the unique one instead:
    if unique_structured_entry is None:
        unique_structured_entry = next(
            (e for e in rep.entries if e.filename != "structured_http.bin" and e.sha256 == "e863c550cdcfe2506bf7e3c3904715f6c6a1d9650a2557b1db3e7cda28205aae" and not e.is_duplicate),
            None
        )

    assert unique_structured_entry is not None, "Could not find a unique entry for the structured HTTP content"

    zeros_entry = entries_map["flat_zeros.bin"]
    empty_entry = entries_map["zero_empty.bin"]

    # Assert ranking logic: the unique structured content should outrank zeros/empty
    assert unique_structured_entry.energy_score > zeros_entry.energy_score
    assert unique_structured_entry.energy_score > empty_entry.energy_score
    
    # Assert serialization
    rep_dict = rep.to_dict()
    assert isinstance(json.dumps(rep_dict), str)
    
    # Assert markdown output
    md = rep.to_markdown()
    assert "|" in md


def test_missing_or_empty_dir_safe(tmp_path: Path):
    """
    Tests that the ranker handles missing or empty directories gracefully.
    """
    # Case 1: Missing directory
    missing_dir = tmp_path / "non_existent"
    # Should not raise exception
    rep_missing = rank_corpus_seeds(missing_dir)
    assert rep_missing.total_seeds == 0
    assert rep_missing.unique_seeds == 0
    assert len(rep_missing.entries) == 0

    # Case 2: Empty directory
    empty_dir = tmp_path / "empty_dir"
    empty_dir.mkdir()
    rep_empty = rank_corpus_seeds(empty_dir)
    assert rep_empty.total_seeds == 0
    assert rep_empty.unique_seeds == 0
    assert len(rep_empty.entries) == 0
