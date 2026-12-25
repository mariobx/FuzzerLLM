"""Tests for fuzzer_llm.verification.structure_aware_mutator."""

import hashlib
import json
from pathlib import Path

from fuzzer_llm.verification.structure_aware_mutator import (
    MAX_MUTANT_SIZE,
    MutatedSeed,
    MutationBatchReport,
    detect_seed_structure,
    mutate_corpus_directory,
    mutate_seed_structure_aware,
)


def test_detect_and_mutate_all_five_structures() -> None:
    seeds: list[tuple[str, bytes]] = [
        ("json", b'{"count": 5, "name": "alice"}'),
        ("http", b"GET /api HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\ntest"),
        ("tlv", b"\x01\x00\x04ABCD"),
        ("kv", b"user=admin\nrole=ops\n"),
        ("generic", b"\x89PNG\r\n\x1a\n\x00\x01"),
    ]

    for expected_structure, payload in seeds:
        detected = detect_seed_structure(payload)
        assert detected == expected_structure, (
            f"Expected structure {expected_structure!r}, got {detected!r}"
        )

        report = mutate_seed_structure_aware(payload)
        assert isinstance(report, MutationBatchReport)
        assert report.detected_structure == expected_structure
        assert report.input_size_bytes == len(payload)
        assert report.unique_mutants >= 4, (
            f"Expected at least 4 unique mutants, got {report.unique_mutants}"
        )

        hashes = [m.sha256 for m in report.mutants]
        assert len(hashes) == len(set(hashes)), "All mutant SHA-256s must be distinct"

        for mutant in report.mutants:
            assert isinstance(mutant, MutatedSeed)
            assert len(mutant.payload) <= MAX_MUTANT_SIZE, (
                f"Mutant size {len(mutant.payload)} exceeds MAX_MUTANT_SIZE"
            )
            assert mutant.sha256 == hashlib.sha256(mutant.payload).hexdigest()

        d = report.to_dict()
        assert isinstance(d, dict)
        json.dumps(d)  # must be valid JSON-serializable

        md = report.to_markdown()
        assert isinstance(md, str)
        assert len(md) > 0, "to_markdown() must return a non-empty string"


def test_empty_and_corrupt_inputs_safe() -> None:
    edge_cases: list[bytes] = [
        b"",
        b"\x00",
        b'{"broken": ',
    ]

    for payload in edge_cases:
        detected = detect_seed_structure(payload)
        assert detected in ("json", "http", "tlv", "kv", "generic")

        report = mutate_seed_structure_aware(payload)
        assert isinstance(report, MutationBatchReport)
        assert report.input_size_bytes == len(payload)
        assert report.mutants_generated >= 0
        assert report.unique_mutants >= 0
        assert isinstance(report.mutants, list)

        d = report.to_dict()
        assert isinstance(d, dict)
        json.dumps(d)

        md = report.to_markdown()
        assert isinstance(md, str)


def test_mutate_corpus_directory_writes_deduplicated_files(tmp_path: Path) -> None:
    in_dir = tmp_path / "in"
    out_dir = tmp_path / "out"
    in_dir.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)

    seeds: list[tuple[str, bytes]] = [
        ("seed_json.json", b'{"count": 5, "name": "alice"}'),
        ("seed_http.http", b"GET /api HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\ntest"),
        ("seed_tlv.bin", b"\x01\x00\x04ABCD"),
    ]

    for filename, payload in seeds:
        (in_dir / filename).write_bytes(payload)

    result = mutate_corpus_directory(in_dir, out_dir)
    assert isinstance(result, dict)

    mutants_written = result.get("mutants_written", 0)
    assert mutants_written >= 12, f"Expected at least 12 mutants written, got {mutants_written}"

    bin_files = list(out_dir.glob("*.bin"))
    assert len(bin_files) >= 12, f"Expected at least 12 .bin files, found {len(bin_files)}"

    for f in bin_files:
        assert f.is_file(), f"File {f} does not exist on disk"
        assert f.stat().st_size > 0, f"File {f} is empty"
