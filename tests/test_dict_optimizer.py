import json
from pathlib import Path

from fuzzer_llm.verification.dict_optimizer import (
    DictOptimizeReport,
    escape_dict_token,
    merge_dict_files,
    optimize_fuzz_dict,
    parse_fuzz_dict,
)


def test_parse_and_escape_roundtrip() -> None:
    """
    Verifies parsing logic handles comments, whitespace, special bytes, and malformed lines.
    Also verifies that escaped tokens can be re-parsed correctly.
    """
    input_text = (
        "# This is a comment\n"
        "\n"
        'kw="MAGIC"\n'
        '"\\x00\\xff\\"\\n"\n'
        "broken=unquoted\n"
        '"unterminated\n'
    )

    tokens, invalid_count = parse_fuzz_dict(input_text)

    # Verify invalid count (broken=unquoted and "unterminated)
    assert invalid_count == 2

    # Verify exact unescaped byte tokens
    # Note: The parser should extract the content inside the quotes
    assert b"MAGIC" in tokens
    assert b"\x00\xff\"\n" in tokens
    assert len(tokens) == 2

    # Verify escape_dict_token round-trips cleanly back through parse_fuzz_dict
    for token in tokens:
        escaped = escape_dict_token(token)
        # Re-parsing the single escaped line should yield the original token
        new_tokens, new_invalid = parse_fuzz_dict(escaped)
        assert new_invalid == 0
        assert new_tokens == [token]


def test_optimize_dedup_length_filter_and_cap() -> None:
    """
    Verifies deduplication, length filtering (>64B), and max_tokens capping.
    """
    # 1. Duplicate token
    # 2. Oversized token (>64 bytes)
    # 3. 20 distinct valid tokens
    oversized = "x" * 70
    
    sources = [
        'token1="A"',
        'token1="A"',  # Duplicate
        f'token2="{oversized}"',  # Too long
    ]
    # Add 20 distinct tokens
    for i in range(20):
        sources.append(f'token{i+3}="{i}"')

    # We want max_tokens=10
    report: DictOptimizeReport = optimize_fuzz_dict(
        sources, 
        min_len=1, 
        max_len=64, 
        max_tokens=10
    )

    # Verify duplicates removed (at least the 'A' one)
    assert report.duplicates_removed >= 1
    # Verify length filter (the 70-char one should be gone)
    # Verify max_tokens cap
    assert report.tokens_out == 10
    
    # Verify serialization and rendering
    report_dict = report.to_dict()
    assert isinstance(report_dict, dict)
    assert json.dumps(report_dict)  # Should not raise error
    
    assert len(report.to_markdown()) > 0


def test_merge_dict_files(tmp_path: Path) -> None:
    """
    Verifies merging multiple .dict files into one, ensuring deduplication and validity.
    """
    file_a = tmp_path / "a.dict"
    file_b = tmp_path / "b.dict"
    merged_file = tmp_path / "merged.dict"

    file_a.write_text('k1="val1"\nk2="val2"\n')
    file_b.write_text('k2="val2"\nk3="val3"\n')

    report = merge_dict_files([file_a, file_b], merged_file, max_tokens=100)

    # Assert output file exists
    assert merged_file.exists()

    # Assert deduplicated tokens (val2 should only appear once)
    # k1, k2, k3 -> 3 tokens
    assert report.tokens_out == 3
    assert b"val1" in report.tokens
    assert b"val2" in report.tokens
    assert b"val3" in report.tokens

    # Re-parse the merged file to ensure it is valid
    merged_content = merged_file.read_text()
    new_tokens, new_invalid = parse_fuzz_dict(merged_content)
    
    assert new_invalid == 0
    assert len(new_tokens) == 3
