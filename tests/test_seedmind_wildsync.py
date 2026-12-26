"""Deterministic offline tests for SeedMind (M487) and WildSync (M488)."""

from __future__ import annotations

from pathlib import Path

from fuzzer_llm.ingestion.seed_generator import (
    SeedMindReport,
    bootstrap_seed_corpus,
    mine_repo_test_seeds,
)
from fuzzer_llm.ingestion.sequence_context import (
    _IGNORED_DIRS,
    _NATIVE_EXTS,
    mine_call_sequences_from_tests,
)


def _has_subsequence(seq: list[str], target: list[str]) -> bool:
    """Return True if ``target`` appears in ``seq`` as an ordered subsequence."""
    it = iter(seq)
    return all(name in it for name in target)


def test_seedmind_bootstrap_improves_over_static_seeds(tmp_path: Path) -> None:
    """SeedMind's bootstrap loop should discover new format features."""

    class _Symbol:
        name = "parse_json"
        file_path = "json_parser.py"

    symbol = _Symbol()

    format_features = (
        b"{",
        b"[",
        b"\\u",
        b"DEEP_NESTED_MARKER",
        b"MALFORMED_MARKER",
    )

    def eval_coverage_fn(seeds_dir: Path) -> int:
        count = 0
        for path in sorted(seeds_dir.glob("*")):
            if not path.is_file():
                continue
            raw = path.read_bytes()
            for feature in format_features:
                if feature in raw:
                    count += 1
        return count

    def request_features_fn(
        missing: list[str],
    ) -> list[dict[str, str | None]]:
        # bootstrap_seed_corpus passes generic feature names such as
        # "nested_structure" / "malformed_delimiters", so only the
        # emptiness of ``missing`` is checked here.
        if not missing:
            return []
        return [
            {
                "name": "deep_nested",
                "content_utf8": '{"deep": "DEEP_NESTED_MARKER"}',
                "content_hex": None,
            },
            {
                "name": "malformed",
                "content_utf8": "MALFORMED_MARKER {{{",
                "content_hex": None,
            },
        ]

    report = bootstrap_seed_corpus(
        symbol,
        eval_coverage_fn,
        request_features_fn,
        max_rounds=3,
        max_seeds=16,
    )

    assert isinstance(report, SeedMindReport)
    assert report.final_edges > report.initial_edges
    assert report.rounds_run >= 1
    assert report.metrics is not None
    assert len(report.seeds) <= 16


def test_mine_repo_test_seeds_extracts_fixtures_and_literals(tmp_path: Path) -> None:
    """WildSync mining extracts literals/fixtures and skips oversized files."""

    (tmp_path / "tests").mkdir(parents=True)
    (tmp_path / "examples").mkdir(parents=True)

    (tmp_path / "tests" / "sample.json").write_text(
        '{"DEEP_NESTED_MARKER": {"a": [1, 2, 3]}, "malformed": MALFORMED_MARKER}'
    )
    (tmp_path / "tests" / "test_parser.py").write_text(
        'PAYLOAD = b"MALFORMED_MARKER"\n'
        'NESTED = "DEEP_NESTED_MARKER"\n'
        'OTHER = "{ not json but has braces }"\n'
    )
    (tmp_path / "examples" / "demo.c").write_text(
        'const char *msg = "MALFORMED_MARKER";\n'
        'const char *nested = "DEEP_NESTED_MARKER";\n'
    )
    (tmp_path / "tests" / "huge.bin").write_bytes(b"A" * 5000)

    first = mine_repo_test_seeds(tmp_path, max_seeds=16, max_bytes=1024)
    assert first, "expected seeds extracted from fixtures and literals"

    for seed in first:
        assert isinstance(seed, dict)
        assert seed["size_bytes"] <= 1024

    seen_hashes: set[str] = set()
    for seed in first:
        content_hex = seed["content_hex"]
        assert content_hex is not None
        assert content_hex not in seen_hashes
        seen_hashes.add(content_hex)

    second = mine_repo_test_seeds(tmp_path, max_seeds=16, max_bytes=1024)
    assert len(first) == len(second)
    for a, b in zip(first, second, strict=True):
        assert a["content_utf8"] == b["content_utf8"]
        assert a["content_hex"] == b["content_hex"]
        assert a["name"] == b["name"]
        assert a["size_bytes"] == b["size_bytes"]


def test_mine_call_sequences_from_tests_extracts_python_and_c_chains(
    tmp_path: Path,
) -> None:
    """WildSync mining extracts call sequences from Python and C sources."""

    (tmp_path / "tests").mkdir(parents=True)
    (tmp_path / "examples").mkdir(parents=True)

    (tmp_path / "tests" / "test_flow.py").write_text(
        "def test_flow():\n"
        "    ctx = ctx_init()\n"
        "    data = read_fixture()\n"
        "    ctx_parse(ctx, data)\n"
        "    ctx_free(ctx)\n"
    )
    (tmp_path / "examples" / "run.c").write_text(
        "int main(void) {\n"
        "    init_buf();\n"
        "    parse_buf(buf);\n"
        "    free_buf(buf);\n"
        "    return 0;\n"
        "}\n"
    )

    sequences = mine_call_sequences_from_tests(tmp_path, max_sequences=8)
    assert sequences, "expected at least one mined call sequence"
    assert _IGNORED_DIRS.issubset(
        {
            ".git",
            ".venv",
            "node_modules",
            "target",
            "__pycache__",
        }
    )
    assert ".c" in _NATIVE_EXTS

    py_target = ["ctx_init", "ctx_parse", "ctx_free"]
    found_python = any(_has_subsequence(seq, py_target) for seq in sequences)
    assert found_python, (
        "expected a Python sequence containing ctx_init/ctx_parse/ctx_free in order"
    )

    c_chain = [
        seq
        for seq in sequences
        if any(token.startswith(("init_buf", "parse_buf", "free_buf")) for token in seq)
    ]
    assert c_chain, "expected a C call sequence"
    assert max(len(seq) for seq in c_chain) >= 2