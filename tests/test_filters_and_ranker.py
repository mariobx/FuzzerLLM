"""Tests for M13 hard-reject filters, priority_score ranker, and `fuzzerllm rank` CLI."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from fuzzer_llm.cli.app import app
from fuzzer_llm.ingestion.ckg_builder import build_ckg
from fuzzer_llm.ingestion.filters import check_hard_reject, filter_symbols
from fuzzer_llm.ingestion.ranker import (
    RankingWeights,
    load_ranking_weights,
    rank_symbols,
    write_ranking_outputs,
)
from fuzzer_llm.ingestion.scanner import discover_source_files

FIXTURES = Path(__file__).parent / "fixtures" / "multilang"


def test_filters_reject_tests_and_getters_keep_parsers() -> None:
    files = discover_source_files(FIXTURES)
    ckg = build_ckg(FIXTURES, files)
    survivors, rejected = filter_symbols(list(ckg.symbols.values()), ckg.call_edges)
    survivor_names = {s.name for s in survivors}
    rejected_by_name = {r.name: r.reason for r in rejected}
    assert "parse_packet" in survivor_names
    assert "decode_frame" in survivor_names
    assert "decode_tlv" in survivor_names
    assert "DecodeToken" in survivor_names
    assert rejected_by_name["test_parse_packet"] == "test_file"
    assert rejected_by_name["test_decode_tlv"] == "test_function"
    assert rejected_by_name["get_x"] == "dunder_trivial"


def test_check_hard_reject_server_loop_and_main() -> None:
    class _Sym:
        def __init__(self, **kw: object) -> None:
            self.__dict__.update(kw)

    assert check_hard_reject(_Sym(name="main", source_code="pass", file_path="a.py", loc=5, complexity_proxy=3)) == "entrypoint_main"
    assert check_hard_reject(_Sym(name="serve", source_code="srv.serve_forever()", file_path="a.py", loc=5, complexity_proxy=3, is_exported=True)) == "server_loop"
    assert check_hard_reject(_Sym(name="helper", source_code="return 1", file_path="a.py", loc=1, complexity_proxy=1, is_exported=True)) == "too_small"


def test_rank_outputs_and_cli(tmp_path: Path) -> None:
    files = discover_source_files(FIXTURES)
    ckg = build_ckg(FIXTURES, files)
    survivors, rejected = filter_symbols(list(ckg.symbols.values()), ckg.call_edges)
    weights = RankingWeights()
    ranked = rank_symbols(survivors, ckg.usage_snippets, weights, all_targets=True)
    assert len(ranked) >= 7
    assert ranked[0].priority_score >= ranked[-1].priority_score
    assert all(0.0 <= r.priority_score <= 100.0 for r in ranked)

    jpath, mpath = write_ranking_outputs(tmp_path / "direct", ranked, rejected, weights, str(FIXTURES))
    payload = json.loads(jpath.read_text(encoding="utf-8"))
    assert "roi" not in json.dumps(payload).lower()
    assert "roi" not in mpath.read_text(encoding="utf-8").lower()

    cli_out = tmp_path / "cli"
    res = CliRunner().invoke(
        app,
        ["rank", "--src-dir", str(FIXTURES), "--output-dir", str(cli_out), "--all-targets"],
    )
    assert res.exit_code == 0, res.output
    assert (cli_out / "target_ranking.json").is_file()
    assert (cli_out / "target_report.md").is_file()

    # Mutually exclusive flags -> exit 2
    bad = CliRunner().invoke(
        app,
        ["rank", "--src-dir", str(FIXTURES), "--output-dir", str(cli_out), "--all-targets", "--limit", "2"],
    )
    assert bad.exit_code == 2


def test_load_ranking_weights_json(tmp_path: Path) -> None:
    wf = tmp_path / "weights.json"
    wf.write_text(json.dumps({"untrusted_input": 40.0}), encoding="utf-8")
    loaded = load_ranking_weights(wf)
    assert loaded.untrusted_input == 40.0
    assert load_ranking_weights(None).untrusted_input == 25.0
