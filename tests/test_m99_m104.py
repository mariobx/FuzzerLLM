from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from fuzzer_llm.export.directed_export import (
    render_aflgo_distances,
    write_directed_bundle,
)
from fuzzer_llm.ingestion.bypass_hints import analyze_bypass_hints, format_bypass_hints
from fuzzer_llm.ingestion.directed_distance import (
    compute_callgraph_distances,
    rank_by_distance,
)
from fuzzer_llm.ingestion.stateful_graph import (
    build_stateful_sequences,
    render_sequence_hint,
)


def test_compute_callgraph_distances_omits_unreachable():
    distances = compute_callgraph_distances(
        [("a", "b"), ("b", "c"), ("x", "y")], {"c"}
    )
    assert distances == {"c": 0, "b": 1, "a": 2}
    assert "x" not in distances
    assert "y" not in distances


def test_rank_by_distance_selects_nearest():
    ranked = rank_by_distance({"a": 2, "b": 1, "c": 0, "d": 5}, top_n=2)
    assert ranked == [("c", 0), ("b", 1)]


def test_analyze_bypass_hints_detects_all_gates():
    hints = analyze_bypass_hints(
        'memcmp(buf, "PNG", 3); crc32(buf); if (size < 16) return;'
    )
    assert isinstance(hints, list)
    by_kind = {h.kind: h for h in hints}
    assert set(by_kind.keys()) == {"magic_bytes", "checksum_gate", "length_gate"}
    assert by_kind["magic_bytes"].evidence == "PNG"
    assert "fuzz.dict" in by_kind["magic_bytes"].suggestion
    assert by_kind["checksum_gate"].evidence == "crc32"
    assert "crc32" in by_kind["checksum_gate"].suggestion
    assert by_kind["length_gate"].evidence == "size < 16"
    assert "16" in by_kind["length_gate"].suggestion


def test_format_bypass_hints_empty_and_nonempty():
    assert format_bypass_hints([]) == ""
    hints = analyze_bypass_hints(
        'memcmp(buf, "PNG", 3); crc32(buf); if (size < 16) return;'
    )
    rendered = format_bypass_hints(hints)
    assert rendered.startswith("-")


def test_build_stateful_sequences_classifies_phases():
    symbols = [
        SimpleNamespace(qualname="Parser.init"),
        SimpleNamespace(qualname="Parser.feed"),
        SimpleNamespace(qualname="Parser.get_result"),
        SimpleNamespace(qualname="Parser.free"),
    ]
    sequences = build_stateful_sequences(symbols)
    assert len(sequences) == 1
    seq = sequences[0]
    assert seq.container == "Parser"
    assert seq.init_methods == ["Parser.init"]
    assert seq.mutator_methods == ["Parser.feed"]
    assert seq.query_methods == ["Parser.get_result"]
    assert seq.cleanup_methods == ["Parser.free"]


def test_render_sequence_hint_mentions_container():
    symbols = [
        SimpleNamespace(qualname="Parser.init"),
        SimpleNamespace(qualname="Parser.feed"),
        SimpleNamespace(qualname="Parser.get_result"),
        SimpleNamespace(qualname="Parser.free"),
    ]
    sequences = build_stateful_sequences(symbols)
    rendered = render_sequence_hint(sequences[0])
    assert "Parser" in rendered


def test_render_aflgo_distances_format():
    assert render_aflgo_distances({"a": 2, "b": 1, "c": 0}) == "c,0.00\nb,1.00\na,2.00\n"


def test_write_directed_bundle(tmp_path: Path) -> None:
    cfg_path, json_path = write_directed_bundle({"a": 2, "b": 1, "c": 0}, tmp_path)
    assert cfg_path.name == "distance.cfg.txt"
    assert cfg_path.read_text() == "c,0.00\nb,1.00\na,2.00\n"
    assert json_path.name == "libafl_targets.json"
    payload = json.loads(json_path.read_text())
    assert payload["format"] == "libafl-directed-v1"
    assert payload["targets"] == [
        {"id": "c", "distance": 0},
        {"id": "b", "distance": 1},
        {"id": "a", "distance": 2},
    ]
