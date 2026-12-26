"""Unit tests for HLPFuzz hybrid centrality prioritization and iterative LLM semantic solving.

All tests are deterministic and offline. Real implementations are imported from
``fuzzer_llm.ingestion``; no fake model classes are defined here.
"""

import json
from pathlib import Path

from fuzzer_llm.ingestion.blocker_analyzer import (
    FuzzBlocker,
    solve_semantic_blocker_iteratively,
)
from fuzzer_llm.ingestion.callgraph_centrality import (
    BlockerCandidate,
    CallGraphReport,
    FunctionNode,
    build_callgraph_report,
    prioritize_frontier_blockers,
)

HLP_MAGIC = "HLP25"


def _make_node(name: str, pagerank: float, language: str = "python") -> FunctionNode:
    return FunctionNode(
        name=name,
        qualname=name,
        file_path=f"{name}.py",
        language=language,
        line_start=1,
        cyclomatic_complexity=1,
        pagerank=pagerank,
    )


def _validate_hlp_payload(candidate: bytes) -> bool:
    try:
        payload = json.loads(candidate.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False
    return isinstance(payload, dict) and payload.get("magic") == HLP_MAGIC and payload.get("version") == 2


def _make_blocker() -> FuzzBlocker:
    return FuzzBlocker(
        category="magic_check",
        evidence="magic == HLP25",
        recommendation="satisfy magic",
    )


def test_prioritize_frontier_blockers_ranks_sink_blocking_nodes_first() -> None:
    high = BlockerCandidate(
        qualname="high_sink_blocker",
        file_path="high_sink_blocker.py",
        line_start=1,
        blocked_downstream_count=0,
        blocked_sink_count=10,
        reason="sink blocking",
    )
    medium = BlockerCandidate(
        qualname="medium_sink_blocker",
        file_path="medium_sink_blocker.py",
        line_start=1,
        blocked_downstream_count=0,
        blocked_sink_count=5,
        reason="sink blocking",
    )
    low = BlockerCandidate(
        qualname="low_sink_blocker",
        file_path="low_sink_blocker.py",
        line_start=1,
        blocked_downstream_count=0,
        blocked_sink_count=0,
        reason="no sink blocking",
    )
    report = CallGraphReport(
        root_dir=str(Path(".")),
        files_scanned=3,
        total_functions=3,
        total_edges=6,
        ranked_targets=[
            _make_node("high_sink_blocker", pagerank=0.95),
            _make_node("medium_sink_blocker", pagerank=0.70),
            _make_node("low_sink_blocker", pagerank=0.40),
        ],
        frontier_blockers=[low, medium, high],
    )

    ranked = prioritize_frontier_blockers(report, max_items=2)

    assert len(ranked) == 2
    assert ranked[0].qualname == "high_sink_blocker"


def test_solve_semantic_blocker_iteratively_breaks_plateau_within_3_rounds() -> None:
    code_slice = "def target(data):\n    if data.magic == 'HLP25' and data.version == 2:\n        crash()"
    prompts: list[str] = []
    responses = [
        '{"payload": "{}"}',
        '{"payload": "{\\"magic\\": \\"HLP25\\", \\"version\\": 2}"}',
    ]

    def fake_llm_call(prompt: str) -> str:
        prompts.append(prompt)
        index = min(len(prompts), len(responses)) - 1
        return responses[index]

    result = solve_semantic_blocker_iteratively(
        _make_blocker(),
        code_slice,
        [b"bad"],
        fake_llm_call,
        validator_fn=_validate_hlp_payload,
        max_iterations=3,
    )

    assert all(code_slice in prompt for prompt in prompts)
    assert result.solved is True
    assert result.iterations_used == 2
    assert _validate_hlp_payload(bytes.fromhex(result.winning_payload_hex)) is True


def test_solve_semantic_blocker_iteratively_exhausts_gracefully() -> None:
    call_count = 0

    def fake_llm_call(prompt: str) -> str:
        nonlocal call_count
        call_count += 1
        return "not json at all"

    result = solve_semantic_blocker_iteratively(
        _make_blocker(),
        "def target(data): pass",
        [b"bad"],
        fake_llm_call,
        validator_fn=_validate_hlp_payload,
        max_iterations=3,
    )

    assert result.solved is False
    assert result.iterations_used == 3
    assert call_count == 3


def test_callgraph_centrality_supports_kotlin_and_swift(tmp_path: Path) -> None:
    (tmp_path / "parser.kt").write_text(
        "package demo\n\nfun greet_kotlin(name: String) {\n    println(name)\n}\n",
        encoding="utf-8",
    )
    (tmp_path / "parser.swift").write_text(
        "import Foundation\n\nfunc greetSwift(name: String) {\n    print(name)\n}\n",
        encoding="utf-8",
    )

    report = build_callgraph_report(tmp_path)

    names_by_language = {
        (node.language, node.name) for node in report.ranked_targets
    }
    assert any(lang == "kotlin" and "greet_kotlin" in name for lang, name in names_by_language)
    assert any(lang == "swift" and "greetSwift" in name for lang, name in names_by_language)