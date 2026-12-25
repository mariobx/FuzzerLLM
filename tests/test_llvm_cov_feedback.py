"""M264 LLVM-Cov Coverage-Gap Feedback Tests."""
from __future__ import annotations

import json
from pathlib import Path

from fuzzer_llm.verification.llvm_cov_feedback import (
    LlvmCovFeedbackPlan,
    analyze_llvm_cov_gaps,
    parse_llvm_cov_json,
    write_llvm_cov_feedback,
)

PARSER_SOURCE = """\
int parse(const unsigned char *data, int size) {
    if (size < 16) return 0;
    if (memcmp(data, "GAP2026!", 8) == 0) {
        int x = data[8];
        memcpy(dst, data, x);
        return 1;
    }
    return 0;
}
"""


def test_parse_llvm_cov_json_segments_and_simple_format() -> None:
    """Standard and simple llvm-cov JSON formats parse correctly."""
    standard = {
        "data": [
            {
                "files": [
                    {
                        "filename": "parser.c",
                        "segments": [
                            [1, 1, 10, True, True],
                            [5, 1, 0, True, True],
                            [8, 1, 0, True, False],
                        ],
                    }
                ]
            }
        ]
    }
    parsed = parse_llvm_cov_json(standard)
    assert parsed["parser.c"][1] == 10
    assert parsed["parser.c"][5] == 0

    simple = {"files": {"foo.c": {"10": 5, "11": 0}}}
    parsed_simple = parse_llvm_cov_json(simple)
    assert parsed_simple["foo.c"] == {10: 5, 11: 0}


def test_analyze_llvm_cov_gaps_synthesizes_seeds_dict_and_prompt(tmp_path: Path) -> None:
    """Gap analysis synthesizes seeds, gaps, and an LLM prompt."""
    source_path = tmp_path / "parser.c"
    source_path.write_text(PARSER_SOURCE)

    line_hits = {1: 100, 2: 100, 3: 100, 4: 0, 5: 0, 6: 0, 7: 0, 8: 100}
    plan = analyze_llvm_cov_gaps(source_path, line_hits)

    assert isinstance(plan, LlvmCovFeedbackPlan)
    assert plan.covered_lines == 4
    assert plan.total_executable_lines == 8
    assert len(plan.gaps) >= 1

    gap = plan.gaps[0]
    snippet = gap.guard_snippet
    tokens = plan.dictionary_tokens
    seeds = plan.synthesized_seeds
    assert "GAP2026!" in snippet or "GAP2026!" in tokens or any("GAP2026!" in str(seed) for seed in seeds)

    assert len(plan.llm_prompt_brief) > 20
    dumped = json.dumps(plan.to_dict())
    assert isinstance(dumped, str)
    markdown = plan.to_markdown()
    assert "GAP2026!" in markdown or "parser.c" in markdown


def test_write_llvm_cov_feedback_creates_artifacts(tmp_path: Path) -> None:
    """Writing feedback produces non-empty dictionary and markdown artifacts."""
    source_path = tmp_path / "parser.c"
    source_path.write_text(PARSER_SOURCE)
    line_hits = {1: 100, 2: 100, 3: 100, 4: 0, 5: 0, 6: 0, 7: 0, 8: 100}
    plan = analyze_llvm_cov_gaps(source_path, line_hits)

    out = write_llvm_cov_feedback(plan, tmp_path / "fb_out")

    md_path = tmp_path / "fb_out" / "coverage_feedback.md"
    assert md_path.is_file()
    assert md_path.read_text().strip()

    dict_path = tmp_path / "fb_out" / "feedback.dict"
    assert dict_path.is_file()
    assert dict_path.read_text().strip()

    assert isinstance(out, dict)
