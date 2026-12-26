

from fuzzer_llm.verification.llvm_cov_feedback import (
    analyze_llvm_cov_gaps,
    parse_llvm_cov_branches,
)


def test_branch_coverage_m508():
    export = {"data": [{"files": [{"file": "a.c", "branches": [
        [2, 5, 3, 10, 5, 0, 99, 99, 99],
        [2, 5, 3, 10, 3, 2, 99, 99, 99],
    ]}]}]}
    covered, total, partials = parse_llvm_cov_branches(export)
    assert covered == 3
    assert total == 4
    assert len(partials) == 1
    assert partials[0].is_partial is True
    plan = analyze_llvm_cov_gaps(export)
    assert plan.branch_coverage_pct == 75.0
