import json

import pytest

from fuzzer_llm.benchmarks.seed_ablation_bench import (
    run_checksum_ablation_bench,
)


def test_ablation_refuses_without_danger_flag() -> None:
    with pytest.raises(PermissionError):
        run_checksum_ablation_bench(dangerously_execute_created_code=False)


def test_live_bwrap_custom_mutator_arm_smashes_checksum_target() -> None:
    rep = run_checksum_ablation_bench(
        max_runs=15_000,
        timeout_secs=20.0,
        dangerously_execute_created_code=True,
    )

    assert len(rep.arms) == 3
    assert all(arm.error is None for arm in rep.arms)
    assert all(arm.total_execs > 0 for arm in rep.arms)

    custom_mutator = next(
        arm for arm in rep.arms if arm.arm_name == "custom_mutator"
    )
    assert custom_mutator.crashed is True
    assert custom_mutator.execs_to_crash is not None
    assert custom_mutator.execs_to_crash > 0
    assert custom_mutator.peak_cov > 0

    assert rep.winner == "custom_mutator"

    json.dumps(rep.to_dict())
    assert "custom_mutator" in rep.to_markdown()
