import json

from fuzzer_llm.verification.aflpp_ensemble_planner import plan_aflpp_ensemble


def test_single_core_plan():
    """Verify that a single core plan produces exactly one main worker."""
    plan = plan_aflpp_ensemble("demo", total_cores=1)
    assert len(plan.workers) == 1
    worker = plan.workers[0]
    assert worker.is_main is True
    assert worker.role == "main"
    assert "-M" in worker.cli_flags
    assert "main" in worker.cli_flags


def test_eight_core_heterogeneous_ensemble():
    """Verify complex heterogeneous ensemble with specialized roles and serialization."""
    target = "parser"
    plan = plan_aflpp_ensemble(
        target,
        total_cores=8,
        cmplog_binary_path="/bin/cmplog",
        asan_binary_path="/bin/asan",
        ubsan_binary_path="/bin/ubsan",
    )

    assert len(plan.workers) == 8

    # Check main worker
    main_worker = next((w for w in plan.workers if w.is_main), None)
    assert main_worker is not None
    assert "-M" in main_worker.cli_flags

    # Check secondary workers
    secondary_workers = [w for w in plan.workers if not w.is_main]
    assert len(secondary_workers) == 7
    for w in secondary_workers:
        assert "-S" in w.cli_flags

    # Check specialized roles
    roles = {w.role for w in plan.workers}
    assert "cmplog" in roles
    assert "asan" in roles
    assert "ubsan" in roles
    assert "mopt" in roles

    # Check flags for specific roles
    cmplog_w = next(w for w in plan.workers if w.role == "cmplog")
    assert "-c" in cmplog_w.cli_flags

    mopt_w = next(w for w in plan.workers if w.role == "mopt")
    assert "-L" in mopt_w.cli_flags

    # Check distinct instance IDs
    ids = [w.instance_id for w in plan.workers]
    assert len(set(ids)) == 8

    # Test JSON serialization
    plan_dict = plan.to_dict()
    assert json.dumps(plan_dict)

    # Test Markdown
    md = plan.to_markdown()
    assert target in md
    for i in ids:
        assert i in md

    # Test Shell Script
    shell = plan.to_shell_script()
    # The script contains the target name and environment variables
    assert target in shell
    # Ensure paths are quoted (shlex)
    assert '"parser"' in shell or "'parser'" in shell


def test_invalid_cores_clamps_safely():
    """
    Verify that the planner clamps cores to the valid range [1, 128].
    """
    # Test zero
    plan_zero = plan_aflpp_ensemble("zero", total_cores=0)
    assert plan_zero.total_cores == 1
    assert len(plan_zero.workers) == 1

    # Test negative
    plan_neg = plan_aflpp_ensemble("neg", total_cores=-5)
    assert plan_neg.total_cores == 1

    # Test too high
    plan_high = plan_aflpp_ensemble("high", total_cores=1000)
    assert plan_high.total_cores == 128
