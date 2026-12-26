"""Typer CLI entrypoint for FuzzerLLM."""

import typer

from fuzzer_llm.cli.arena_bridge import arena_bridge_command
from fuzzer_llm.cli.arena_cmd import arena_command
from fuzzer_llm.cli.audit_cmd import audit_command
from fuzzer_llm.cli.bench_cmd import bench_command
from fuzzer_llm.cli.boost_cmd import boost_command
from fuzzer_llm.cli.build_cmd import build_command
from fuzzer_llm.cli.cifuzz_cmd import cifuzz_command
from fuzzer_llm.cli.compare_cmd import compare_command
from fuzzer_llm.cli.corpus_cmd import corpus_health_command
from fuzzer_llm.cli.cov_feedback_cmd import cov_feedback_command
from fuzzer_llm.cli.diff_cmd import diff_command
from fuzzer_llm.cli.diff_oracle_cmd import diff_oracle_command
from fuzzer_llm.cli.doctor_cmd import doctor_command
from fuzzer_llm.cli.evolve_cmd import register_evolve_cmd
from fuzzer_llm.cli.fuzz_cmd import fuzz_command
from fuzzer_llm.cli.intel_cmd import (
    bug_transfer_command,
    ci_gate_command,
    cluster_crashes_command,
    grammar_seeds_command,
    introspect_command,
)
from fuzzer_llm.cli.lint_cmd import lint_oss_fuzz_command
from fuzzer_llm.cli.monitor_cmd import monitor_command
from fuzzer_llm.cli.ops_extra_cmd import (
    bandit_plan_command,
    bisect_crash_command,
    cov_velocity_command,
    merge_cov_command,
    pr_surface_command,
    profile_corpus_command,
)
from fuzzer_llm.cli.oracle_cmd import oracle_command
from fuzzer_llm.cli.oss_fuzz_cmd import oss_fuzz_export_command
from fuzzer_llm.cli.patch_cmd import patch_command
from fuzzer_llm.cli.pr_fuzz_cmd import pr_fuzz_command
from fuzzer_llm.cli.pr_prep_cmd import audit_bundle_command, set_oss_fuzz_contact_command
from fuzzer_llm.cli.rank_cmd import rank_command
from fuzzer_llm.cli.rust_audit_cmd import rust_audit_command
from fuzzer_llm.cli.security_ops_cmd import (
    audit_report_command,
    diff_sarif_command,
    optimize_dict_command,
    triage_exploit_command,
)
from fuzzer_llm.cli.stateful_cmd import stateful_command
from fuzzer_llm.cli.studio_cmd import studio_command
from fuzzer_llm.cli.toolkit_cmd import (
    campaign_health_command,
    compare_db_command,
    grade_harness_command,
    minimize_corpus_command,
    readiness_command,
    seed_bank_command,
    synth_regression_command,
)
from fuzzer_llm.cli.triage_cmd import triage_command
from fuzzer_llm.cli.verify_cmd import register_verify_cmd
from fuzzer_llm.cli.view_cmd import view_command
from fuzzer_llm.cli.wave20_cmd import (
    campaign_trends_command,
    protocol_seeds_command,
    root_cause_command,
)
from fuzzer_llm.cli.wave20_extra_cmd import (
    control_plan_command,
    import_ossfuzz_command,
    rank_seeds_command,
    sanitizer_matrix_command,
)
from fuzzer_llm.cli.wave21_cmd import (
    budget_command,
    crash_kb_command,
    custom_mutator_command,
    mine_contracts_command,
    replay_matrix_command,
)
from fuzzer_llm.cli.wave21_extra_cmd import (
    ab_bench_command,
    diff_lcov_command,
    mutate_corpus_command,
    score_roi_command,
)
from fuzzer_llm.cli.wave22_cmd import (
    enrich_sarif_command,
    pack_corpus_command,
    security_bundle_command,
    sla_gate_command,
    unpack_corpus_command,
)
from fuzzer_llm.cli.wave23_cmd import (
    harness_template_command,
    mine_dict_command,
    normalize_stack_command,
)
from fuzzer_llm.cli.wave24_cmd import (
    ablation_bench_command,
    aflpp_plan_command,
)
from fuzzer_llm.cli.wave24_extra_cmd import (
    branch_seeds_command,
    operator_bandit_command,
    oss_fuzz_pack_command,
    sarif_pr_comment_command,
)
from fuzzer_llm.cli.wave25_cmd import (
    campaign_report_command,
    cmin_set_cover_command,
    concolic_solve_command,
    coverage_ceiling_command,
    seed_lineage_command,
    stat_compare_command,
    verify_c_patch_command,
)
from fuzzer_llm.cli.wave_aa_cmd import register_wave_aa_cmds
from fuzzer_llm.cli.wave_ab_cmd import register_wave_ab_cmds
from fuzzer_llm.cli.wave_ac_cmd import register_wave_ac_cmds
from fuzzer_llm.cli.wave_ad_cmd import register_wave_ad_cmds
from fuzzer_llm.cli.wave_af_cmd import register_wave_af_cmds
from fuzzer_llm.cli.wave_ag_cmd import register_wave_ag_cmds
from fuzzer_llm.cli.wave_i_cmd import register_wave_i_cmds
from fuzzer_llm.cli.wave_j_cmd import register_wave_j_cmds
from fuzzer_llm.cli.wave_l_cmd import register_wave_l_cmds
from fuzzer_llm.cli.wave_m_cmd import register_wave_m_cmds
from fuzzer_llm.cli.wave_n_cmd import register_wave_n_cmds
from fuzzer_llm.cli.wave_o_cmd import register_wave_o_cmds
from fuzzer_llm.cli.wave_p_cmd import register_wave_p_cmds
from fuzzer_llm.cli.wave_q_cmd import register_wave_q_cmds
from fuzzer_llm.cli.wave_r_cmd import register_wave_r_cmds
from fuzzer_llm.cli.wave_s_cmd import register_wave_s_cmds
from fuzzer_llm.cli.wave_t_cmd import register_wave_t_cmds
from fuzzer_llm.cli.wave_u_cmd import register_wave_u_cmds
from fuzzer_llm.cli.wave_v_cmd import register_wave_v_cmds
from fuzzer_llm.cli.wave_w_cmd import register_wave_w_cmds
from fuzzer_llm.cli.wave_x_cmd import register_wave_x_cmds
from fuzzer_llm.cli.wave_y_cmd import register_wave_y_cmds
from fuzzer_llm.cli.wave_z_cmd import register_wave_z_cmds
from fuzzer_llm.cli.workflow_cmd import (
    build_recipes_command,
    compile_check_command,
    metamorphic_command,
    plan_fleet_command,
    super_corpus_command,
)

app = typer.Typer(
    name="fuzzerllm",
    help="DSPy-powered, multi-language, static-verified fuzzing harness generator.",
)

app.command("fuzz")(fuzz_command)
app.command("rank")(rank_command)
app.command("view")(view_command)
app.command("doctor")(doctor_command)
app.command("audit")(audit_command)
app.command("diff")(diff_command)
app.command("compare")(compare_command)
app.command("corpus-health")(corpus_health_command)
app.command("triage")(triage_command)
app.command("oss-fuzz-export")(oss_fuzz_export_command)
app.command("lint-oss-fuzz-v1")(lint_oss_fuzz_command)
app.command("audit-bundles")(audit_bundle_command)
app.command("set-contact")(set_oss_fuzz_contact_command)
app.command("build")(build_command)
app.command("patch")(patch_command)
app.command("oracle")(oracle_command)
app.command("pr-fuzz")(pr_fuzz_command)
app.command("arena")(arena_command)
app.command("studio")(studio_command)
app.command("arena-bridge")(arena_bridge_command)
app.command("bench")(bench_command)
app.command("boost")(boost_command)
app.command("cifuzz")(cifuzz_command)
app.command("rust-audit")(rust_audit_command)
app.command("stateful")(stateful_command)
app.command("introspect")(introspect_command)
app.command("bug-transfer")(bug_transfer_command)
app.command("grammar-seeds")(grammar_seeds_command)
app.command("cluster-crashes")(cluster_crashes_command)
app.command("ci-gate")(ci_gate_command)
app.command("monitor")(monitor_command)
app.command("diff-oracle")(diff_oracle_command)
app.command("cov-feedback")(cov_feedback_command)
app.command("grade-harness-v1")(grade_harness_command)
app.command("seed-bank")(seed_bank_command)
app.command("campaign-health")(campaign_health_command)
app.command("minimize-corpus")(minimize_corpus_command)
app.command("readiness")(readiness_command)
app.command("synth-regression")(synth_regression_command)
app.command("compare-db")(compare_db_command)
app.command("build-recipes")(build_recipes_command)
app.command("super-corpus")(super_corpus_command)
app.command("compile-check")(compile_check_command)
app.command("metamorphic")(metamorphic_command)
app.command("plan-fleet")(plan_fleet_command)
app.command("profile-corpus")(profile_corpus_command)
app.command("pr-surface")(pr_surface_command)
app.command("bandit-plan")(bandit_plan_command)
app.command("bisect-crash")(bisect_crash_command)
app.command("cov-velocity")(cov_velocity_command)
app.command("merge-cov")(merge_cov_command)
app.command("audit-report")(audit_report_command)
app.command("optimize-dict")(optimize_dict_command)
app.command("triage-exploit")(triage_exploit_command)
app.command("diff-sarif")(diff_sarif_command)
app.command("protocol-seeds")(protocol_seeds_command)
app.command("root-cause")(root_cause_command)
app.command("campaign-trends")(campaign_trends_command)
app.command("rank-seeds")(rank_seeds_command)
app.command("sanitizer-matrix")(sanitizer_matrix_command)
app.command("import-ossfuzz")(import_ossfuzz_command)
app.command("control-plan")(control_plan_command)
app.command("mine-contracts")(mine_contracts_command)
app.command("custom-mutator")(custom_mutator_command)
app.command("crash-kb")(crash_kb_command)
app.command("budget")(budget_command)
app.command("replay-matrix")(replay_matrix_command)
app.command("score-roi")(score_roi_command)
app.command("diff-lcov")(diff_lcov_command)
app.command("mutate-corpus")(mutate_corpus_command)
app.command("ab-bench")(ab_bench_command)
app.command("sla-gate")(sla_gate_command)
app.command("enrich-sarif")(enrich_sarif_command)
app.command("security-bundle")(security_bundle_command)
app.command("pack-corpus")(pack_corpus_command)
app.command("unpack-corpus")(unpack_corpus_command)
app.command("mine-dict")(mine_dict_command)
app.command("normalize-stack")(normalize_stack_command)
app.command("harness-template")(harness_template_command)
app.command("aflpp-plan")(aflpp_plan_command)
app.command("ablation-bench")(ablation_bench_command)
app.command("oss-fuzz-pack")(oss_fuzz_pack_command)
app.command("branch-seeds")(branch_seeds_command)
app.command("operator-bandit")(operator_bandit_command)
app.command("sarif-pr-comment")(sarif_pr_comment_command)
app.command("cmin-set-cover")(cmin_set_cover_command)
app.command("concolic-solve")(concolic_solve_command)
app.command("verify-c-patch")(verify_c_patch_command)
app.command("seed-lineage")(seed_lineage_command)
app.command("stat-compare")(stat_compare_command)
app.command("coverage-ceiling")(coverage_ceiling_command)
app.command("campaign-report")(campaign_report_command)
register_verify_cmd(app)
register_evolve_cmd(app)
register_wave_i_cmds(app)
register_wave_j_cmds(app)
register_wave_l_cmds(app)
register_wave_m_cmds(app)
register_wave_n_cmds(app)
register_wave_o_cmds(app)
register_wave_p_cmds(app)
register_wave_q_cmds(app)
register_wave_r_cmds(app)
register_wave_s_cmds(app)
register_wave_t_cmds(app)
register_wave_u_cmds(app)
register_wave_v_cmds(app)
register_wave_w_cmds(app)
register_wave_x_cmds(app)
register_wave_y_cmds(app)
register_wave_z_cmds(app)
register_wave_aa_cmds(app)
register_wave_ab_cmds(app)
register_wave_ac_cmds(app)
register_wave_ad_cmds(app)
register_wave_af_cmds(app)
register_wave_ag_cmds(app)


def main() -> None:
    app()


if __name__ == "__main__":
    main()