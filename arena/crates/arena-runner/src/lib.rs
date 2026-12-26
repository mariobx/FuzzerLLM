//! FuzzerLLM Arena zero-network bwrap runner & multi-language fuzz engines.
#![forbid(unsafe_code)]

pub const RUNNER_VERSION: &str = env!("CARGO_PKG_VERSION");

pub mod core_scheduler;

pub mod hybrid_crossover;
pub mod repro_manifest;

pub mod bitmap_novelty;

pub mod mutation_recipe;

pub mod stopping_rule;

pub mod branch_solver_hints;

pub mod bridge;
pub mod bandit_allocator;
pub mod cmplog_i2s;
pub mod corpus;
pub mod corpus_distill;
pub mod corpus_diversity;
pub mod campaign_roi;
pub mod corpus_entropy;
pub mod corpus_cmin;
pub mod frame_mutator;
pub mod campaign_scorecard;
pub mod dict_mutator;
pub mod anomaly_detector;
pub mod dict_auto_miner;
pub mod delta_min;
pub mod diff_oracle;
pub mod coverage_feedback;
pub mod crash_priority;
pub mod engine_metrics;
pub mod ensemble_selector;
pub mod slo_watchdog;
pub mod seed_genealogy;
pub mod stack_dedup;
pub mod coverage;
pub mod grammar_splicer;
pub mod colorization;
pub mod engines;
pub mod ensemble;
pub mod gossip;
pub mod havoc_budget;
pub mod mopt_scheduler;
pub mod directed_schedule;
pub mod mopt_telemetry;
pub mod power_schedule;
pub mod python_coverage;
pub mod crash_caps;
pub mod queue_manager;
pub mod rss_leak;
pub mod sandbox;
pub mod scheduler;
pub mod studio_runner;
pub mod war_room;
pub mod crash_exploitability;
pub mod rare_branch_mask;
pub mod compcov_progress;
pub mod seed_pruner;
pub mod target_prioritizer;

pub use bridge::*;
pub use bandit_allocator::*;
pub use cmplog_i2s::*;
pub use corpus::*;
#[allow(ambiguous_glob_reexports)]
pub use corpus_distill::*;
pub use corpus_entropy::{analyze_corpus_bloat, CorpusBloatReport, SeedEfficiency};
pub use campaign_scorecard::*;
pub use dict_mutator::*;
pub use delta_min::*;
pub use diff_oracle::*;
pub use coverage_feedback::*;
pub use crash_priority::*;
pub use engine_metrics::*;
pub use ensemble_selector::*;
pub use slo_watchdog::*;
pub use seed_genealogy::*;
pub use stack_dedup::*;
pub use coverage::*;
#[allow(ambiguous_glob_reexports)]
pub use grammar_splicer::*;
#[allow(ambiguous_glob_reexports)]
pub use colorization::*;
pub use engines::*;
pub use ensemble::*;
pub use gossip::GossipRegistry;
pub use havoc_budget::*;
pub use mopt_scheduler::*;
#[allow(unused_imports)]
pub use directed_schedule::*;
#[allow(unused_imports)]
pub use mopt_telemetry::*;
pub use power_schedule::*;
pub use python_coverage::*;
pub use crash_caps::*;
pub use queue_manager::*;
pub use rss_leak::*;
pub use sandbox::*;
pub use scheduler::*;
pub use studio_runner::*;
pub use war_room::*;
pub use corpus_cmin::{distill_corpus_cmin, CminReport, CminSeed, CminTieBreak};
pub use frame_mutator::{detect_frame_format, mutate_frame, FrameFormat, FrameMutationConfig, FrameMutationPreview};
pub use dict_auto_miner::{format_afl_dict_bytes, mine_dictionary_tokens, DictMineReport, MinedDictEntry};
pub use anomaly_detector::{detect_telemetry_anomalies, AnomalyAlert, AnomalyReport, TelemetryTick};
pub use branch_solver_hints::{solve_branch_hints, BranchOp, BranchPatchHint, BranchPredicate};
pub use core_scheduler::{allocate_cores, CoreAllocation, TargetSchedInput};
pub use mutation_recipe::{apply_mutation_recipe, hash_recipe, MutationRecipe, RecipeApplyReport, RecipeOp};
pub use stopping_rule::{evaluate_stopping_rule, StoppingDecision, StoppingInput, StoppingReport};
pub mod ci_policy_gate;
pub use hybrid_crossover::{taint_aware_crossover, HybridCrossoverConfig, HybridCrossoverReport};
pub use ci_policy_gate::{evaluate_ci_policy, CiCampaignMetrics, CiGateReport, CiPolicyConfig, GateCheckResult, GateVerdict};
pub use bitmap_novelty::{score_ensemble_novelty, EnsembleNoveltyReport, LaneBitmapInput, LaneNoveltyEntry, PairwiseOverlap};
pub use repro_manifest::{build_repro_manifest, fnv1a_64_hex, validate_safe_rel_path, ReproManifest, ReproManifestRequest};
pub use corpus_diversity::{decode_seed_hex_capped, evaluate_corpus_diversity, CorpusDiversityReport, DiversitySeedInput};
pub use campaign_roi::{estimate_campaign_roi, CampaignRoiInput, CampaignRoiReport};
pub mod throughput_profiler;
pub mod header_preserving_ddmin;
pub mod call_seq_mutator;
pub mod entropic_energy;
pub use throughput_profiler::{profile_throughput, BottleneckKind, LaneLatencyStat, LaneProfileSample, ThroughputProfileReport};
pub use header_preserving_ddmin::{minimize_preserving_header, HeaderDdminConfig, HeaderDdminReport};
pub use call_seq_mutator::{mutate_call_sequence, validate_handle_def_use, CallArg, CallSeqConfig, CallSeqMutateReport, CallStep, SeqMutationOp};
pub use entropic_energy::{score_entropic_energy, EntropicConfig, EntropicEnergyReport, SeedEdgeProfile, SeedEnergyScore};
pub use crash_exploitability::{score_crash_exploitability, CrashTriageInput, CrashTriageReport, ExploitabilityTier, SanitizerKind};
pub use rare_branch_mask::{compute_rare_branch_mask, BranchSeedObs, RareBranchMaskConfig, RareBranchMaskReport};
pub use compcov_progress::{score_compcov_progress, CompCovKind, CompCovObservation, CompCovProgressReport, CompCovSeedScore};
pub use seed_pruner::{compute_prune_plan, PrunePlanReport, SeedCoverageRecord, SeedPruneDecision};
pub use target_prioritizer::{reprioritize_targets, PrioritizedTarget, TargetLiveSignal, TargetReprioritizeReport, MAX_REPRIORITIZE_TARGETS};
