#![forbid(unsafe_code)]
//! SOTA pipeline end-to-end integration tests.
//!
//! Chains the exported public APIs of `arena_runner` across the
//! mutation -> scoring -> minimization -> triage -> stopping -> profiling
//! -> ROI pipeline.

use arena_runner::{
    compute_rare_branch_mask, distill_corpus_cmin, estimate_campaign_roi, evaluate_stopping_rule,
    minimize_preserving_header, mutate_call_sequence, profile_throughput,
    score_crash_exploitability, score_entropic_energy, validate_handle_def_use, BottleneckKind,
    BranchSeedObs, CallArg, CallSeqConfig, CallStep, CampaignRoiInput, CminSeed, CminTieBreak,
    CrashTriageInput, EntropicConfig, ExploitabilityTier, HeaderDdminConfig, LaneProfileSample,
    RareBranchMaskConfig, SanitizerKind, SeedEdgeProfile, StoppingDecision, StoppingInput,
};

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[test]
fn test_mutation_mask_entropic_cmin_chain() {
    // --- Stage 1: rare-branch mask freezes the shared magic header ---
    let mask_cfg = RareBranchMaskConfig::default();
    let branch_obs = vec![
        BranchSeedObs {
            seed_id: "seed-0".to_string(),
            branch_hits: vec![(10, 1), (20, 1)],
            payload_hex: hex(&[0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02]),
        },
        BranchSeedObs {
            seed_id: "seed-1".to_string(),
            branch_hits: vec![(10, 1)],
            payload_hex: hex(&[0xDE, 0xAD, 0xBE, 0xEF, 0x03, 0x04]),
        },
    ];
    let mask_report = compute_rare_branch_mask(&branch_obs, &mask_cfg);
    assert_eq!(mask_report.rare_branch_ids, vec![10, 20]);
    assert_eq!(
        mask_report.frozen_offsets,
        vec![0, 1, 2, 3],
        "magic header bytes must be frozen"
    );
    assert_eq!(mask_report.mutable_offsets, vec![4, 5]);
    assert_eq!(mask_report.mutation_mask_hex, "00000000ffff");

    // --- Stage 2: mutate call sequence deterministically + def-use validity ---
    let seq_cfg = CallSeqConfig {
        seed: 42,
        max_steps: 4,
        ops: vec![arena_runner::SeqMutationOp::MutateArg],
        ..CallSeqConfig::default()
    };
    let base_seq = vec![
        CallStep {
            op_name: "open".to_string(),
            args: vec![CallArg {
                kind: "bytes".to_string(),
                value_hex: "deadbeef".to_string(),
            }],
            produces_handle: Some("h1".to_string()),
            consumes_handle: None,
        },
        CallStep {
            op_name: "write".to_string(),
            args: vec![CallArg {
                kind: "bytes".to_string(),
                value_hex: "cafebabe".to_string(),
            }],
            produces_handle: None,
            consumes_handle: Some("h1".to_string()),
        },
    ];
    let mut_a = mutate_call_sequence(&base_seq, &[], &seq_cfg).expect("mutation a");
    let mut_b = mutate_call_sequence(&base_seq, &[], &seq_cfg).expect("mutation b");
    assert_eq!(mut_a, mut_b, "call-seq mutation must be deterministic");
    assert!(
        mut_a.handle_def_use_valid,
        "mutated call sequence must preserve handle def-use validity"
    );
    assert!(validate_handle_def_use(&mut_a.mutated));

    // --- Stage 3: entropic energy ranks the rare-edge + sanitizer-hit seed #1 ---
    let entropic_cfg = EntropicConfig {
        global_edge_counts: vec![(1, 10_000), (2, 10_000), (999, 2)],
        ..EntropicConfig::default()
    };
    let rare_seed_profile = SeedEdgeProfile {
        seed_id: "rare".to_string(),
        hit_edge_ids: vec![999],
        exec_time_us: 250,
        sanitizer_hits: 3,
        depth: 2,
    };
    let common_seed_profile = SeedEdgeProfile {
        seed_id: "common".to_string(),
        hit_edge_ids: vec![1],
        exec_time_us: 250,
        sanitizer_hits: 0,
        depth: 2,
    };
    let energy = score_entropic_energy(
        &[common_seed_profile, rare_seed_profile],
        &entropic_cfg,
    )
    .expect("entropic score");
    assert_eq!(energy.total_seeds, 2);
    assert_eq!(energy.top_seed_id.as_deref(), Some("rare"));
    assert_eq!(energy.scores[0].seed_id, "rare");
    assert_eq!(energy.scores[0].rank, 1);

    // --- Stage 4: corpus cmin preserves the full edge universe ---
    let cmin_seeds = vec![
        CminSeed {
            seed_id: "common".to_string(),
            size_bytes: 100,
            exec_us: 10,
            edges: vec![1, 2, 3, 4],
        },
        CminSeed {
            seed_id: "rare".to_string(),
            size_bytes: 100,
            exec_us: 10,
            edges: vec![1, 2, 3, 999],
        },
    ];
    let cmin = distill_corpus_cmin(&cmin_seeds, CminTieBreak::Size);
    assert_eq!(cmin.total_unique_edges, 5);
    assert_eq!(cmin.preserved_edges, cmin.total_unique_edges);
    let mut kept_edges: Vec<u32> = cmin_seeds
        .iter()
        .filter(|s| cmin.kept_seed_ids.contains(&s.seed_id))
        .flat_map(|s| s.edges.clone())
        .collect();
    kept_edges.sort_unstable();
    kept_edges.dedup();
    let mut all_edges: Vec<u32> = cmin_seeds.iter().flat_map(|s| s.edges.clone()).collect();
    all_edges.sort_unstable();
    all_edges.dedup();
    assert_eq!(kept_edges, all_edges, "minimal cover must retain full coverage");
}

#[test]
fn test_exploit_triage_header_ddmin_and_stopping_rule() {
    // --- header-preserving ddmin ---
    let mut payload = Vec::from(*b"\x89PNG");
    payload.extend_from_slice(&[0xAB; 256]);
    let ddmin_cfg = HeaderDdminConfig {
        preserve_prefix_len: 4,
        ..HeaderDdminConfig::default()
    };
    let (minimized, ddmin_report) =
        minimize_preserving_header(&payload, &ddmin_cfg, |candidate| {
            candidate.starts_with(b"\x89PNG")
        });
    assert!(minimized.starts_with(b"\x89PNG"));
    assert!(ddmin_report.minimized_len < ddmin_report.original_len);
    assert_eq!(&minimized[..4], b"\x89PNG");

    // --- crash exploitability: UAF write -> Exploitable, CWE-416, SLA 24h ---
    let triage_input = CrashTriageInput {
        crash_id: "fuzz-1".to_string(),
        sanitizer: SanitizerKind::Asan,
        error_kind: "heap-use-after-free".to_string(),
        is_write: true,
        fault_address: Some(0xdead_beef),
        stack_frames: vec!["free".to_string(), "write".to_string()],
    };
    let triage = score_crash_exploitability(&triage_input);
    assert_eq!(triage.tier, ExploitabilityTier::Exploitable);
    assert_eq!(triage.cwe_id, "CWE-416");
    assert_eq!(triage.patch_sla_hours, 24);
    assert!(triage.security_flag);

    // --- stopping rule: active campaign continues ---
    let active_input = StoppingInput {
        observed_edges: 12_000,
        total_execs: 500_000,
        elapsed_secs: 600,
        budget_secs: 7_200,
        recent_edges_gained: 250,
        recent_window_secs: 300,
        plateau_secs: 0,
        singletons_f1: 4_000,
        unique_crashes: 3,
    };
    let active_report = evaluate_stopping_rule(&active_input);
    assert_eq!(active_report.decision, StoppingDecision::Continue);
    assert!(active_report.marginal_edges_per_min > 1.0);

    // --- stopping rule: budget exceeded stops ---
    let mut saturated_input = active_input;
    saturated_input.elapsed_secs = 7_200;
    let saturated_report = evaluate_stopping_rule(&saturated_input);
    assert_eq!(saturated_report.decision, StoppingDecision::StopCampaign);
    assert!((saturated_report.budget_used_pct - 100.0).abs() < 1e-9);
}

#[test]
fn test_throughput_profiler_and_campaign_roi_determinism() {
    // --- throughput profiler: sanitizer overhead bottleneck ---
    let samples = vec![
        LaneProfileSample {
            lane_id: "plain-a".to_string(),
            engine: "libfuzzer".to_string(),
            sanitizer: String::new(),
            execs_per_sec: 1000.0,
            cpu_pct: 80.0,
            rss_mb: 100.0,
        },
        LaneProfileSample {
            lane_id: "asan-a".to_string(),
            engine: "libfuzzer".to_string(),
            sanitizer: "asan".to_string(),
            execs_per_sec: 400.0,
            cpu_pct: 70.0,
            rss_mb: 300.0,
        },
        LaneProfileSample {
            lane_id: "asan-b".to_string(),
            engine: "libfuzzer".to_string(),
            sanitizer: "ubsan".to_string(),
            execs_per_sec: 300.0,
            cpu_pct: 70.0,
            rss_mb: 280.0,
        },
    ];
    let report = profile_throughput(&samples);
    assert_eq!(report.lane_count, 3);
    assert_eq!(report.bottleneck, BottleneckKind::SanitizerOverhead);
    assert!(report.sanitizer_overhead_ratio >= 2.0);
    assert!((report.aggregate_execs_per_sec - 1700.0).abs() < 1e-9);
    assert_eq!(report.lanes[0].lane_id, "plain-a");

    // --- campaign ROI determinism ---
    let roi_input = CampaignRoiInput {
        cores_used: 32,
        elapsed_secs: 7_200,
        total_execs: 2_000_000_000,
        cov_edges: 250_000,
        unique_crashes: 12,
        usd_per_core_hour: 0.045,
    };
    let roi_a = estimate_campaign_roi(&roi_input);
    let roi_b = estimate_campaign_roi(&roi_input);
    assert_eq!(roi_a, roi_b, "ROI report must be deterministic");
    assert!(roi_a.estimated_cost_usd > 0.0);
    assert!(roi_a.edges_per_core_hour > 0.0);
    assert!(roi_a.execs_per_core_sec > 0.0);
    assert!(
        roi_a.cost_per_unique_crash_usd.is_some(),
        "unique crashes present must yield a cost per crash"
    );
}