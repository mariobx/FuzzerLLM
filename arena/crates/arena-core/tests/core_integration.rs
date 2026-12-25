#![forbid(unsafe_code)]

use arena_core::{
    AggregatorConfig, ArenaManifest, CampaignState, CampaignStore, CrashRecord, CrashSeverity,
    EngineKind, Language, ManifestError, TelemetryAggregator, WorkerState, WorkerTelemetry,
    WsServerMsg, format_hex_preview, format_hex_slice, parse_crash_trace,
};

const VALID_MANIFEST: &str = r#"{
    "schema_version": 1,
    "campaign_name": "integration campaign",
    "run_dir": "runs",
    "source_root": "src",
    "targets": [
        {
            "id": "target_one",
            "name": "Target One",
            "language": "rust",
            "harness_path": "harness.rs",
            "corpus_dir": "corpus",
            "lanes": [
                {
                    "id": "asan",
                    "engine": "cargo_fuzz",
                    "sanitizer": "asan"
                }
            ]
        }
    ]
}
"#;

const TWO_TARGET_MANIFEST: &str = r#"{
    "schema_version": 1,
    "campaign_name": "two target campaign",
    "run_dir": "runs",
    "source_root": "src",
    "targets": [
        {
            "id": "c_target",
            "name": "C Target",
            "language": "c",
            "harness_path": "harness.c",
            "corpus_dir": "corpus_c",
            "lanes": [
                {
                    "id": "asan",
                    "engine": "lib_fuzzer",
                    "sanitizer": "asan"
                },
                {
                    "id": "ubsan",
                    "engine": "lib_fuzzer",
                    "sanitizer": "ubsan"
                }
            ]
        },
        {
            "id": "py_target",
            "name": "Python Target",
            "language": "python",
            "harness_path": "harness.py",
            "corpus_dir": "corpus_py"
        }
    ]
}
"#;

#[test]
fn test_manifest_validation_errors() {
    // Valid manifest passes.
    let manifest = ArenaManifest::parse_json(VALID_MANIFEST).expect("valid manifest should parse");
    assert_eq!(manifest.schema_version, 1);
    assert_eq!(manifest.targets.len(), 1);

    // schema_version: 2
    const BAD_VERSION: &str = r#"{
        "schema_version": 2,
        "campaign_name": "campaign",
        "run_dir": "runs",
        "source_root": "src",
        "targets": [
            {
                "id": "t",
                "name": "T",
                "language": "rust",
                "harness_path": "h.rs",
                "corpus_dir": "c"
            }
        ]
    }"#;
    match ArenaManifest::parse_json(BAD_VERSION) {
        Err(ManifestError::UnsupportedSchemaVersion(2)) => {}
        other => panic!("expected UnsupportedSchemaVersion(2), got {other:?}"),
    }

    // empty targets
    const EMPTY_TARGETS: &str = r#"{
        "schema_version": 1,
        "campaign_name": "campaign",
        "run_dir": "runs",
        "source_root": "src",
        "targets": []
    }"#;
    match ArenaManifest::parse_json(EMPTY_TARGETS) {
        Err(ManifestError::EmptyTargets) => {}
        other => panic!("expected EmptyTargets, got {other:?}"),
    }

    // duplicate target ID
    const DUP_TARGETS: &str = r#"{
        "schema_version": 1,
        "campaign_name": "campaign",
        "run_dir": "runs",
        "source_root": "src",
        "targets": [
            {
                "id": "dup",
                "name": "T1",
                "language": "rust",
                "harness_path": "h1.rs",
                "corpus_dir": "c1"
            },
            {
                "id": "dup",
                "name": "T2",
                "language": "rust",
                "harness_path": "h2.rs",
                "corpus_dir": "c2"
            }
        ]
    }"#;
    match ArenaManifest::parse_json(DUP_TARGETS) {
        Err(ManifestError::DuplicateTargetId(id)) => assert_eq!(id, "dup"),
        other => panic!("expected DuplicateTargetId, got {other:?}"),
    }

    // ../escape target ID
    const ESCAPE_TARGET: &str = r#"{
        "schema_version": 1,
        "campaign_name": "campaign",
        "run_dir": "runs",
        "source_root": "src",
        "targets": [
            {
                "id": "../escape",
                "name": "T",
                "language": "rust",
                "harness_path": "h.rs",
                "corpus_dir": "c"
            }
        ]
    }"#;
    match ArenaManifest::parse_json(ESCAPE_TARGET) {
        Err(ManifestError::InvalidId { kind, id }) => {
            assert_eq!(kind, "target_id");
            assert_eq!(id, "../escape");
        }
        other => panic!("expected InvalidId, got {other:?}"),
    }
}

#[test]
fn test_full_campaign_lifecycle_replay_and_diff() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("campaign.db");

    let manifest = ArenaManifest::parse_json(TWO_TARGET_MANIFEST).expect("parse two-target manifest");
    assert_eq!(manifest.targets.len(), 2);
    assert_eq!(manifest.targets[0].lanes.len(), 2);
    assert_eq!(manifest.targets[0].lanes[0].id, "asan");
    assert_eq!(manifest.targets[0].lanes[1].id, "ubsan");
    let py_lanes = manifest.targets[1].effective_lanes();
    assert_eq!(py_lanes.len(), 1);
    assert_eq!(py_lanes[0].id, "default");
    assert_eq!(py_lanes[0].engine, EngineKind::Atheris);

    let store = CampaignStore::open(&db_path).expect("open store");
    let camp_a = store
        .create_campaign(&manifest, 1_000_000, 3600)
        .expect("create campaign A");

    let mut agg = TelemetryAggregator::new(AggregatorConfig {
        ema_alpha: 0.25,
        plateau_threshold_secs: 60,
        timeout_spike_delta: 5,
        low_stability_threshold: 85.0,
        crash_loop_threshold: 3,
        history_capacity: 1800,
    });

    let mut worker = WorkerTelemetry {
        worker_id: "w1".to_string(),
        host_id: "h1".to_string(),
        target_id: "c_target".to_string(),
        lane_id: "asan".to_string(),
        engine: EngineKind::LibFuzzer,
        language: Language::C,
        state: WorkerState::Running,
        execs_per_sec: 100.0,
        total_execs: 0,
        cov_edges: 10,
        features: 5,
        corpus_count: 10,
        corpus_bytes: 1024,
        rss_mb: 64.0,
        cpu_pct: 50.0,
        stability_pct: 100.0,
        oom_count: 0,
        timeout_count: 0,
        leak_count: 0,
    };

    // Rising phase: 10 -> 420 over 30 ticks (1s each)
    for i in 0..30 {
        worker.cov_edges = 10 + (i as u64 + 1) * 14; // 24, 38, ..., 420
        worker.total_execs += 1000;
        agg.ingest_worker(worker.clone(), 1_000_000 + i as i64 * 1000);
        let (snapshot, workers) = agg.snapshot(1_000_000 + i as i64 * 1000, i as u64 + 1, 3600, CampaignState::Running);
        store
            .append_snapshot(&camp_a, 1_000_000 + i as i64 * 1000, i as u64 + 1, &snapshot, &workers)
            .expect("append snapshot");
    }

    // Plateau phase: hold at 420 for 65 ticks (65s > 60s threshold)
    for i in 0..65 {
        worker.cov_edges = 420;
        worker.total_execs += 1000;
        agg.ingest_worker(worker.clone(), 1_000_000 + (30 + i) as i64 * 1000);
        let (snapshot, workers) = agg.snapshot(1_000_000 + (30 + i) as i64 * 1000, (30 + i) as u64 + 1, 3600, CampaignState::Running);
        store
            .append_snapshot(&camp_a, 1_000_000 + (30 + i) as i64 * 1000, (30 + i) as u64 + 1, &snapshot, &workers)
            .expect("append snapshot");
    }

    // Rising again to 480 to clear plateau
    for i in 0..5 {
        worker.cov_edges = 420 + (i as u64 + 1) * 12; // 432, 444, 456, 468, 480
        worker.total_execs += 1000;
        agg.ingest_worker(worker.clone(), 1_000_000 + (95 + i) as i64 * 1000);
        let (snapshot, workers) = agg.snapshot(1_000_000 + (95 + i) as i64 * 1000, (95 + i) as u64 + 1, 3600, CampaignState::Running);
        store
            .append_snapshot(&camp_a, 1_000_000 + (95 + i) as i64 * 1000, (95 + i) as u64 + 1, &snapshot, &workers)
            .expect("append snapshot");
    }

    // Parse ASan heap-buffer-overflow log
    let asan_log = "ERROR: AddressSanitizer: heap-buffer-overflow on address 0x600000000010 at pc 0x0000004a1b2f bp 0x7ffd12345678 sp 0x7ffd12345670\nREAD of size 4 at 0x600000000010 thread T0\n    #0 0x4a1b2e in read_int /src/parser.c:42:10\n    #1 0x4a1c00 in parse_line /src/parser.c:88:5\n    #2 0x4a1d00 in main /src/main.c:12:3\n";
    let crash = parse_crash_trace(asan_log);
    assert_eq!(crash.severity, CrashSeverity::Critical);
    assert!(crash.is_security_impact);

    let payload = b"BUG!\x00\xff\x7f\x80";
    let hex = format_hex_slice(payload, 0, 16);
    assert_eq!(hex.len(), 1);
    assert_eq!(hex[0].hex_bytes.len(), 8);
    assert_eq!(hex[0].ascii.len(), 8);

    let crash_record = CrashRecord {
        id: "crash-001".to_string(),
        signature: crash.signature.clone(),
        target_id: "c_target".to_string(),
        lane_id: "asan".to_string(),
        host_id: "h1".to_string(),
        severity: crash.severity.as_str().to_string(),
        is_security_impact: crash.is_security_impact,
        error_kind: crash.error_kind.clone(),
        top_frame: crash.top_frame.clone(),
        reproducibility_pct: 100.0,
        false_crash_risk: "low".to_string(),
        artifact_path: "/tmp/artifact".to_string(),
        minimized_path: None,
        culprit_commit: None,
        stack_trace: asan_log.to_string(),
        payload_hex_preview: format_hex_preview(payload, 32),
        first_seen_ms: 1_000_000,
        count: 1,
    };

    let inserted = store.upsert_crash(&camp_a, &crash_record).expect("upsert 1");
    assert!(inserted, "first upsert should insert");

    let inserted2 = store.upsert_crash(&camp_a, &crash_record).expect("upsert 2");
    assert!(!inserted2, "second upsert should dedup");

    let crashes = store.list_crashes(&camp_a).expect("list crashes");
    assert_eq!(crashes.len(), 1);
    assert_eq!(crashes[0].count, 2);

    // Update campaign state to Completed
    store
        .update_campaign_state(&camp_a, CampaignState::Completed, Some(1_000_000 + 100_000))
        .expect("update state");

    // Reopen DB and load replay
    let store2 = CampaignStore::open(&db_path).expect("reopen store");
    let replay = store2.load_replay(&camp_a, None).expect("load replay");
    assert_eq!(replay.header.state, CampaignState::Completed);
    assert!(replay.snapshots.len() >= 60);
    assert_eq!(replay.crashes.len(), 1);
    assert_eq!(replay.crashes[0].count, 2);
    assert_eq!(replay.crashes[0].signature, crash.signature);

    // Create Campaign B with higher peak coverage
    let camp_b = store2
        .create_campaign(&manifest, 2_000_000, 3600)
        .expect("create campaign B");

    let mut agg_b = TelemetryAggregator::new(AggregatorConfig {
        ema_alpha: 0.25,
        plateau_threshold_secs: 60,
        timeout_spike_delta: 5,
        low_stability_threshold: 85.0,
        crash_loop_threshold: 3,
        history_capacity: 1800,
    });

    let worker_b = WorkerTelemetry {
        worker_id: "w1".to_string(),
        host_id: "h1".to_string(),
        target_id: "c_target".to_string(),
        lane_id: "asan".to_string(),
        engine: EngineKind::LibFuzzer,
        language: Language::C,
        state: WorkerState::Running,
        execs_per_sec: 100.0,
        total_execs: 0,
        cov_edges: 620,
        features: 5,
        corpus_count: 10,
        corpus_bytes: 1024,
        rss_mb: 64.0,
        cpu_pct: 50.0,
        stability_pct: 100.0,
        oom_count: 0,
        timeout_count: 0,
        leak_count: 0,
    };

    agg_b.ingest_worker(worker_b.clone(), 2_000_000);
    let (snapshot_b, workers_b) = agg_b.snapshot(2_000_000, 1, 3600, CampaignState::Running);
    store2
        .append_snapshot(&camp_b, 2_000_000, 1, &snapshot_b, &workers_b)
        .expect("append snapshot B");

    let diff = store2.diff_campaigns(&camp_a, &camp_b).expect("diff campaigns");
    assert_eq!(diff.peak_cov_delta, 140);
    assert_eq!(diff.base_peak_cov, 480);
    assert_eq!(diff.compare_peak_cov, 620);
}

#[test]
fn test_aslr_invariant_crash_deduplication() {
    let trace1 = "ERROR: AddressSanitizer: heap-buffer-overflow on address 0x600000000010 at pc 0x0000004a1b2f bp 0x7ffd12345678 sp 0x7ffd12345670\nREAD of size 4 at 0x600000000010 thread T0\n    #0 0x4a1b2e in read_int /src/parser.c:42:10\n    #1 0x4a1c00 in parse_line /src/parser.c:88:5\n    #2 0x4a1d00 in main /src/main.c:12:3\n";
    let trace2 = "ERROR: AddressSanitizer: heap-buffer-overflow on address 0x600000000010 at pc 0x0000004a1b2f bp 0x7fffabcdef00 sp 0x7fffabcdef10\nREAD of size 4 at 0x600000000010 thread T0\n    #0 0x4a1b2e in read_int /src/parser.c:42:10\n    #1 0x4a1c00 in parse_line /src/parser.c:88:5\n    #2 0x4a1d00 in main /src/main.c:12:3\n";

    let crash1 = parse_crash_trace(trace1);
    let crash2 = parse_crash_trace(trace2);

    assert_eq!(crash1.signature.len(), 16);
    assert_eq!(crash2.signature.len(), 16);
    assert_eq!(crash1.signature, crash2.signature, "ASLR-invariant signatures must match");
}

#[test]
fn test_ws_telemetry_batch_json_contract() {
    let msg = WsServerMsg::TelemetryBatch {
        ts_ms: 1_700_000_000_000,
        campaign_state: CampaignState::Running,
        elapsed_secs: 42,
        duration_limit_secs: 3600,
        aggregate: arena_core::AggregateTelemetry {
            execs_per_sec: 1234.5,
            total_execs: 999_999,
            cov_edges: 5000,
            features: 120,
            corpus_count: 300,
            corpus_bytes: 1_048_576,
            unique_crashes: 2,
            stability_pct: 99.1,
            plateau_secs: 0,
            anomalies: vec![],
        },
        workers: vec![WorkerTelemetry {
            worker_id: "w1".into(),
            host_id: "h1".into(),
            target_id: "t1".into(),
            lane_id: "l1".into(),
            engine: EngineKind::AflPp,
            language: Language::Rust,
            state: WorkerState::Running,
            execs_per_sec: 617.25,
            total_execs: 500_000,
            cov_edges: 2500,
            features: 60,
            corpus_count: 150,
            corpus_bytes: 524_288,
            rss_mb: 256.0,
            cpu_pct: 95.0,
            stability_pct: 99.5,
            oom_count: 0,
            timeout_count: 1,
            leak_count: 0,
        }],
    };

    let json = serde_json::to_string(&msg).expect("serialize");
    assert!(json.contains(r#""type":"telemetry_batch""#), "tag must be telemetry_batch: {json}");
    assert!(json.contains(r#""campaign_state":"running""#), "state must be snake_case: {json}");
    assert!(json.contains(r#""execs_per_sec""#), "snake_case field execs_per_sec");
    assert!(json.contains(r#""total_execs""#), "snake_case field total_execs");
    assert!(json.contains(r#""cov_edges""#), "snake_case field cov_edges");
    assert!(json.contains(r#""corpus_count""#), "snake_case field corpus_count");
    assert!(json.contains(r#""stability_pct""#), "snake_case field stability_pct");
    assert!(json.contains(r#""plateau_secs""#), "snake_case field plateau_secs");
    assert!(json.contains(r#""worker_id""#), "snake_case field worker_id");
    assert!(json.contains(r#""host_id""#), "snake_case field host_id");
    assert!(json.contains(r#""target_id""#), "snake_case field target_id");
    assert!(json.contains(r#""lane_id""#), "snake_case field lane_id");
    assert!(json.contains(r#""rss_mb""#), "snake_case field rss_mb");
    assert!(json.contains(r#""cpu_pct""#), "snake_case field cpu_pct");
    assert!(json.contains(r#""oom_count""#), "snake_case field oom_count");
    assert!(json.contains(r#""timeout_count""#), "snake_case field timeout_count");
    assert!(json.contains(r#""leak_count""#), "snake_case field leak_count");

    let back: WsServerMsg = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(msg, back);
}

#[test]
fn test_hex_slicer_bounds() {
    // Empty slice
    let empty: &[u8] = &[];
    let hex_empty = format_hex_slice(empty, 0, 16);
    assert!(hex_empty.is_empty());

    // Offset past EOF
    let data = [0u8; 4];
    let hex_past = format_hex_slice(&data, 100, 16);
    assert!(hex_past.is_empty());

    // 35-byte slice
    let mut buf = [0u8; 35];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(7).wrapping_add(1);
    }
    let hex_35 = format_hex_slice(&buf, 0, 35);
    // 35 bytes = 2 full rows of 16 (32 bytes) + 3 bytes in row 3
    assert_eq!(hex_35.len(), 3, "expected 3 rows for 35 bytes");
    assert_eq!(hex_35[0].hex_bytes.len(), 16);
    assert_eq!(hex_35[1].hex_bytes.len(), 16);
    assert_eq!(hex_35[2].hex_bytes.len(), 3);
    assert_eq!(hex_35[0].ascii.len(), 16);
    assert_eq!(hex_35[2].ascii.len(), 3);

    // format_hex_preview with small slice
    let preview = format_hex_preview(&data, 32);
    assert!(!preview.is_empty());
}
