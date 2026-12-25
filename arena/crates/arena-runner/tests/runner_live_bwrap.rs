use tokio::sync::mpsc;

use arena_core::crash::parse_crash_trace;
use arena_core::manifest::{ArenaManifest, EngineKind, Language, LaneSpec, TargetSpec};
use arena_core::protocol::ControlCommand;
use arena_runner::engines::adapter_for;
use arena_runner::sandbox::{check_bwrap_available, find_binary, SandboxLimits};
use arena_runner::scheduler::{PoolConfig, RunnerOutputEvent, WorkerPool};

fn expected_engine_for(lang: Language) -> EngineKind {
    match lang {
        Language::C | Language::Cpp => EngineKind::LibFuzzer,
        Language::Python => EngineKind::Atheris,
        Language::Go => EngineKind::GoFuzz,
        Language::Rust => EngineKind::CargoFuzz,
        Language::Js | Language::Ts => EngineKind::JazzerJs,
        Language::Kotlin => EngineKind::KotlinJazzer,
        Language::Swift => EngineKind::SwiftLibFuzzer,
    }
}

#[test]
fn test_all_9_language_adapters_factory() {
    let languages = [
        Language::C,
        Language::Cpp,
        Language::Python,
        Language::Go,
        Language::Rust,
        Language::Js,
        Language::Ts,
        Language::Kotlin,
        Language::Swift,
    ];

    for lang in languages {
        let engine = expected_engine_for(lang);
        let adapter = adapter_for(lang, engine);
        assert_eq!(
            adapter.engine_kind(),
            engine,
            "adapter for {:?} should report engine {:?}",
            lang,
            engine
        );
    }

    let afl_adapter = adapter_for(Language::C, EngineKind::AflPp);
    assert_eq!(
        afl_adapter.engine_kind(),
        EngineKind::AflPp,
        "adapter_for(C, AflPp) should report AflPp"
    );
}

#[tokio::test]
async fn test_live_bwrap_c_libfuzzer_finds_planted_bug() {
    if check_bwrap_available().is_err() {
        return;
    }
    if find_binary("clang").is_none() {
        return;
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let c_src = dir.path().join("fuzz_bug.c");
    std::fs::write(
        &c_src,
        b"#include <stdint.h>\n#include <stddef.h>\n#include <stdlib.h>\nint LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n    if (size >= 3 && data[0] == 'B' && data[1] == 'U' && data[2] == 'G') {\n        volatile int *p = (volatile int *)0;\n        *p = 42;\n    }\n    return 0;\n}\n",
    )
    .expect("write c source");

    let clang = find_binary("clang").expect("clang present");
    let out_bin = dir.path().join("fuzz_bug");
    let compile = tokio::process::Command::new(clang)
        .args([
            "-fsanitize=fuzzer,address",
            "-g",
            "-O1",
            c_src.to_string_lossy().as_ref(),
            "-o",
            out_bin.to_string_lossy().as_ref(),
        ])
        .output()
        .await
        .expect("run clang");
    assert!(
        compile.status.success(),
        "clang failed: {}\n{}",
        String::from_utf8_lossy(&compile.stdout),
        String::from_utf8_lossy(&compile.stderr)
    );

    let corpus_dir = dir.path().join("corpus");
    std::fs::create_dir_all(&corpus_dir).expect("create corpus dir");

    let manifest = ArenaManifest {
        schema_version: 1,
        campaign_name: "live-bwrap-c".to_string(),
        run_dir: dir.path().join("runs"),
        source_root: dir.path().to_path_buf(),
        git_commit: None,
        targets: vec![TargetSpec {
            id: "fuzzbug".to_string(),
            name: "Fuzz Bug".to_string(),
            language: Language::C,
            harness_path: c_src.clone(),
            binary_path: Some(out_bin.clone()),
            corpus_dir,
            dict_path: None,
            source_files: vec![c_src.clone()],
            lanes: vec![LaneSpec {
                id: "default".to_string(),
                engine: EngineKind::LibFuzzer,
                sanitizer: "asan".into(),
                binary_path: Some(out_bin.clone()),
                extra_args: vec![],
            }],
            static_reachability: None,
            static_blockers: vec![],
        }],
    };

    let limits = SandboxLimits {
        mem_limit_mb: 2048,
        ..SandboxLimits::default()
    };
    let config = PoolConfig {
        host_id: "local".to_string(),
        default_workers: 1,
        limits,
        work_root: dir.path().to_path_buf(),
    };

    let (tx, mut rx) = mpsc::channel::<RunnerOutputEvent>(256);
    let pool = WorkerPool::new(manifest, config, tx);

    pool
        .handle_command(ControlCommand::Start {
            duration_secs: 6,
            workers: 1,
        })
        .await
        .expect("start pool");

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(6);
    let mut saw_telemetry = false;
    let mut crash_signature: Option<String> = None;

    loop {
        if std::time::Instant::now() > deadline {
            break;
        }
        match tokio::time::timeout(std::time::Duration::from_millis(100), rx.recv()).await {
            Ok(Some(RunnerOutputEvent::Telemetry(t))) => {
                if t.execs_per_sec > 0.0 || t.total_execs > 0 {
                    saw_telemetry = true;
                }
            }
            Ok(Some(RunnerOutputEvent::CrashArtifact {
                log_tail,
                artifact_path,
                ..
            })) => {
                let mut combined = log_tail.clone();
                if let Some(path) = artifact_path {
                    if let Ok(contents) = std::fs::read_to_string(path) {
                        combined.push('\n');
                        combined.push_str(&contents);
                    }
                }
                let trace = parse_crash_trace(&combined);
                if !trace.signature.is_empty() {
                    crash_signature = Some(trace.signature.clone());
                }
            }
            _ => {}
        }
        if saw_telemetry && crash_signature.is_some() {
            break;
        }
    }

    pool.stop_all().await.expect("stop pool");
    assert_eq!(pool.active_worker_count().await, 0);

    assert!(
        saw_telemetry,
        "expected telemetry with execs reported by the libFuzzer worker"
    );
    assert!(
        crash_signature.is_some(),
        "expected a parsed crash signature, got: {:?}",
        crash_signature
    );
}
