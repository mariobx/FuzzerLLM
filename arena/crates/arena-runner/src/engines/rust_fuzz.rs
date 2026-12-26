#![forbid(unsafe_code)]

use arena_core::manifest::{EngineKind, LaneSpec, TargetSpec};
use arena_core::protocol::WorkerTelemetry;
use crate::engines::{EngineEvent, EngineInvocation, FuzzEngineAdapter};
use crate::sandbox::{BwrapConfig, RunnerError};

/// The adapter for running Rust fuzzing targets via `cargo-fuzz`.
/// It leverages `libFuzzer` under the hood via the `cargo fuzz` wrapper.
pub struct RustFuzzAdapter;

impl FuzzEngineAdapter for RustFuzzAdapter {
    /// Returns the engine kind associated with this adapter.
    fn engine_kind(&self) -> EngineKind {
        EngineKind::CargoFuzz
    }

    /// Constructs the command line arguments to be executed within the sandbox.
    fn build_command(
        &self,
        target: &TargetSpec,
        lane: &LaneSpec,
        cfg: &BwrapConfig,
        duration_secs: u64,
    ) -> Result<EngineInvocation, RunnerError> {
        let _ = cfg;

        let extra_env = vec![
            ("RUST_BACKTRACE".to_string(), "1".to_string()),
            (
                "ASAN_OPTIONS".to_string(),
                "detect_leaks=0:symbolize=1:abort_on_error=1".to_string(),
            ),
        ];

        let mut extra_ro_binds: Vec<(std::path::PathBuf, std::path::PathBuf)> = Vec::new();
        let mut inner_argv = Vec::new();

        // Check if we have a prebuilt binary path provided in lane or target.
        let binary_path = lane.binary_path.as_ref().or(target.binary_path.as_ref());

        if let Some(path) = binary_path {
            // Bind the prebuilt binary into the sandbox and run it directly.
            extra_ro_binds.push((
                path.clone(),
                std::path::PathBuf::from("/work/fuzzer_bin"),
            ));
            inner_argv.push("/work/fuzzer_bin".to_string());
            inner_argv.push("/corpus".to_string());
            inner_argv.push("-artifact_prefix=/crashes/".to_string());
            inner_argv.push(format!("-rss_limit_mb={}", cfg.limits.mem_limit_mb));
            inner_argv.push("-print_final_stats=1".to_string());
            inner_argv.push("-detect_leaks=0".to_string());
            if duration_secs > 0 {
                inner_argv.push(format!("-max_total_time={}", duration_secs));
            }
            if let Some(dict) = &target.dict_path {
                extra_ro_binds.push((
                    dict.clone(),
                    std::path::PathBuf::from("/work/fuzz.dict"),
                ));
                inner_argv.push("-dict=/work/fuzz.dict".to_string());
            }
            for arg in &lane.extra_args {
                inner_argv.push(arg.clone());
            }
        } else {
            // Otherwise, use cargo +nightly fuzz run.
            inner_argv.push("cargo".to_string());
            inner_argv.push("+nightly".to_string());
            inner_argv.push("fuzz".to_string());
            inner_argv.push("run".to_string());
            inner_argv.push("--offline".to_string());
            inner_argv.push(target.id.clone());
            inner_argv.push("/corpus".to_string());
            inner_argv.push("--".to_string());
            inner_argv.push("-artifact_prefix=/crashes/".to_string());
            inner_argv.push(format!("-rss_limit_mb={}", cfg.limits.mem_limit_mb));
            inner_argv.push("-print_final_stats=1".to_string());
            inner_argv.push("-detect_leaks=0".to_string());
            if duration_secs > 0 {
                inner_argv.push(format!("-max_total_time={}", duration_secs));
            }
            for arg in &lane.extra_args {
                inner_argv.push(arg.clone());
            }
        }

        Ok(EngineInvocation {
            inner_argv,
            extra_env,
            extra_ro_binds,
            afl_stats_path: None,
        })
    }

    /// Parses a log line for telemetry or crash events.
    fn parse_log_line(
        &self,
        line: &str,
        state: &mut WorkerTelemetry,
    ) -> Option<EngineEvent> {
        // 1. Detect Rust panics.
        // Pattern: thread '...' panicked at ...
        if line.contains("thread '") && line.contains("panicked at") {
            return Some(EngineEvent::Crash {
                artifact_path: None,
                summary: line.to_string(),
            });
        }

        // 2. Detect OOM (simplified check for common allocator/kernel messages)
        if line.contains("out of memory") || line.contains("oom-killer") {
            return Some(EngineEvent::Oom);
        }

        // 3. Detect Timeout
        if line.contains("timed out") || line.contains("signal 4") {
            return Some(EngineEvent::Timeout);
        }

        // 4. Delegate to the libFuzzer parser for live telemetry and crash events.
        crate::engines::libfuzzer::parse_libfuzzer_line(line, state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arena_core::manifest::{EngineKind, Language, LaneSpec, TargetSpec};
    use arena_core::protocol::WorkerState;
    use crate::sandbox::SandboxLimits;
    use std::path::PathBuf;

    fn make_test_config() -> BwrapConfig {
        BwrapConfig {
            source_root_ro: PathBuf::from("/tmp/src"),
            work_dir_rw: PathBuf::from("/tmp/work"),
            corpus_dir_rw: PathBuf::from("/tmp/corpus"),
            crash_dir_rw: PathBuf::from("/tmp/crashes"),
            limits: SandboxLimits::default(),
            extra_ro_binds: vec![],
            extra_env: vec![],
        }
    }

    fn mock_target(id: &str) -> TargetSpec {
        TargetSpec {
            id: id.to_string(),
            name: "test".to_string(),
            language: Language::Rust,
            harness_path: PathBuf::from("harness.rs"),
            binary_path: None,
            corpus_dir: PathBuf::from("corpus"),
            dict_path: None,
            source_files: vec![],
            lanes: vec![],
            static_reachability: None,
            static_blockers: vec![],
        }
    }

    fn mock_telemetry() -> WorkerTelemetry {
        WorkerTelemetry {
            worker_id: "w1".into(),
            host_id: "local".into(),
            target_id: "t1".into(),
            lane_id: "l1".into(),
            engine: EngineKind::CargoFuzz,
            language: Language::Rust,
            state: WorkerState::Running,
            execs_per_sec: 0.0,
            total_execs: 0,
            cov_edges: 0,
            features: 0,
            corpus_count: 0,
            corpus_bytes: 0,
            rss_mb: 0.0,
            cpu_pct: 0.0,
            stability_pct: 100.0,
            oom_count: 0,
            timeout_count: 0,
            leak_count: 0,
        }
    }

    #[test]
    fn test_engine_kind() {
        let adapter = RustFuzzAdapter;
        assert_eq!(adapter.engine_kind(), EngineKind::CargoFuzz);
    }

    #[test]
    fn test_build_command_cargo() {
        let adapter = RustFuzzAdapter;
        let target = mock_target("t1");
        let lane = LaneSpec {
            id: "l1".to_string(),
            engine: EngineKind::CargoFuzz,
            sanitizer: "asan".to_string(),
            binary_path: None,
            extra_args: vec!["--extra".to_string()],
        };
        let cfg = make_test_config();

        let invocation = adapter.build_command(&target, &lane, &cfg, 60).expect("should build");
        assert!(invocation.inner_argv.contains(&"cargo".to_string()));
        assert!(invocation.inner_argv.contains(&"+nightly".to_string()));
        assert!(invocation.inner_argv.contains(&"fuzz".to_string()));
        assert!(invocation.inner_argv.contains(&"run".to_string()));
        assert!(invocation.inner_argv.contains(&"--offline".to_string()));
        assert!(invocation.inner_argv.contains(&"-max_total_time=60".to_string()));
        assert!(invocation.inner_argv.contains(&"-detect_leaks=0".to_string()));
        assert_eq!(invocation.afl_stats_path, None);
    }

    #[test]
    fn test_build_command_prebuilt_binary() {
        let adapter = RustFuzzAdapter;
        let mut target = mock_target("t1");
        target.binary_path = Some(PathBuf::from("/tmp/src/target/release/fuzz"));
        let lane = LaneSpec {
            id: "l1".to_string(),
            engine: EngineKind::CargoFuzz,
            sanitizer: "asan".to_string(),
            binary_path: Some(PathBuf::from("/tmp/src/target/release/fuzz")),
            extra_args: vec![],
        };
        let cfg = make_test_config();

        let invocation = adapter.build_command(&target, &lane, &cfg, 30).expect("should build");
        assert_eq!(invocation.inner_argv[0], "/work/fuzzer_bin");
        assert!(invocation
            .inner_argv
            .contains(&"-detect_leaks=0".to_string()));
        assert!(invocation
            .inner_argv
            .contains(&"-max_total_time=30".to_string()));
        assert!(!invocation.inner_argv.contains(&"cargo".to_string()));
        assert!(invocation.extra_ro_binds.iter().any(|(src, dst)| {
            src == &PathBuf::from("/tmp/src/target/release/fuzz")
                && dst == &PathBuf::from("/work/fuzzer_bin")
        }));
    }

    #[test]
    fn test_parse_log_line_panic() {
        let adapter = RustFuzzAdapter;
        let mut telemetry = mock_telemetry();
        let line = "thread 'main' panicked at 'index out of bounds'";

        let event = adapter.parse_log_line(line, &mut telemetry);
        match event {
            Some(EngineEvent::Crash { summary, .. }) => {
                assert!(summary.contains("panicked at"));
            }
            _ => panic!("Expected Crash event, got {:?}", event),
        }
    }

    #[test]
    fn test_parse_log_line_none() {
        let adapter = RustFuzzAdapter;
        let mut telemetry = mock_telemetry();
        let line = "some normal output";

        let event = adapter.parse_log_line(line, &mut telemetry);
        assert!(event.is_none());
    }

    #[test]
    fn test_parse_log_line_libfuzzer_metrics() {
        let adapter = RustFuzzAdapter;
        let mut telemetry = mock_telemetry();
        let line = "#1024\tNEW    cov: 42 ft: 99 corp: 3/128b lim: 4096 exec/s: 512 rss: 64Mb";

        let event = adapter.parse_log_line(line, &mut telemetry);
        assert_eq!(event, Some(EngineEvent::MetricsUpdated));
        assert_eq!(telemetry.execs_per_sec, 512.0);
        assert_eq!(telemetry.cov_edges, 42);
        assert_eq!(telemetry.features, 99);
        assert_eq!(telemetry.corpus_count, 3);
        assert_eq!(telemetry.corpus_bytes, 128);
        assert_eq!(telemetry.rss_mb, 64.0);
    }
}