#![forbid(unsafe_code)]

use arena_core::manifest::{EngineKind, LaneSpec, TargetSpec};
use arena_core::protocol::WorkerTelemetry;
use crate::engines::{EngineEvent, EngineInvocation, FuzzEngineAdapter};
use crate::sandbox::BwrapConfig;

/// Adapter that runs Swift targets with libFuzzer inside the sandbox.
/// It assumes the binary is either provided via `LaneSpec`/`TargetSpec`
/// or is built using `swiftc` before execution.
pub struct SwiftFuzzAdapter;

impl FuzzEngineAdapter for SwiftFuzzAdapter {
    fn engine_kind(&self) -> EngineKind {
        EngineKind::SwiftLibFuzzer
    }

    fn build_command(
        &self,
        target: &TargetSpec,
        lane: &LaneSpec,
        _cfg: &BwrapConfig,
        duration_secs: u64,
    ) -> Result<EngineInvocation, crate::sandbox::RunnerError> {
        // Determine the binary to run.
        let binary_path = lane
            .binary_path
            .as_ref()
            .or(target.binary_path.as_ref())
            .cloned()
            .ok_or_else(|| {
                crate::sandbox::RunnerError::ToolchainUnavailable("swiftc/binary".to_string())
            })?;

        let mut argv = vec![binary_path.to_string_lossy().to_string()];

        // Standard libFuzzer arguments for Swift/C++ targets.
        argv.push("/corpus".to_string());
        argv.push("-artifact_prefix=/crashes/".to_string());
        argv.push(format!("-max_total_time={}", duration_secs));

        // If a dictionary is provided, map it to a known location in the sandbox.
        if let Some(dict_path) = &target.dict_path {
            argv.push(format!("-dict={}", dict_path.to_string_lossy()));
        }

        // Add extra arguments from the lane specification.
        for arg in &lane.extra_args {
            argv.push(arg.clone());
        }

        Ok(EngineInvocation {
            inner_argv: argv,
            extra_env: vec![],
            extra_ro_binds: vec![],
            afl_stats_path: None,
        })
    }

    fn parse_log_line(
        &self,
        line: &str,
        _state: &mut WorkerTelemetry,
    ) -> Option<EngineEvent> {
        // Check for common Swift/LLVM crash indicators.
        if line.contains("Fatal error:")
            || line.contains("Swift runtime failure:")
            || line.contains("Segmentation fault")
            || line.contains("AddressSanitizer: stack-buffer-overflow")
        {
            return Some(EngineEvent::Crash {
                artifact_path: None,
                summary: line.to_string(),
            });
        }

        // Check for OOM or Timeout indicators.
        if line.contains("Out of memory") || line.contains("Killed") {
            return Some(EngineEvent::Oom);
        }

        if line.contains("signal 4") || line.contains("timed out") {
            return Some(EngineEvent::Timeout);
        }

        // Check for libFuzzer metrics updates.
        // Example: "#1+2 pulse: cov: 100 ft: 50 corp: 10/1234 exec/s: 100"
        if line.starts_with('#') && line.contains("exec/s:") {
            return Some(EngineEvent::MetricsUpdated);
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arena_core::manifest::{Language, EngineKind, LaneSpec, TargetSpec};
    use arena_core::protocol::WorkerTelemetry;
    use crate::sandbox::BwrapConfig;
    use std::path::PathBuf;

    fn make_lane() -> LaneSpec {
        LaneSpec {
            id: "default".to_string(),
            engine: EngineKind::SwiftLibFuzzer,
            sanitizer: "asan".to_string(),
            binary_path: None,
            extra_args: vec![],
        }
    }

    fn make_target() -> TargetSpec {
        TargetSpec {
            id: "swift_target".to_string(),
            name: "Swift Target".to_string(),
            language: Language::Swift,
            harness_path: PathBuf::from("harness.swift"),
            binary_path: Some(PathBuf::from("/tmp/fuzz_bin")),
            corpus_dir: PathBuf::from("corpus"),
            dict_path: None,
            source_files: vec![],
            lanes: vec![],
            static_reachability: None,
            static_blockers: vec![],
        }
    }

    #[test]
    fn engine_kind_is_swift_libfuzzer() {
        let adapter = SwiftFuzzAdapter;
        assert_eq!(adapter.engine_kind(), EngineKind::SwiftLibFuzzer);
    }

    #[test]
    fn build_command_uses_binary_path() {
        let adapter = SwiftFuzzAdapter;
        let lane = make_lane();
        let target = make_target();
        let cfg = BwrapConfig::default();

        let invocation = adapter
            .build_command(&target, &lane, &cfg, 60)
            .expect("should build command");

        assert_eq!(invocation.inner_argv[0], "/tmp/fuzz_bin");
        assert!(invocation.inner_argv.contains(&"-max_total_time=60".to_string()));
    }

    #[test]
    fn detects_fatal_error_crash() {
        let adapter = SwiftFuzzAdapter;
        let mut telemetry = WorkerTelemetry::default();
        let event = adapter
            .parse_log_line("Fatal error: unexpectedly found nil", &mut telemetry);

        match event {
            Some(EngineEvent::Crash { summary, .. }) => {
                assert!(summary.contains("Fatal error:"));
            }
            other => panic!("expected crash, got {other:?}"),
        }
    }

    #[test]
    fn detects_swift_runtime_failure_crash() {
        let adapter = SwiftFuzzAdapter;
        let mut telemetry = WorkerTelemetry::default();
        let event = adapter
            .parse_log_line("Swift runtime failure: implicit collapse", &mut telemetry);

        match event {
            Some(EngineEvent::Crash { summary, .. }) => {
                assert!(summary.contains("Swift runtime failure:"));
            }
            other => panic!("expected crash, got {other:?}"),
        }
    }

    #[test]
    fn detects_metrics_updated() {
        let adapter = SwiftFuzzAdapter;
        let mut telemetry = WorkerTelemetry::default();
        let event = adapter
            .parse_log_line("#1+2 pulse: cov: 100 ft: 50 corp: 10/1234 exec/s: 100", &mut telemetry);

        assert_eq!(event, Some(EngineEvent::MetricsUpdated));
    }

    #[test]
    fn detects_oom() {
        let adapter = SwiftFuzzAdapter;
        let mut telemetry = WorkerTelemetry::default();
        let event = adapter.parse_log_line("Out of memory", &mut telemetry);
        assert_eq!(event, Some(EngineEvent::Oom));
    }

    #[test]
    fn returns_none_for_unrecognized_line() {
        let adapter = SwiftFuzzAdapter;
        let mut telemetry = WorkerTelemetry::default();
        let event = adapter.parse_log_line("just some informational output", &mut telemetry);
        assert!(event.is_none());
    }
}
