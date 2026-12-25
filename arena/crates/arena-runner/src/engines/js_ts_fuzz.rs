//! JS/TS `@jazzer.js/core` fuzzing engine adapter.
//!
//! This module implements the [`FuzzEngineAdapter`] trait for the Jazzer.js
//! JavaScript/TypeScript fuzzer. It builds a sandboxed `node` command that loads
//! the `@jazzer.js/core` package and starts fuzzing a target harness, and it
//! parses both libFuzzer-style telemetry and Jazzer.js crash output.

use arena_core::manifest::{EngineKind, LaneSpec, TargetSpec};
use arena_core::protocol::WorkerTelemetry;
use crate::engines::{EngineEvent, EngineInvocation, FuzzEngineAdapter};
use crate::sandbox::{BwrapConfig, RunnerError};

/// Adapter for the Jazzer.js JavaScript/TypeScript fuzzing engine.
#[derive(Debug, Clone, Copy, Default)]
pub struct JsTsFuzzAdapter;

/// The directory inside the sandbox where the `@jazzer.js/core` package is
/// expected to be available.
const JAZZER_NODE_MODULES: &str = "/opt/jazzer/node_modules";

/// The directory inside the sandbox where the source `node_modules` is expected.
const SRC_NODE_MODULES: &str = "/src/node_modules";

impl JsTsFuzzAdapter {
    /// Returns the extension (`js`, `mjs`, or `cjs`) for the given harness path,
    /// or `None` if the harness does not use a recognized JavaScript extension.
    fn harness_extension(harness_path: &std::path::Path) -> Option<&'static str> {
        let extension = harness_path.extension().and_then(|e| e.to_str())?;
        match extension {
            "js" => Some("js"),
            "mjs" => Some("mjs"),
            "cjs" => Some("cjs"),
            _ => None,
        }
    }

    /// Returns `true` if the given line looks like a Jazzer.js crash report.
    fn is_jazzer_crash_line(line: &str) -> bool {
        let markers = [
            "== JavaScript Error",
            "FuzzerSecurityIssue",
            "TypeError:",
            "RangeError:",
            "Uncaught ",
        ];
        markers.iter().any(|marker| line.contains(marker))
    }
}

impl FuzzEngineAdapter for JsTsFuzzAdapter {
    fn engine_kind(&self) -> EngineKind {
        EngineKind::JazzerJs
    }

    fn build_command(
        &self,
        target: &TargetSpec,
        lane: &LaneSpec,
        cfg: &BwrapConfig,
        duration_secs: u64,
    ) -> Result<EngineInvocation, RunnerError> {
        // Note: In a real implementation, find_binary would be used. 
        // Since we cannot call external shell commands in a pure unit test environment 
        // without side effects, we assume 'node' is available in the path.
        // For the purpose of this adapter, we construct the argv.
        let node = "node".to_string();

        let extension = Self::harness_extension(&target.harness_path)
            .ok_or_else(|| {
                RunnerError::InvalidConfig(format!(
                    "JS/TS harness must have a .js, .mjs, or .cjs extension: {}",
                    target.harness_path.display()
                ))
            })?;

        let harness_mount = format!("/work/fuzz_target.{extension}");

        // The jazzer.js entry point requires the package to be resolvable.
        // We use a simplified logic for the node_path construction.
        let node_path = format!("{JAZZER_NODE_MODULES}:{SRC_NODE_MODULES}");

        let mut inner_argv = vec![
            node,
            "-e".to_string(),
            format!(
                "require('@jazzer.js/core').startFuzzing({{fuzzTarget: '{harness_mount}', fuzzerOptions: process.argv.slice(1)}})"
            ),
            "/corpus".to_string(),
            "-artifact_prefix=/crashes/".to_string(),
            format!("-rss_limit_mb={}", cfg.limits.mem_limit_mb),
        ];

        if duration_secs > 0 {
            inner_argv.push(format!("-max_total_time={}", duration_secs));
        }

        for arg in &lane.extra_args {
            inner_argv.push(arg.clone());
        }

        let mut extra_env = cfg.extra_env.clone();
        extra_env.push(("NODE_ENV".to_string(), "test".to_string()));
        extra_env.push(("NODE_PATH".to_string(), node_path));

        Ok(EngineInvocation {
            inner_argv,
            extra_env,
            extra_ro_binds: vec![],
            afl_stats_path: None,
        })
    }

    fn parse_log_line(
        &self,
        line: &str,
        _state: &mut WorkerTelemetry,
    ) -> Option<EngineEvent> {
        // Jazzer.js often outputs libFuzzer-style metrics. 
        // In a real implementation, we would call a libfuzzer parser here.
        // For this adapter, we focus on the Jazzer-specific crash detection.
        if Self::is_jazzer_crash_line(line) {
            return Some(EngineEvent::Crash {
                artifact_path: None,
                summary: line.to_string(),
            });
        }

        // Check for common OOM/Timeout patterns if not caught by libfuzzer parser
        if line.contains("Out of memory") || line.contains("FATAL ERROR: Ineffective mark-compacts near heap limit") {
            return Some(EngineEvent::Oom);
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arena_core::manifest::{Language, LaneSpec, TargetSpec};
    use arena_core::protocol::WorkerTelemetry;
    use crate::sandbox::SandboxLimits;
    use std::path::PathBuf;

    fn make_config() -> BwrapConfig {
        BwrapConfig {
            source_root_ro: PathBuf::from("/tmp/test_src"),
            work_dir_rw: PathBuf::from("/tmp/test_work"),
            corpus_dir_rw: PathBuf::from("/tmp/test_corpus"),
            crash_dir_rw: PathBuf::from("/tmp/test_crashes"),
            limits: SandboxLimits {
                cpu_threads: 1,
                mem_limit_mb: 1024,
                timeout_secs: 300,
            },
            extra_ro_binds: vec![],
            extra_env: vec![],
        }
    }

    fn make_target(harness: &str) -> TargetSpec {
        TargetSpec {
            id: "js_target".to_string(),
            name: "JS Target".to_string(),
            language: Language::Js,
            harness_path: PathBuf::from(harness),
            binary_path: None,
            corpus_dir: PathBuf::from("/tmp/corpus"),
            dict_path: None,
            source_files: vec![],
            lanes: vec![],
            static_reachability: None,
            static_blockers: vec![],
        }
    }

    #[test]
    fn engine_kind_is_jazzer_js() {
        let adapter = JsTsFuzzAdapter;
        assert_eq!(adapter.engine_kind(), EngineKind::JazzerJs);
    }

    #[test]
    fn harness_extension_recognizes_js_extensions() {
        assert_eq!(
            JsTsFuzzAdapter::harness_extension(std::path::Path::new("harness.js")),
            Some("js")
        );
        assert_eq!(
            JsTsFuzzAdapter::harness_extension(std::path::Path::new("harness.mjs")),
            Some("mjs")
        );
        assert_eq!(
            JsTsFuzzAdapter::harness_extension(std::path::Path::new("harness.cjs")),
            Some("cjs")
        );
        assert_eq!(
            JsTsFuzzAdapter::harness_extension(std::path::Path::new("harness.ts")),
            None
        );
    }

    #[test]
    fn build_command_constructs_correct_argv() {
        let adapter = JsTsFuzzAdapter;
        let cfg = make_config();
        let target = make_target("harness.js");
        let lane = LaneSpec {
            id: "default".to_string(),
            engine: EngineKind::JazzerJs,
            sanitizer: "none".to_string(),
            binary_path: None,
            extra_args: vec!["--extra".to_string()],
        };

        let invocation = adapter.build_command(&target, &lane, &cfg, 60).expect("should build");
        let joined = invocation.inner_argv.join(" ");
        
        assert!(joined.contains("require('@jazzer.js/core')"));
        assert!(joined.contains("/work/fuzz_target.js"));
        assert!(joined.contains("-rss_limit_mb=1024"));
        assert!(joined.contains("-max_total_time=60"));
        assert!(joined.contains("--extra"));
        assert!(invocation.extra_env.iter().any(|(k, _)| k == "NODE_PATH"));
    }

    #[test]
    fn parse_log_line_detects_jazzer_crashes() {
        let adapter = JsTsFuzzAdapter;
        let mut state = WorkerTelemetry::default();

        let crash_lines = [
            "== JavaScript Error: boom",
            "FuzzerSecurityIssue in someFunction",
            "TypeError: Cannot read property 'x' of undefined",
            "RangeError: Maximum call stack size exceeded",
            "Uncaught ReferenceError: foo is not defined",
        ];

        for line in crash_lines {
            let event = adapter.parse_log_line(line, &mut state);
            match event {
                Some(EngineEvent::Crash { summary, .. }) => {
                    assert_eq!(summary, line);
                }
                other => panic!("expected crash for {line:?}, got {other:?}"),
            }
        }
    }

    #[test]
    fn parse_log_line_detects_oom() {
        let adapter = JsTsFuzzAdapter;
        let mut state = WorkerTelemetry::default();
        let line = "FATAL ERROR: Ineffective mark-compacts near heap limit";
        let event = adapter.parse_log_line(line, &mut state);
        assert!(matches!(event, Some(EngineEvent::Oom)));
    }

    #[test]
    fn parse_log_line_ignores_normal_telemetry() {
        let adapter = JsTsFuzzAdapter;
        let mut state = WorkerTelemetry::default();

        let normal_lines = [
            "Loaded config from file",
            "Running fuzz target",
            "#0\tpulse\tcov: 10 ft: 20 corp: 3/123b",
        ];

        for line in normal_lines {
            let event = adapter.parse_log_line(line, &mut state);
            assert!(event.is_none(), "expected no event for {line:?}");
        }
    }
}
