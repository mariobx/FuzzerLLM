#![forbid(unsafe_code)]

use std::path::PathBuf;

use arena_core::manifest::{EngineKind, LaneSpec, TargetSpec};
use arena_core::protocol::WorkerTelemetry;
use crate::engines::{EngineEvent, EngineInvocation, FuzzEngineAdapter};
use crate::sandbox::{BwrapConfig, RunnerError};

/// Adapter for the Python Atheris fuzzing engine.
pub struct AtherisAdapter;

impl FuzzEngineAdapter for AtherisAdapter {
    fn engine_kind(&self) -> EngineKind {
        EngineKind::Atheris
    }

    fn build_command(
        &self,
        target: &TargetSpec,
        lane: &LaneSpec,
        cfg: &BwrapConfig,
        duration_secs: u64,
    ) -> Result<EngineInvocation, RunnerError> {
        let mut inner_argv = vec![
            "python3".to_string(),
            "/work/fuzz_harness.py".to_string(),
            "/corpus".to_string(),
            "-artifact_prefix=/crashes/".to_string(),
            format!("-rss_limit_mb={}", cfg.limits.mem_limit_mb),
            "-print_final_stats=1".to_string(),
        ];

        if duration_secs > 0 {
            inner_argv.push(format!("-max_total_time={}", duration_secs));
        }

        if let Some(ref dict_path) = target.dict_path {
            inner_argv.push(format!("-dict={}", dict_path.to_string_lossy()));
        }

        inner_argv.extend(lane.extra_args.clone());

        let mut extra_ro_binds = cfg.extra_ro_binds.clone();
        extra_ro_binds
            .push((target.harness_path.clone(), PathBuf::from("/work/fuzz_harness.py")));
        if let Some(ref dict_path) = target.dict_path {
            extra_ro_binds.push((dict_path.clone(), PathBuf::from("/work/fuzz.dict")));
        }

        let mut extra_env = vec![
            ("PYTHONDONTWRITEBYTECODE".to_string(), "1".to_string()),
            ("PYTHONUNBUFFERED".to_string(), "1".to_string()),
            ("PYTHONPATH".to_string(), "/src:/src/src".to_string()),
        ];
        extra_env.extend(cfg.extra_env.clone());

        Ok(EngineInvocation {
            inner_argv,
            extra_env,
            extra_ro_binds,
            afl_stats_path: None,
        })
    }

    fn parse_log_line(
        &self,
        line: &str,
        state: &mut WorkerTelemetry,
    ) -> Option<EngineEvent> {
        if line.contains("Traceback (most recent call last):")
            || line.contains("=== Uncaught Python exception: ===")
        {
            return Some(EngineEvent::Crash {
                artifact_path: None,
                summary: line.to_string(),
            });
        }

        if let Some(rest) = line.strip_prefix("Execs done:") {
            if let Some(value) = rest.split_whitespace().next() {
                if let Ok(total) = value.parse::<u64>() {
                    state.total_execs = total;
                    return Some(EngineEvent::MetricsUpdated);
                }
            }
        }

        if let Some(rest) = line.strip_prefix("cov:") {
            let tokens: Vec<&str> = rest
                .split_whitespace()
                .map(|t| t.trim_matches(','))
                .collect();
            let mut i = 0;
            while i + 1 < tokens.len() {
                let tok = tokens[i];
                let next = tokens[i + 1];
                if next.starts_with("edge") || tok.ends_with("edges") {
                    let num = tok.trim_end_matches(|c: char| !c.is_ascii_digit());
                    if let Ok(value) = num.parse::<u64>() {
                        state.cov_edges = value;
                    }
                } else if next.starts_with("feat") {
                    let num = tok.trim_end_matches(|c: char| !c.is_ascii_digit());
                    if let Ok(value) = num.parse::<u64>() {
                        state.features = value;
                    }
                } else if next.starts_with("corp") {
                    let num = tok.trim_end_matches(|c: char| !c.is_ascii_digit());
                    if let Ok(value) = num.parse::<u64>() {
                        state.corpus_count = value;
                    }
                }
                i += 1;
            }
            return Some(EngineEvent::MetricsUpdated);
        }

        if let Some(rest) = line.strip_prefix('#') {
            if rest.starts_with("execs") {
                return crate::engines::libfuzzer::parse_libfuzzer_line(line, state);
            }
        }

        if line.contains("ERROR: AddressSanitizer: ") {
            return Some(EngineEvent::Crash {
                artifact_path: None,
                summary: line.to_string(),
            });
        }

        if line.contains("ERROR: ThreadSanitizer: ") {
            return Some(EngineEvent::Crash {
                artifact_path: None,
                summary: line.to_string(),
            });
        }

        if line.contains("oom") || line.contains("Out of memory") {
            state.oom_count += 1;
            return Some(EngineEvent::Oom);
        }

        let lower = line.to_ascii_lowercase();
        if lower.contains("timed out") || lower.contains("timeout") {
            state.timeout_count += 1;
            return Some(EngineEvent::Timeout);
        }

        if line.contains("leak") {
            state.leak_count += 1;
            return Some(EngineEvent::Leak);
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arena_core::manifest::{EngineKind, Language};

    fn telemetry() -> WorkerTelemetry {
        WorkerTelemetry {
            worker_id: "w".into(),
            host_id: "h".into(),
            target_id: "t".into(),
            lane_id: "l".into(),
            engine: EngineKind::Atheris,
            language: Language::Python,
            state: arena_core::protocol::WorkerState::Running,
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

    fn target() -> TargetSpec {
        TargetSpec {
            id: "t".into(),
            name: "T".into(),
            language: Language::Python,
            harness_path: PathBuf::from("/host/harness.py"),
            binary_path: None,
            corpus_dir: PathBuf::from("/host/corpus"),
            dict_path: Some(PathBuf::from("/host/fuzz.dict")),
            source_files: vec![],
            lanes: vec![],
            static_reachability: None,
            static_blockers: vec![],
        }
    }

    fn lane() -> LaneSpec {
        LaneSpec {
            id: "l".into(),
            engine: EngineKind::Atheris,
            sanitizer: "none".into(),
            binary_path: Some(PathBuf::from("/venv/bin/python")),
            extra_args: vec!["--extra".into()],
        }
    }

    fn cfg() -> BwrapConfig {
        BwrapConfig {
            source_root_ro: PathBuf::from("/host/src"),
            work_dir_rw: PathBuf::from("/host/work"),
            corpus_dir_rw: PathBuf::from("/host/corpus"),
            crash_dir_rw: PathBuf::from("/host/crashes"),
            limits: crate::sandbox::SandboxLimits {
                cpu_threads: 1,
                mem_limit_mb: 512,
                timeout_secs: 0,
            },
            extra_ro_binds: vec![],
            extra_env: vec![],
        }
    }

    #[test]
    fn engine_kind_is_atheris() {
        assert_eq!(AtherisAdapter.engine_kind(), EngineKind::Atheris);
    }

    #[test]
    fn build_command_includes_python_and_mounts() {
        let invocation = AtherisAdapter
            .build_command(&target(), &lane(), &cfg(), 60)
            .expect("build ok");

        assert!(invocation.inner_argv.contains(&"python3".to_string()));
        assert!(invocation.inner_argv.contains(&"/work/fuzz_harness.py".to_string()));
        assert!(invocation.inner_argv.contains(&"-max_total_time=60".to_string()));
        assert!(invocation.inner_argv.contains(&"-rss_limit_mb=512".to_string()));
        assert!(invocation.inner_argv.contains(&"--extra".to_string()));
        assert!(invocation.extra_ro_binds.contains(&(
            PathBuf::from("/host/harness.py"),
            PathBuf::from("/work/fuzz_harness.py")
        )));
        assert!(invocation.extra_ro_binds.contains(&(
            PathBuf::from("/host/fuzz.dict"),
            PathBuf::from("/work/fuzz.dict")
        )));
        assert!(invocation.extra_env.iter().any(|(k, _)| k == "PYTHONPATH"));
        assert!(invocation.afl_stats_path.is_none());
    }

    #[test]
    fn parse_python_crash_headers() {
        let adapter = AtherisAdapter;
        let mut state = telemetry();

        let event = adapter.parse_log_line(
            "Traceback (most recent call last):\n  File \"harness.py\"",
            &mut state,
        );
        assert!(matches!(event, Some(EngineEvent::Crash { .. })));
        if let Some(EngineEvent::Crash { summary, .. }) = event {
            assert!(summary.contains("Traceback"));
        }

        let event = adapter.parse_log_line(
            "=== Uncaught Python exception: ===\nValueError",
            &mut state,
        );
        assert!(matches!(event, Some(EngineEvent::Crash { .. })));
    }

    #[test]
    fn parse_libfuzzer_style_metrics() {
        let adapter = AtherisAdapter;
        let mut state = telemetry();

        let event = adapter.parse_log_line("cov: 1234 edges, 567 features, 890 corp", &mut state);
        assert_eq!(event, Some(EngineEvent::MetricsUpdated));
        assert_eq!(state.cov_edges, 1234);
        assert_eq!(state.features, 567);
        assert_eq!(state.corpus_count, 890);

        let event = adapter.parse_log_line("Execs done: 42", &mut state);
        assert_eq!(event, Some(EngineEvent::MetricsUpdated));
        assert_eq!(state.total_execs, 42);
    }

    #[test]
    fn parse_oom_timeout_leak() {
        let adapter = AtherisAdapter;
        let mut state = telemetry();

        assert!(matches!(
            adapter.parse_log_line("oom killer invoked", &mut state),
            Some(EngineEvent::Oom)
        ));
        assert_eq!(state.oom_count, 1);

        assert!(matches!(
            adapter.parse_log_line("target timed out", &mut state),
            Some(EngineEvent::Timeout)
        ));
        assert_eq!(state.timeout_count, 1);

        assert!(matches!(
            adapter.parse_log_line("leak detected", &mut state),
            Some(EngineEvent::Leak)
        ));
        assert_eq!(state.leak_count, 1);
    }

    #[test]
    fn parse_unrelated_line_is_none() {
        let adapter = AtherisAdapter;
        let mut state = telemetry();
        assert!(adapter.parse_log_line("just a log line", &mut state).is_none());
    }
}
