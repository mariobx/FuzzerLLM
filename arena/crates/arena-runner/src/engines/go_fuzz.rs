#![forbid(unsafe_code)]

use std::path::PathBuf;

use arena_core::manifest::{EngineKind, LaneSpec, TargetSpec};
use arena_core::protocol::WorkerTelemetry;
use crate::engines::{EngineEvent, EngineInvocation, FuzzEngineAdapter};
use crate::sandbox::{BwrapConfig, RunnerError};

/// Adapter for the Go native `go test -fuzz` engine.
pub struct GoFuzzAdapter;

impl FuzzEngineAdapter for GoFuzzAdapter {
    fn engine_kind(&self) -> EngineKind {
        EngineKind::GoFuzz
    }

    fn build_command(
        &self,
        target: &TargetSpec,
        lane: &LaneSpec,
        _cfg: &BwrapConfig,
        duration_secs: u64,
    ) -> Result<EngineInvocation, RunnerError> {
        let mut fuzz_fn = target.name.clone();
        if !fuzz_fn.starts_with("Fuzz") {
            fuzz_fn = format!("Fuzz{fuzz_fn}");
        }

        let mut inner_argv = vec![
            "go".to_string(),
            "test".to_string(),
            "-v".to_string(),
            format!("-fuzz=^{fuzz_fn}$"),
            "-test.fuzzcachedir=/corpus".to_string(),
        ];

        if duration_secs > 0 {
            inner_argv.push(format!("-fuzztime={duration_secs}s"));
        }

        inner_argv.extend(lane.extra_args.clone());
        inner_argv.push(".".to_string());

        let extra_env = vec![
            ("GOCACHE".to_string(), "/work/gocache".to_string()),
            ("GOPATH".to_string(), "/work/gopath".to_string()),
            ("CGO_ENABLED".to_string(), "0".to_string()),
            ("GOPROXY".to_string(), "off".to_string()),
        ];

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
        state: &mut WorkerTelemetry,
    ) -> Option<EngineEvent> {
        if let Some(rest) = line.strip_prefix("Failing input written to ") {
            let path = rest.trim();
            return Some(EngineEvent::Crash {
                artifact_path: Some(PathBuf::from(path)),
                summary: line.to_string(),
            });
        }

        if line.contains("panic:") || line.contains("--- FAIL: Fuzz") {
            return Some(EngineEvent::Crash {
                artifact_path: None,
                summary: line.to_string(),
            });
        }

        if let Some((execs, per_sec, new_interesting, total_corpus)) = parse_ticker(line) {
            state.total_execs = execs;
            state.execs_per_sec = per_sec;
            state.corpus_count = total_corpus;
            let current_cov = total_corpus.max(new_interesting);
            if current_cov > state.cov_edges {
                state.cov_edges = current_cov;
            }
            return Some(EngineEvent::MetricsUpdated);
        }

        if let Some((completed, total)) = parse_baseline(line) {
            if total > 0 && completed > state.cov_edges {
                state.cov_edges = completed;
            }
            return Some(EngineEvent::MetricsUpdated);
        }

        None
    }
}

/// Parses a `fuzz: elapsed: 3s, execs: 142310 (47436/sec), new interesting: 18 (total: 22)`
/// ticker line into `(total_execs, execs_per_sec, new_interesting, total_corpus)`.
fn parse_ticker(line: &str) -> Option<(u64, f64, u64, u64)> {
    let prefix = "fuzz: elapsed: ";
    let rest = line.strip_prefix(prefix)?;
    let elapsed = rest.split(',').next()?;
    if !elapsed.trim().ends_with('s') {
        return None;
    }

    let execs_rest = rest.split("execs: ").nth(1)?;
    let execs = execs_rest.split(' ').next()?.parse::<u64>().ok()?;

    let per_sec = execs_rest
        .split('(')
        .nth(1)?
        .split('/')
        .next()?
        .trim_end_matches(")")
        .trim()
        .parse::<f64>()
        .ok()?;

    let new_interesting = rest
        .split("new interesting: ")
        .nth(1)?
        .split(' ')
        .next()?
        .parse::<u64>()
        .ok()?;

    let total_corpus = rest
        .split("total: ")
        .nth(1)?
        .trim_end_matches(')')
        .trim()
        .parse::<u64>()
        .ok()?;

    Some((execs, per_sec, new_interesting, total_corpus))
}

/// Parses a `fuzz: elapsed: 6s, gathering baseline coverage: 12/22 completed` line.
fn parse_baseline(line: &str) -> Option<(u64, u64)> {
    let (_, coverage) = line.split_once("gathering baseline coverage:")?;
    let (completed_str, total_rest) = coverage.trim().split_once('/')?;
    let completed = completed_str.trim().parse::<u64>().ok()?;
    let total = total_rest.split_whitespace().next()?.parse::<u64>().ok()?;
    Some((completed, total))
}

#[cfg(test)]
mod tests {
    use super::*;
    use arena_core::manifest::Language;
    use arena_core::protocol::WorkerState;

    fn mock_telemetry() -> WorkerTelemetry {
        WorkerTelemetry {
            worker_id: "w1".into(),
            host_id: "h1".into(),
            target_id: "t1".into(),
            lane_id: "l1".into(),
            engine: EngineKind::GoFuzz,
            language: Language::Go,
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

    fn mock_target(name: &str) -> TargetSpec {
        TargetSpec {
            id: "t1".into(),
            name: name.into(),
            language: Language::Go,
            harness_path: "harness.go".into(),
            binary_path: None,
            corpus_dir: "corpus".into(),
            dict_path: None,
            source_files: vec![],
            lanes: vec![],
            static_reachability: None,
            static_blockers: vec![],
        }
    }

    fn mock_lane() -> LaneSpec {
        LaneSpec {
            id: "default".into(),
            engine: EngineKind::GoFuzz,
            sanitizer: "none".into(),
            binary_path: None,
            extra_args: vec!["-extra".into()],
        }
    }

    #[test]
    fn engine_kind_is_go_fuzz() {
        assert_eq!(GoFuzzAdapter.engine_kind(), EngineKind::GoFuzz);
    }

    #[test]
    fn build_command_prefixes_fuzz_fn() {
        let invocation = GoFuzzAdapter
            .build_command(&mock_target("Target"), &mock_lane(), &BwrapConfig::default(), 30)
            .expect("command should build");

        assert_eq!(invocation.inner_argv[0], "go");
        assert!(invocation.inner_argv.contains(&"-fuzz=^FuzzTarget$".to_string()));
        assert!(invocation.inner_argv.contains(&"-fuzztime=30s".to_string()));
        assert!(invocation.inner_argv.contains(&"-extra".to_string()));
        assert_eq!(invocation.inner_argv.last(), Some(&".".to_string()));
        assert_eq!(invocation.extra_env.len(), 4);
        assert!(invocation.afl_stats_path.is_none());
    }

    #[test]
    fn build_command_leaves_existing_fuzz_fn() {
        let invocation = GoFuzzAdapter
            .build_command(&mock_target("FuzzAlready"), &mock_lane(), &BwrapConfig::default(), 0)
            .expect("command should build");

        assert!(invocation.inner_argv.contains(&"-fuzz=^FuzzAlready$".to_string()));
        assert!(!invocation.inner_argv.iter().any(|a| a.contains("fuzztime")));
    }

    #[test]
    fn parse_ticker_line() {
        let adapter = GoFuzzAdapter;
        let mut state = mock_telemetry();
        let line = "fuzz: elapsed: 3s, execs: 142310 (47436/sec), new interesting: 18 (total: 22)";

        let event = adapter.parse_log_line(line, &mut state);

        assert_eq!(event, Some(EngineEvent::MetricsUpdated));
        assert_eq!(state.total_execs, 142310);
        assert_eq!(state.execs_per_sec, 47436.0);
        assert_eq!(state.corpus_count, 22);
        assert_eq!(state.cov_edges, 22);
    }

    #[test]
    fn parse_baseline_line() {
        let adapter = GoFuzzAdapter;
        let mut state = mock_telemetry();
        let line = "fuzz: elapsed: 6s, gathering baseline coverage: 12/22 completed";

        let event = adapter.parse_log_line(line, &mut state);

        assert_eq!(event, Some(EngineEvent::MetricsUpdated));
        assert_eq!(state.cov_edges, 12);
    }

    #[test]
    fn parse_crash_path() {
        let adapter = GoFuzzAdapter;
        let mut state = mock_telemetry();
        let line = "Failing input written to testdata/fuzz/FuzzTarget/crash_123";

        let event = adapter.parse_log_line(line, &mut state);

        match event {
            Some(EngineEvent::Crash { artifact_path, .. }) => {
                assert_eq!(artifact_path, Some(PathBuf::from("testdata/fuzz/FuzzTarget/crash_123")));
            }
            other => panic!("expected crash with path, got {other:?}"),
        }
    }

    #[test]
    fn parse_crash_panic() {
        let adapter = GoFuzzAdapter;
        let mut state = mock_telemetry();
        let line = "panic: runtime error: index out of range";

        let event = adapter.parse_log_line(line, &mut state);

        match event {
            Some(EngineEvent::Crash { artifact_path, summary }) => {
                assert_eq!(artifact_path, None);
                assert!(summary.contains("panic:"));
            }
            other => panic!("expected crash from panic, got {other:?}"),
        }
    }

    #[test]
    fn parse_crash_fail() {
        let adapter = GoFuzzAdapter;
        let mut state = mock_telemetry();
        let line = "--- FAIL: FuzzTarget";

        let event = adapter.parse_log_line(line, &mut state);

        match event {
            Some(EngineEvent::Crash { artifact_path, .. }) => assert_eq!(artifact_path, None),
            other => panic!("expected crash from FAIL, got {other:?}"),
        }
    }

    #[test]
    fn parse_ignores_unrelated_lines() {
        let adapter = GoFuzzAdapter;
        let mut state = mock_telemetry();
        assert!(adapter.parse_log_line("ok  \tarena/example\t 0.312s", &mut state).is_none());
    }
}
