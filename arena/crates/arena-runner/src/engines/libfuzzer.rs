#![forbid(unsafe_code)]

use std::path::PathBuf;

use arena_core::manifest::{EngineKind, LaneSpec, TargetSpec};
use arena_core::protocol::{WorkerState, WorkerTelemetry};
use crate::engines::{EngineEvent, EngineInvocation, FuzzEngineAdapter};
use crate::sandbox::{BwrapConfig, RunnerError};

/// Adapter for the C/C++ libFuzzer engine.
pub struct LibFuzzerAdapter;

impl FuzzEngineAdapter for LibFuzzerAdapter {
    fn engine_kind(&self) -> EngineKind {
        EngineKind::LibFuzzer
    }

    fn build_command(
        &self,
        target: &TargetSpec,
        lane: &LaneSpec,
        cfg: &BwrapConfig,
        duration_secs: u64,
    ) -> Result<EngineInvocation, RunnerError> {
        let binary_path = lane
            .binary_path
            .as_ref()
            .or(target.binary_path.as_ref())
            .ok_or_else(|| {
                RunnerError::InvalidConfig(
                    "libfuzzer: no binary_path specified in lane or target".to_string(),
                )
            })?;

        if !binary_path.exists() {
            return Err(RunnerError::InvalidConfig(format!(
                "libfuzzer: binary not found at {}",
                binary_path.display()
            )));
        }

        let mut extra_ro_binds: Vec<(PathBuf, PathBuf)> = Vec::new();
        extra_ro_binds.push((binary_path.clone(), PathBuf::from("/work/fuzzer_bin")));

        let dict_path = target.dict_path.as_ref();
        if let Some(dp) = dict_path {
            if dp.exists() {
                extra_ro_binds.push((dp.clone(), PathBuf::from("/work/fuzz.dict")));
            }
        }

        let mut inner_argv: Vec<String> = Vec::new();
        inner_argv.push("/work/fuzzer_bin".to_string());
        inner_argv.push("/corpus".to_string());
        inner_argv.push("-artifact_prefix=/crashes/".to_string());
        inner_argv.push(format!("-rss_limit_mb={}", cfg.limits.mem_limit_mb));
        inner_argv.push("-print_final_stats=1".to_string());
        inner_argv.push("-detect_leaks=0".to_string());

        if duration_secs > 0 {
            inner_argv.push(format!("-max_total_time={}", duration_secs));
        }

        if let Some(dp) = dict_path {
            if dp.exists() {
                inner_argv.push("-dict=/work/fuzz.dict".to_string());
            }
        }

        for arg in &lane.extra_args {
            inner_argv.push(arg.clone());
        }

        let extra_env: Vec<(String, String)> = vec![
            (
                "ASAN_OPTIONS".to_string(),
                "detect_leaks=0:symbolize=1:abort_on_error=1".to_string(),
            ),
            (
                "UBSAN_OPTIONS".to_string(),
                "print_stacktrace=1:halt_on_error=1".to_string(),
            ),
        ];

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
        parse_libfuzzer_line(line, state)
    }
}

/// Parses a single line of libFuzzer output, updating the telemetry state
/// in place and returning an event if the line is significant.
///
/// This helper is reusable by other adapters (Atheris, Rust cargo-fuzz,
/// Jazzer.js, Kotlin Jazzer, Swift) that share the same libFuzzer output
/// format.
pub fn parse_libfuzzer_line(line: &str, state: &mut WorkerTelemetry) -> Option<EngineEvent> {
    if line.contains("ERROR: libFuzzer: out-of-memory") {
        state.oom_count += 1;
        return Some(EngineEvent::Oom);
    }

    if line.contains("ERROR: libFuzzer: timeout") {
        state.timeout_count += 1;
        return Some(EngineEvent::Timeout);
    }

    if line.contains("ERROR: LeakSanitizer:")
        || line.contains("SUMMARY: AddressSanitizer: detected memory leaks")
    {
        state.leak_count += 1;
        return Some(EngineEvent::Leak);
    }

    if let Some(rest) = line.strip_prefix("Test unit written to ") {
        let path = rest.trim();
        state.state = WorkerState::Crashed;
        return Some(EngineEvent::Crash {
            artifact_path: Some(PathBuf::from(path)),
            summary: line.to_string(),
        });
    }

    if line.contains("ERROR: AddressSanitizer:")
        || line.contains("SUMMARY: libFuzzer: deadly signal")
        || line.contains("runtime error:")
    {
        state.state = WorkerState::Crashed;
        return Some(EngineEvent::Crash {
            artifact_path: None,
            summary: line.to_string(),
        });
    }

    if line.starts_with('#') {
        let after_hash = line.trim_start_matches('#');
        let tokens: Vec<&str> = after_hash.split_whitespace().collect();
        if tokens.is_empty() {
            return None;
        }
        let total_execs: u64 = tokens[0].parse().ok()?;

        let mut cov_edges: Option<u64> = None;
        let mut features: Option<u64> = None;
        let mut corpus_count: Option<u64> = None;
        let mut corpus_bytes: Option<u64> = None;
        let mut execs_per_sec: Option<f64> = None;
        let mut rss_mb: Option<f64> = None;

        let mut i = 1;
        while i < tokens.len() {
            let token = tokens[i];
            if token == "cov:" {
                if i + 1 < tokens.len() {
                    cov_edges = tokens[i + 1].parse().ok();
                }
            } else if token == "ft:" {
                if i + 1 < tokens.len() {
                    features = tokens[i + 1].parse().ok();
                }
            } else if token == "corp:" {
                if i + 1 < tokens.len() {
                    let val = tokens[i + 1];
                    if let Some(slash_pos) = val.find('/') {
                        let count_str = &val[..slash_pos];
                        let bytes_str = &val[slash_pos + 1..];
                        corpus_count = count_str.parse().ok();
                        corpus_bytes = parse_size_with_unit(bytes_str);
                    }
                }
            } else if token == "exec/s:" {
                if i + 1 < tokens.len() {
                    execs_per_sec = tokens[i + 1].parse().ok();
                }
            } else if token == "rss:" {
                if i + 1 < tokens.len() {
                    let val = tokens[i + 1];
                    rss_mb = parse_rss_mb(val);
                }
            } else if let Some(val) = token.strip_prefix("cov:") {
                cov_edges = val.parse().ok();
            } else if let Some(val) = token.strip_prefix("ft:") {
                features = val.parse().ok();
            } else if let Some(val) = token.strip_prefix("corp:") {
                if let Some(slash_pos) = val.find('/') {
                    let count_str = &val[..slash_pos];
                    let bytes_str = &val[slash_pos + 1..];
                    corpus_count = count_str.parse().ok();
                    corpus_bytes = parse_size_with_unit(bytes_str);
                }
            } else if let Some(val) = token.strip_prefix("exec/s:") {
                execs_per_sec = val.parse().ok();
            } else if let Some(val) = token.strip_prefix("rss:") {
                rss_mb = parse_rss_mb(val);
            }
            i += 1;
        }

        state.total_execs = total_execs;
        if let Some(v) = cov_edges {
            state.cov_edges = v;
        }
        if let Some(v) = features {
            state.features = v;
        }
        if let Some(v) = corpus_count {
            state.corpus_count = v;
        }
        if let Some(v) = corpus_bytes {
            state.corpus_bytes = v;
        }
        if let Some(v) = execs_per_sec {
            state.execs_per_sec = v;
        }
        if let Some(v) = rss_mb {
            state.rss_mb = v;
        }

        return Some(EngineEvent::MetricsUpdated);
    }

    None
}

/// Parses a size string with optional unit suffix (b, Kb, Mb, Gb) into bytes.
fn parse_size_with_unit(s: &str) -> Option<u64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }

    let lower = s.to_ascii_lowercase();
    if let Some(num_part) = lower.strip_suffix("gb") {
        let num: f64 = num_part.parse().ok()?;
        return Some((num * 1024.0 * 1024.0 * 1024.0) as u64);
    }
    if let Some(num_part) = lower.strip_suffix("mb") {
        let num: f64 = num_part.parse().ok()?;
        return Some((num * 1024.0 * 1024.0) as u64);
    }
    if let Some(num_part) = lower.strip_suffix("kb") {
        let num: f64 = num_part.parse().ok()?;
        return Some((num * 1024.0) as u64);
    }
    if let Some(num_part) = lower.strip_suffix('b') {
        let num: u64 = num_part.parse().ok()?;
        return Some(num);
    }

    s.parse().ok()
}

/// Parses an RSS value like "12.5Mb" or "128MB" into a float in MB.
fn parse_rss_mb(s: &str) -> Option<f64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    if let Some(num_part) = lower.strip_suffix("mb") {
        return num_part.parse().ok();
    }
    if let Some(num_part) = lower.strip_suffix("gb") {
        let num: f64 = num_part.parse().ok()?;
        return Some(num * 1024.0);
    }
    if let Some(num_part) = lower.strip_suffix("kb") {
        let num: f64 = num_part.parse().ok()?;
        return Some(num / 1024.0);
    }
    s.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use arena_core::manifest::{EngineKind, Language};
    use crate::sandbox::SandboxLimits;

    fn make_state() -> WorkerTelemetry {
        WorkerTelemetry {
            worker_id: "w1".into(),
            host_id: "h1".into(),
            target_id: "t1".into(),
            lane_id: "l1".into(),
            engine: EngineKind::LibFuzzer,
            language: Language::C,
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

    fn make_target() -> TargetSpec {
        TargetSpec {
            id: "t1".into(),
            name: "Test Target".into(),
            language: Language::C,
            harness_path: PathBuf::from("harness.c"),
            binary_path: Some(PathBuf::from("/tmp/test_fuzzer")),
            corpus_dir: PathBuf::from("corpus"),
            dict_path: None,
            source_files: vec![],
            lanes: vec![],
            static_reachability: None,
            static_blockers: vec![],
        }
    }

    fn make_lane() -> LaneSpec {
        LaneSpec {
            id: "l1".into(),
            engine: EngineKind::LibFuzzer,
            sanitizer: "asan".into(),
            binary_path: None,
            extra_args: vec![],
        }
    }

    fn make_cfg() -> BwrapConfig {
        BwrapConfig {
            source_root_ro: PathBuf::from("/src"),
            work_dir_rw: PathBuf::from("/work"),
            corpus_dir_rw: PathBuf::from("/corpus"),
            crash_dir_rw: PathBuf::from("/crashes"),
            limits: SandboxLimits {
                cpu_threads: 1,
                mem_limit_mb: 4096,
                timeout_secs: 0,
            },
            extra_ro_binds: vec![],
            extra_env: vec![],
        }
    }

    #[test]
    fn test_parse_new_line() {
        let line = "#12345\tNEW    cov: 874 ft: 4567 corp: 142/12Kb lim: 4096 exec/s: 15230 rss: 128Mb";
        let mut state = make_state();
        let event = parse_libfuzzer_line(line, &mut state);

        assert_eq!(event, Some(EngineEvent::MetricsUpdated));
        assert_eq!(state.total_execs, 12345);
        assert_eq!(state.cov_edges, 874);
        assert_eq!(state.features, 4567);
        assert_eq!(state.corpus_count, 142);
        assert_eq!(state.corpus_bytes, 12 * 1024);
        assert!((state.execs_per_sec - 15230.0).abs() < 0.001);
        assert!((state.rss_mb - 128.0).abs() < 0.001);
    }

    #[test]
    fn test_parse_pulse_line() {
        let line = "#262144\tpulse  cov: 901 ft: 4700 corp: 150/15Mb lim: 4096 exec/s: 16000 rss: 210Mb";
        let mut state = make_state();
        let event = parse_libfuzzer_line(line, &mut state);

        assert_eq!(event, Some(EngineEvent::MetricsUpdated));
        assert_eq!(state.total_execs, 262144);
        assert_eq!(state.cov_edges, 901);
        assert_eq!(state.features, 4700);
        assert_eq!(state.corpus_count, 150);
        assert_eq!(state.corpus_bytes, 15 * 1024 * 1024);
        assert!((state.execs_per_sec - 16000.0).abs() < 0.001);
        assert!((state.rss_mb - 210.0).abs() < 0.001);
    }

    #[test]
    fn test_parse_reduce_line() {
        let line = "#4096\tREDUCE cov: 120 ft: 400 corp: 20/800b lim: 4096 exec/s: 4096 rss: 45Mb";
        let mut state = make_state();
        let event = parse_libfuzzer_line(line, &mut state);

        assert_eq!(event, Some(EngineEvent::MetricsUpdated));
        assert_eq!(state.total_execs, 4096);
        assert_eq!(state.cov_edges, 120);
        assert_eq!(state.features, 400);
        assert_eq!(state.corpus_count, 20);
        assert_eq!(state.corpus_bytes, 800);
        assert!((state.execs_per_sec - 4096.0).abs() < 0.001);
        assert!((state.rss_mb - 45.0).abs() < 0.001);
    }

    #[test]
    fn test_corpus_bytes_kb() {
        let line = "#100\tNEW    cov: 10 ft: 20 corp: 5/1Kb lim: 4096 exec/s: 100 rss: 10Mb";
        let mut state = make_state();
        let event = parse_libfuzzer_line(line, &mut state);

        assert_eq!(event, Some(EngineEvent::MetricsUpdated));
        assert_eq!(state.corpus_bytes, 1024);
    }

    #[test]
    fn test_corpus_bytes_mb() {
        let line = "#100\tNEW    cov: 10 ft: 20 corp: 5/2Mb lim: 4096 exec/s: 100 rss: 10Mb";
        let mut state = make_state();
        let event = parse_libfuzzer_line(line, &mut state);

        assert_eq!(event, Some(EngineEvent::MetricsUpdated));
        assert_eq!(state.corpus_bytes, 2 * 1024 * 1024);
    }

    #[test]
    fn test_corpus_bytes_gb() {
        let line = "#100\tNEW    cov: 10 ft: 20 corp: 5/1Gb lim: 4096 exec/s: 100 rss: 10Mb";
        let mut state = make_state();
        let event = parse_libfuzzer_line(line, &mut state);

        assert_eq!(event, Some(EngineEvent::MetricsUpdated));
        assert_eq!(state.corpus_bytes, 1024 * 1024 * 1024);
    }

    #[test]
    fn test_oom_detection() {
        let line = "ERROR: libFuzzer: out-of-memory (crashed program used 4097 MB)";
        let mut state = make_state();
        let event = parse_libfuzzer_line(line, &mut state);

        assert_eq!(event, Some(EngineEvent::Oom));
        assert_eq!(state.oom_count, 1);
    }

    #[test]
    fn test_timeout_detection() {
        let line = "ERROR: libFuzzer: timeout after 10 seconds";
        let mut state = make_state();
        let event = parse_libfuzzer_line(line, &mut state);

        assert_eq!(event, Some(EngineEvent::Timeout));
        assert_eq!(state.timeout_count, 1);
    }

    #[test]
    fn test_leak_detection_leaksanitizer() {
        let line = "ERROR: LeakSanitizer: detected memory leaks";
        let mut state = make_state();
        let event = parse_libfuzzer_line(line, &mut state);

        assert_eq!(event, Some(EngineEvent::Leak));
        assert_eq!(state.leak_count, 1);
    }

    #[test]
    fn test_leak_detection_asan_summary() {
        let line = "SUMMARY: AddressSanitizer: detected memory leaks";
        let mut state = make_state();
        let event = parse_libfuzzer_line(line, &mut state);

        assert_eq!(event, Some(EngineEvent::Leak));
        assert_eq!(state.leak_count, 1);
    }

    #[test]
    fn test_crash_artifact_path() {
        let line = "Test unit written to /crashes/abc123def456";
        let mut state = make_state();
        let event = parse_libfuzzer_line(line, &mut state);

        match event {
            Some(EngineEvent::Crash { artifact_path, summary }) => {
                assert_eq!(artifact_path, Some(PathBuf::from("/crashes/abc123def456")));
                assert_eq!(summary, line);
            }
            _ => panic!("expected Crash event with artifact path"),
        }
        assert_eq!(state.state, WorkerState::Crashed);
    }

    #[test]
    fn test_crash_asan_error() {
        let line = "ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000";
        let mut state = make_state();
        let event = parse_libfuzzer_line(line, &mut state);

        match event {
            Some(EngineEvent::Crash { artifact_path, summary }) => {
                assert_eq!(artifact_path, None);
                assert_eq!(summary, line);
            }
            _ => panic!("expected Crash event"),
        }
        assert_eq!(state.state, WorkerState::Crashed);
    }

    #[test]
    fn test_crash_deadly_signal() {
        let line = "SUMMARY: libFuzzer: deadly signal";
        let mut state = make_state();
        let event = parse_libfuzzer_line(line, &mut state);

        match event {
            Some(EngineEvent::Crash { artifact_path, summary }) => {
                assert_eq!(artifact_path, None);
                assert_eq!(summary, line);
            }
            _ => panic!("expected Crash event"),
        }
        assert_eq!(state.state, WorkerState::Crashed);
    }

    #[test]
    fn test_crash_runtime_error() {
        let line = "runtime error: index out of bounds: the len is 4 but the index is 10";
        let mut state = make_state();
        let event = parse_libfuzzer_line(line, &mut state);

        match event {
            Some(EngineEvent::Crash { artifact_path, summary }) => {
                assert_eq!(artifact_path, None);
                assert_eq!(summary, line);
            }
            _ => panic!("expected Crash event"),
        }
        assert_eq!(state.state, WorkerState::Crashed);
    }

    #[test]
    fn test_non_matching_line_returns_none() {
        let line = "INFO: Seed: 12345";
        let mut state = make_state();
        let event = parse_libfuzzer_line(line, &mut state);
        assert_eq!(event, None);
    }

    #[test]
    fn test_build_command_basic() {
        let adapter = LibFuzzerAdapter;
        let tmp = tempfile::tempdir().unwrap();
        let bin_path = tmp.path().join("test_fuzzer");
        std::fs::write(&bin_path, b"elf").unwrap();

        let mut target = make_target();
        target.binary_path = Some(bin_path.clone());
        let lane = make_lane();
        let cfg = make_cfg();

        let invocation = adapter
            .build_command(&target, &lane, &cfg, 0)
            .expect("build_command should succeed");

        assert_eq!(invocation.inner_argv[0], "/work/fuzzer_bin");
        assert_eq!(invocation.inner_argv[1], "/corpus");
        assert_eq!(invocation.inner_argv[2], "-artifact_prefix=/crashes/");
        assert_eq!(invocation.inner_argv[3], "-rss_limit_mb=4096");
        assert_eq!(invocation.inner_argv[4], "-print_final_stats=1");
        assert!(invocation.inner_argv.iter().any(|a| a == "-detect_leaks=0"));

        assert!(!invocation.inner_argv.iter().any(|a| a.starts_with("-max_total_time")));

        assert!(invocation.extra_env.iter().any(|(k, v)| {
            k == "ASAN_OPTIONS" && v == "detect_leaks=0:symbolize=1:abort_on_error=1"
        }));
        assert!(invocation.extra_env.iter().any(|(k, v)| {
            k == "UBSAN_OPTIONS" && v == "print_stacktrace=1:halt_on_error=1"
        }));

        assert!(invocation.extra_ro_binds.iter().any(|(src, dst)| {
            src == &bin_path && dst == &PathBuf::from("/work/fuzzer_bin")
        }));
    }

    #[test]
    fn test_build_command_with_duration() {
        let adapter = LibFuzzerAdapter;
        let tmp = tempfile::tempdir().unwrap();
        let bin_path = tmp.path().join("test_fuzzer");
        std::fs::write(&bin_path, b"elf").unwrap();

        let mut target = make_target();
        target.binary_path = Some(bin_path);
        let lane = make_lane();
        let cfg = make_cfg();

        let invocation = adapter
            .build_command(&target, &lane, &cfg, 3600)
            .expect("build_command should succeed");

        assert!(invocation.inner_argv.iter().any(|a| a == "-max_total_time=3600"));
    }

    #[test]
    fn test_build_command_with_dict() {
        let adapter = LibFuzzerAdapter;
        let tmp = tempfile::tempdir().unwrap();
        let bin_path = tmp.path().join("test_fuzzer");
        std::fs::write(&bin_path, b"elf").unwrap();

        // Case 1: dict file exists on disk
        let dict_path = tmp.path().join("test.dict");
        std::fs::write(&dict_path, b"dict").unwrap();

        let mut target = make_target();
        target.binary_path = Some(bin_path.clone());
        target.dict_path = Some(dict_path.clone());
        let lane = make_lane();
        let cfg = make_cfg();

        let invocation = adapter
            .build_command(&target, &lane, &cfg, 0)
            .expect("build_command should succeed");

        assert!(invocation.inner_argv.iter().any(|a| a == "-dict=/work/fuzz.dict"));
        assert!(invocation.extra_ro_binds.iter().any(|(src, dst)| {
            src == &dict_path && dst == &PathBuf::from("/work/fuzz.dict")
        }));

        // Case 2: dict file does not exist
        let missing_dict = tmp.path().join("missing.dict");
        let mut target2 = make_target();
        target2.binary_path = Some(bin_path);
        target2.dict_path = Some(missing_dict);
        let lane2 = make_lane();
        let cfg2 = make_cfg();

        let invocation2 = adapter
            .build_command(&target2, &lane2, &cfg2, 0)
            .expect("build_command should succeed");

        assert!(!invocation2.inner_argv.iter().any(|a| a == "-dict=/work/fuzz.dict"));
    }

    #[test]
    fn test_build_command_missing_binary() {
        let adapter = LibFuzzerAdapter;
        let mut target = make_target();
        target.binary_path = None;
        let lane = make_lane();
        let cfg = make_cfg();

        let result = adapter.build_command(&target, &lane, &cfg, 0);
        assert!(result.is_err());
        match result {
            Err(RunnerError::InvalidConfig(msg)) => {
                assert!(msg.contains("no binary_path"), "error should mention missing binary_path: {msg}");
            }
            _ => panic!("expected InvalidConfig error"),
        }
    }

    #[test]
    fn test_build_command_lane_binary_override() {
        let adapter = LibFuzzerAdapter;
        let mut target = make_target();
        target.binary_path = Some(PathBuf::from("/tmp/target_bin"));
        let lane = LaneSpec {
            id: "l1".into(),
            engine: EngineKind::LibFuzzer,
            sanitizer: "asan".into(),
            binary_path: Some(PathBuf::from("/tmp/lane_bin")),
            extra_args: vec![],
        };
        let cfg = make_cfg();

        let result = adapter.build_command(&target, &lane, &cfg, 0);
        assert!(result.is_err());
        match result {
            Err(RunnerError::InvalidConfig(msg)) => {
                assert!(msg.contains("binary not found"), "error should mention binary not found: {msg}");
            }
            _ => panic!("expected InvalidConfig error"),
        }
    }

    #[test]
    fn test_build_command_extra_args() {
        let adapter = LibFuzzerAdapter;
        let target = make_target();
        let lane = LaneSpec {
            id: "l1".into(),
            engine: EngineKind::LibFuzzer,
            sanitizer: "asan".into(),
            binary_path: None,
            extra_args: vec!["-use_temp_dir=1".into(), "-only_ascii=1".into()],
        };
        let cfg = make_cfg();

        let result = adapter.build_command(&target, &lane, &cfg, 0);
        assert!(result.is_err());
    }

    #[test]
    fn test_engine_kind() {
        let adapter = LibFuzzerAdapter;
        assert_eq!(adapter.engine_kind(), EngineKind::LibFuzzer);
    }

    #[test]
    fn test_parse_fractional_rss() {
        let line = "#100\tNEW    cov: 10 ft: 20 corp: 5/100b lim: 4096 exec/s: 100 rss: 12.5Mb";
        let mut state = make_state();
        let event = parse_libfuzzer_line(line, &mut state);

        assert_eq!(event, Some(EngineEvent::MetricsUpdated));
        assert!((state.rss_mb - 12.5).abs() < 0.001);
    }

    #[test]
    fn test_parse_fractional_execs_per_sec() {
        let line = "#100\tNEW    cov: 10 ft: 20 corp: 5/100b lim: 4096 exec/s: 1234.5 rss: 10Mb";
        let mut state = make_state();
        let event = parse_libfuzzer_line(line, &mut state);

        assert_eq!(event, Some(EngineEvent::MetricsUpdated));
        assert!((state.execs_per_sec - 1234.5).abs() < 0.001);
    }
}
