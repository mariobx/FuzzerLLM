#![forbid(unsafe_code)]

use std::path::PathBuf;

use arena_core::manifest::{LaneSpec, TargetSpec};
use arena_core::protocol::WorkerTelemetry;

use crate::engines::{EngineEvent, EngineInvocation, FuzzEngineAdapter};
use crate::sandbox::{find_binary, BwrapConfig, RunnerError};

/// Parses a percentage string like `"98.75%"` into a `f64`.
///
/// Returns `None` if the string is malformed or does not end with `%`.
fn parse_pct(s: &str) -> Option<f64> {
    let trimmed = s.trim();
    let inner = trimmed.strip_suffix('%')?;
    inner.trim().parse::<f64>().ok()
}

/// Parses a `fuzzer_stats` `key : value` line, returning the key and value.
///
/// Returns `None` if the line does not contain a `:` separator.
fn parse_kv(line: &str) -> Option<(&str, &str)> {
    let (k, v) = line.split_once(':')?;
    Some((k.trim(), v.trim()))
}

/// Parses a single StatsD metric line in AFL++ format.
///
/// Expects the shape `<metric_name>:<value>|<type>[|#<tags>]`.
/// The metric name may contain dots (e.g. `afl.fuzzing.corpus_count`).
/// The value may have a trailing `%` which is stripped before parsing.
/// Returns the metric name (with any `fuzzing.` prefix stripped) and the
/// parsed `f64` value, or `None` if the line is malformed.
fn parse_statsd_metric(line: &str) -> Option<(&str, f64)> {
    // Split on '|' FIRST to separate the metric:value part from type/tags.
    // This handles tags like `#engine:afl_pp` that contain colons.
    let (name_value, _rest) = line.split_once('|')?;

    // Now split the name:value part on the FIRST colon.
    let (name, value_str) = name_value.split_once(':')?;

    // Strip the `fuzzing.` prefix if present.
    let metric = name.rsplit('.').next().unwrap_or(name);

    // Strip trailing '%' from the value before parsing.
    let value_str = value_str.trim();
    let value_str = value_str.strip_suffix('%').unwrap_or(value_str);
    let value: f64 = value_str.trim().parse().ok()?;

    Some((metric, value))
}

/// The AFL++ fuzzing engine adapter.
///
/// Builds the `afl-fuzz` invocation, resolves the target binary, and parses
/// AFL++ stdout lines and `fuzzer_stats` / StatsD telemetry.
pub struct AflPpAdapter;

impl AflPpAdapter {
    /// The fixed set of environment variables AFL++ needs to run headless.
    fn base_env() -> Vec<(String, String)> {
        vec![
            ("AFL_NO_UI".to_string(), "1".to_string()),
            ("AFL_SKIP_CPUFREQ".to_string(), "1".to_string()),
            (
                "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES".to_string(),
                "1".to_string(),
            ),
            ("AFL_AUTORESUME".to_string(), "1".to_string()),
            ("AFL_STATSD".to_string(), "1".to_string()),
            ("AFL_STATSD_HOST".to_string(), "127.0.0.1".to_string()),
            ("AFL_STATSD_PORT".to_string(), "8125".to_string()),
        ]
    }
}

impl Default for AflPpAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl AflPpAdapter {
    /// Creates a new adapter instance.
    pub fn new() -> Self {
        AflPpAdapter
    }
}

impl FuzzEngineAdapter for AflPpAdapter {
    fn engine_kind(&self) -> arena_core::manifest::EngineKind {
        arena_core::manifest::EngineKind::AflPp
    }

    fn build_command(
        &self,
        target: &TargetSpec,
        lane: &LaneSpec,
        cfg: &BwrapConfig,
        duration_secs: u64,
    ) -> Result<EngineInvocation, RunnerError> {
        let afl_fuzz = find_binary("afl-fuzz")
            .ok_or_else(|| RunnerError::ToolchainUnavailable("afl-fuzz".to_string()))?;

        let binary_path = lane
            .binary_path
            .as_ref()
            .or(target.binary_path.as_ref())
            .ok_or_else(|| RunnerError::ToolchainUnavailable("afl-fuzz".to_string()))?;

        let mut inner_argv: Vec<String> = vec![
            afl_fuzz.to_string_lossy().to_string(),
            "-i".to_string(),
            "/corpus".to_string(),
            "-o".to_string(),
            "/work/afl-out".to_string(),
            "-m".to_string(),
            "none".to_string(),
        ];

        if duration_secs > 0 {
            inner_argv.push("-V".to_string());
            inner_argv.push(duration_secs.to_string());
        }

        if target.dict_path.is_some() {
            inner_argv.push("-x".to_string());
            inner_argv.push("/work/fuzz.dict".to_string());
        }

        inner_argv.extend(lane.extra_args.iter().cloned());

        inner_argv.push("--".to_string());
        inner_argv.push("/work/fuzzer_bin".to_string());
        inner_argv.push("@@".to_string());

        let mut extra_env = Self::base_env();
        for arg in &lane.extra_args {
            if let Some((k, v)) = arg.split_once('=') {
                if !k.is_empty() {
                    extra_env.push((k.to_string(), v.to_string()));
                }
            }
        }

        let mut extra_ro_binds = vec![(
            binary_path.clone(),
            PathBuf::from("/work/fuzzer_bin"),
        )];
        if let Some(dict_path) = target.dict_path.as_ref() {
            extra_ro_binds.push((dict_path.clone(), PathBuf::from("/work/fuzz.dict")));
        }

        let afl_stats_path = Some(cfg.work_dir_rw.join("afl-out/default/fuzzer_stats"));

        Ok(EngineInvocation {
            inner_argv,
            extra_env,
            extra_ro_binds,
            afl_stats_path,
        })
    }

    fn parse_log_line(
        &self,
        line: &str,
        state: &mut WorkerTelemetry,
    ) -> Option<EngineEvent> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }

        if let Some((key, value)) = parse_kv(trimmed) {
            match key {
                "execs_done" => {
                    if let Ok(v) = value.parse::<u64>() {
                        state.total_execs = v;
                    }
                }
                "execs_per_sec" => {
                    if let Ok(v) = value.parse::<f64>() {
                        state.execs_per_sec = v;
                    }
                }
                "corpus_count" | "paths_total" => {
                    if let Ok(v) = value.parse::<u64>() {
                        state.corpus_count = v;
                    }
                }
                "saved_crashes" => {
                    if let Ok(v) = value.parse::<u64>() {
                        if v > 0 {
                            return Some(EngineEvent::Crash {
                                artifact_path: None,
                                summary: format!("AFL++ reported {v} saved crash(es)"),
                            });
                        }
                    }
                }
                "saved_hangs" | "unique_hangs" => {
                    if let Ok(v) = value.parse::<u64>() {
                        state.timeout_count = v;
                    }
                }
                "stability" => {
                    if let Some(v) = parse_pct(value) {
                        state.stability_pct = v;
                    }
                }
                "edges_found" => {
                    if let Ok(v) = value.parse::<u64>() {
                        state.cov_edges = v;
                    }
                }
                _ => {}
            }
        }

        if trimmed.contains("saved crashes") {
            return Some(EngineEvent::MetricsUpdated);
        }

        if trimmed.contains("FATAL") || trimmed.contains("PROGRAM ABORT") {
            return Some(EngineEvent::Oom);
        }

        if trimmed.contains("Program aborted") || trimmed.contains("ABORT") {
            return Some(EngineEvent::Oom);
        }

        if trimmed.contains("timed out") || trimmed.contains("timeout") {
            return Some(EngineEvent::Timeout);
        }

        None
    }
}

/// Parses standard AFL++ `fuzzer_stats` `key : value` lines into `state`.
///
/// Returns `true` if the `saved_crashes` key was present and updated the
/// telemetry, otherwise `false`.
pub fn parse_fuzzer_stats(content: &str, state: &mut WorkerTelemetry) -> bool {
    let mut saw_crashes = false;

    let mut edges_found: Option<u64> = None;
    let mut bitmap_cvg: Option<f64> = None;
    let mut total_tmout: Option<u64> = None;
    let mut pending_favs: Option<u64> = None;

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((key, value)) = parse_kv(trimmed) else {
            continue;
        };

        match key {
            "execs_done" => {
                if let Ok(v) = value.parse::<u64>() {
                    state.total_execs = v;
                }
            }
            "execs_per_sec" => {
                if let Ok(v) = value.parse::<f64>() {
                    state.execs_per_sec = v;
                }
            }
            "corpus_count" | "paths_total" => {
                if let Ok(v) = value.parse::<u64>() {
                    state.corpus_count = v;
                }
            }
            "edges_found" => {
                if let Ok(v) = value.parse::<u64>() {
                    edges_found = Some(v);
                }
            }
            "total_edges" => {
                if edges_found.is_none() {
                    let _ = value.parse::<f64>();
                }
            }
            "bitmap_cvg" => {
                if let Some(pct) = parse_pct(value) {
                    bitmap_cvg = Some(pct);
                }
            }
            "stability" => {
                if let Some(v) = parse_pct(value) {
                    state.stability_pct = v;
                }
            }
            "saved_hangs" | "unique_hangs" => {
                if let Ok(v) = value.parse::<u64>() {
                    state.timeout_count = v;
                }
            }
            "saved_crashes" => {
                if let Ok(v) = value.parse::<u64>() {
                    if v > 0 {
                        saw_crashes = true;
                    }
                }
            }
            "total_tmout" => {
                if let Ok(v) = value.parse::<u64>() {
                    total_tmout = Some(v);
                }
            }
            "pending_favs" => {
                if let Ok(v) = value.parse::<u64>() {
                    pending_favs = Some(v);
                }
            }
            _ => {}
        }
    }

    if let Some(found) = edges_found {
        state.cov_edges = found;
    } else if let Some(pct) = bitmap_cvg {
        // Derive cov_edges from bitmap coverage percentage.
        let derived = (pct / 100.0 * 1_000_000.0).round() as u64;
        state.cov_edges = derived;
    }

    if let Some(favs) = pending_favs {
        state.features = favs;
    }
    if let Some(tmout) = total_tmout {
        state.features = tmout;
    }

    saw_crashes
}

/// Polls an AFL++ `fuzzer_stats` file on disk, updating `state` and returning
/// the current `saved_crashes` count if the file exists and was readable.
pub fn poll_fuzzer_stats_file(
    stats_path: &std::path::Path,
    state: &mut WorkerTelemetry,
) -> Option<u64> {
    let content = std::fs::read_to_string(stats_path).ok()?;
    let _ = parse_fuzzer_stats(&content, state);
    let mut saved_crashes: u64 = 0;
    for line in content.lines() {
        if let Some(("saved_crashes", val)) = parse_kv(line.trim()) {
            if let Ok(v) = val.parse::<u64>() {
                saved_crashes = v;
            }
        }
    }
    Some(saved_crashes)
}


/// Parses newline-separated StatsD metric lines in AFL++ format.
///
/// Recognizes `<metric_name>:<value>|<type>[|#<tags>]` lines.
/// Returns the count of recognized metrics parsed.
pub fn parse_statsd_packet(packet: &str, state: &mut WorkerTelemetry) -> usize {
    let mut count = 0usize;

    for line in packet.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((metric, value)) = parse_statsd_metric(trimmed) else {
            continue;
        };

        match metric {
            "execs_per_sec" => {
                state.execs_per_sec = value;
                count += 1;
            }
            "execs_done" => {
                state.total_execs = value.round() as u64;
                count += 1;
            }
            "corpus_count" => {
                state.corpus_count = value.round() as u64;
                count += 1;
            }
            "edges_found" => {
                if state.cov_edges == 0 {
                    state.cov_edges = value.round() as u64;
                }
                count += 1;
            }
            "bitmap_cvg" => {
                if state.cov_edges == 0 {
                    state.cov_edges = (value * 10_000.0).round() as u64;
                }
                count += 1;
            }
            "stability" => {
                state.stability_pct = value;
                count += 1;
            }
            "saved_hangs" => {
                state.timeout_count = value.round() as u64;
                count += 1;
            }
            "total_tmout" | "pending_favs" => {
                state.features = value.round() as u64;
                count += 1;
            }
            _ => {}
        }
    }

    count
}

/// Binds a UDP socket for receiving AFL++ StatsD datagrams.
///
/// Returns the local bound address. The returned `SocketAddr` can be published
/// so the fuzzer can be configured to send to it. A background task forwards
/// every received datagram to `tx` until the channel is dropped.
pub async fn spawn_statsd_listener(
    bind_addr: &str,
    tx: tokio::sync::mpsc::Sender<String>,
) -> Result<std::net::SocketAddr, crate::sandbox::RunnerError> {
    let socket = tokio::net::UdpSocket::bind(bind_addr)
        .await
        .map_err(RunnerError::Io)?;

    let local = socket.local_addr().map_err(RunnerError::Io)?;

    tokio::spawn(async move {
        let mut buf = [0u8; 65_535];
        while let Ok((len, _peer)) = socket.recv_from(&mut buf).await {
            let msg = match std::str::from_utf8(&buf[..len]) {
                Ok(s) => s.to_string(),
                Err(_) => continue,
            };
            if tx.send(msg).await.is_err() {
                break;
            }
        }
    });

    Ok(local)
}

#[cfg(test)]
mod tests {
    use super::*;
    use arena_core::manifest::{EngineKind, Language};
    use arena_core::protocol::WorkerState;

    fn sample_telemetry() -> WorkerTelemetry {
        WorkerTelemetry {
            worker_id: "w1".into(),
            host_id: "h1".into(),
            target_id: "t1".into(),
            lane_id: "l1".into(),
            engine: EngineKind::AflPp,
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
            stability_pct: 0.0,
            oom_count: 0,
            timeout_count: 0,
            leak_count: 0,
        }
    }

    #[test]
    fn parses_fuzzer_stats_core_fields() {
        let content = "\
# fuzzing seconds: 120
execs_done : 1234567
execs_per_sec : 10288.05
corpus_count : 342
paths_total : 342
paths_checked : 342
edges_found : 4521
total_edges : 10720
bitmap_cvg : 42.15%
stability : 98.75%
saved_crashes : 3
saved_hangs : 1
";
        let mut state = sample_telemetry();
        let saw = parse_fuzzer_stats(content, &mut state);

        assert!(saw, "should report crashes seen");
        assert_eq!(state.total_execs, 1_234_567);
        assert_eq!(state.execs_per_sec, 10288.05);
        assert_eq!(state.corpus_count, 342);
        assert_eq!(state.cov_edges, 4521);
        assert_eq!(state.stability_pct, 98.75);
        assert_eq!(state.oom_count, 0);
        assert_eq!(state.timeout_count, 1);
    }

    #[test]
    fn derives_cov_edges_from_bitmap_cvg_when_edges_absent() {
        let content = "\
execs_done : 100
corpus_count : 5
bitmap_cvg : 10.00%
";
        let mut state = sample_telemetry();
        let saw = parse_fuzzer_stats(content, &mut state);

        assert!(!saw);
        assert_eq!(state.cov_edges, 100_000);
    }

    #[test]
    fn preserves_other_fields_on_partial_update() {
        let mut state = sample_telemetry();
        state.total_execs = 999;
        state.corpus_count = 77;

        let content = "execs_done : 50\n";
        parse_fuzzer_stats(content, &mut state);

        assert_eq!(state.total_execs, 50);
        assert_eq!(state.corpus_count, 77, "corpus_count must be preserved");
        assert_eq!(state.total_execs, 50);
    }

    #[test]
    fn parses_statsd_multi_line() {
        let packet = "\
fuzzing.execs_per_sec:14250.5|g
fuzzing.execs_done:987654|g
fuzzing.corpus_count:88|g
fuzzing.edges_found:3210|g
fuzzing.stability:99.20%|g
fuzzing.saved_hangs:2|g
";
        let mut state = sample_telemetry();
        let count = parse_statsd_packet(packet, &mut state);

        assert_eq!(count, 6);
        assert_eq!(state.execs_per_sec, 14250.5);
        assert_eq!(state.total_execs, 987_654);
        assert_eq!(state.corpus_count, 88);
        assert_eq!(state.cov_edges, 3210);
        assert_eq!(state.stability_pct, 99.20);
        assert_eq!(state.timeout_count, 2);
    }

    #[test]
    fn parses_statsd_tagged_metrics() {
        let packet = "\
afl.fuzzing.corpus_count:120|g|#engine:afl_pp
fuzzing.execs_per_sec:5000.0|g|#host=h1
fuzzing.bitmap_cvg:25.50|g|#
";
        let mut state = sample_telemetry();
        let count = parse_statsd_packet(packet, &mut state);

        assert_eq!(count, 3);
        assert_eq!(state.corpus_count, 120);
        assert_eq!(state.execs_per_sec, 5000.0);
        assert_eq!(state.cov_edges, 255_000);
    }

    #[test]
    fn statsd_bitmap_cvg_only_when_cov_zero() {
        let packet = "fuzzing.bitmap_cvg:50.00|g\n";
        let mut state = sample_telemetry();
        parse_statsd_packet(packet, &mut state);
        assert_eq!(state.cov_edges, 500_000);

        // Second packet should not overwrite non-zero cov_edges.
        let packet2 = "fuzzing.bitmap_cvg:75.00|g\n";
        parse_statsd_packet(packet2, &mut state);
        assert_eq!(state.cov_edges, 500_000);
    }

    #[test]
    fn ignores_non_fuzzing_metrics() {
        let packet = "\
server.timers.gauge:1|g
fluentd.input.bytes:100|b
fuzzing.execs_done:42|g
";
        let mut state = sample_telemetry();
        let count = parse_statsd_packet(packet, &mut state);
        assert_eq!(count, 1);
        assert_eq!(state.total_execs, 42);
    }

    #[test]
    fn parse_log_line_detects_events() {
        let adapter = AflPpAdapter::new();
        let mut state = sample_telemetry();

        assert!(matches!(
            adapter.parse_log_line("saved crashes: 3", &mut state),
            Some(EngineEvent::MetricsUpdated)
        ));
        assert!(matches!(
            adapter.parse_log_line("FATAL: AFL fuzzing error", &mut state),
            Some(EngineEvent::Oom)
        ));
        assert!(matches!(
            adapter.parse_log_line("Program timed out", &mut state),
            Some(EngineEvent::Timeout)
        ));
        assert!(adapter.parse_log_line("execs_done : 5", &mut state).is_none());
    }

    #[tokio::test]
    async fn live_loopback_statsd_listener() {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(16);

        let addr = spawn_statsd_listener("127.0.0.1:0", tx)
            .await
            .expect("bind loopback");

        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("client bind");
        socket
            .send_to(b"fuzzing.execs_done:1234|g\nfuzzing.corpus_count:9|g\n", addr)
            .await
            .expect("send");

        let msg = rx.recv().await.expect("recv datagram");
        assert!(msg.contains("fuzzing.execs_done:1234"));

        let mut state = sample_telemetry();
        let count = parse_statsd_packet(&msg, &mut state);
        assert_eq!(count, 2);
        assert_eq!(state.total_execs, 1234);
        assert_eq!(state.corpus_count, 9);
    }

    #[test]
    fn test_poll_fuzzer_stats_file_reports_crashes_without_oom() {
        let dir = std::env::temp_dir().join(format!("aflpp_poll_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("fuzzer_stats");
        std::fs::write(&path, "saved_crashes        : 2\n").unwrap();
        let mut state = WorkerTelemetry::default();
        assert_eq!(poll_fuzzer_stats_file(&path, &mut state), Some(2));
        assert_eq!(state.oom_count, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
