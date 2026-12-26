#![forbid(unsafe_code)]

use arena_core::manifest::{EngineKind, LaneSpec, TargetSpec};
use arena_core::protocol::WorkerTelemetry;

use crate::engines::{EngineEvent, EngineInvocation, FuzzEngineAdapter};
use crate::sandbox::{BwrapConfig, RunnerError};

/// Adapter for the Jazzer JVM fuzzer used to fuzz Kotlin targets.
pub struct KotlinFuzzAdapter;

impl FuzzEngineAdapter for KotlinFuzzAdapter {
    fn engine_kind(&self) -> EngineKind {
        EngineKind::KotlinJazzer
    }

    fn build_command(
        &self,
        target: &TargetSpec,
        lane: &LaneSpec,
        cfg: &BwrapConfig,
        duration_secs: u64,
    ) -> Result<EngineInvocation, RunnerError> {
        let mut extra_ro_binds: Vec<(std::path::PathBuf, std::path::PathBuf)> = Vec::new();

        let has_binary_path = lane
            .binary_path
            .as_ref()
            .or(target.binary_path.as_ref())
            .is_some();

        if has_binary_path {
            let bin_cp = lane
                .binary_path
                .as_ref()
                .or(target.binary_path.as_ref())
                .unwrap()
                .clone();
            extra_ro_binds.push((
                bin_cp,
                std::path::PathBuf::from("/work/target_cp"),
            ));
        }

        // Check if a standalone jazzer jar exists in the user's cache
        let jazzer_jar_host = std::env::var("HOME")
            .ok()
            .map(|h| {
                std::path::PathBuf::from(h)
                    .join(".cache")
                    .join("fuzzerllm")
                    .join("jazzer_standalone.jar")
            });

        let mut classpath = String::from("/work/target_cp");
        if let Some(jar_path) = jazzer_jar_host {
            if jar_path.is_file() {
                extra_ro_binds.push((
                    jar_path.clone(),
                    std::path::PathBuf::from("/work/jazzer_standalone.jar"),
                ));
                classpath.push_str(":/work/jazzer_standalone.jar");
            }
        }
        classpath.push_str(":/src");

        let mut inner_argv = vec![
            "java".to_string(),
            format!("-Xmx{}m", cfg.limits.mem_limit_mb.min(4096)),
            "-cp".to_string(),
            classpath,
            "com.code_intelligence.jazzer.Jazzer".to_string(),
            format!("--target_class={}", target.name),
            "/corpus".to_string(),
            "-artifact_prefix=/crashes/".to_string(),
        ];

        if duration_secs > 0 {
            inner_argv.push(format!("-max_total_time={}", duration_secs));
        }

        inner_argv.extend(lane.extra_args.iter().cloned());

        Ok(EngineInvocation {
            inner_argv,
            extra_env: vec![],
            extra_ro_binds,
            afl_stats_path: None,
        })
    }

    fn parse_log_line(
        &self,
        line: &str,
        state: &mut WorkerTelemetry,
    ) -> Option<EngineEvent> {
        if is_jvm_crash_line(line) {
            return Some(EngineEvent::Crash {
                artifact_path: None,
                summary: line.to_string(),
            });
        }

        if line.contains("Out of memory error") || line.contains("java.lang.OutOfMemoryError") {
            return Some(EngineEvent::Oom);
        }

        crate::engines::libfuzzer::parse_libfuzzer_line(line, state)
    }
}

fn is_jvm_crash_line(line: &str) -> bool {
    line.contains("== Java Exception:")
        || line.contains("Exception in thread")
        || line.contains("FuzzerSecurityIssue")
}

#[cfg(test)]
mod tests {
    use super::*;
    use arena_core::manifest::{EngineKind, Language, LaneSpec, TargetSpec};
    use arena_core::protocol::WorkerTelemetry;
    use crate::sandbox::BwrapConfig;
    use std::path::PathBuf;

    fn make_target(name: &str) -> TargetSpec {
        TargetSpec {
            id: "kt".to_string(),
            name: name.to_string(),
            language: Language::Kotlin,
            harness_path: PathBuf::from("harness.kt"),
            binary_path: None,
            corpus_dir: PathBuf::from("corpus"),
            dict_path: None,
            source_files: vec![],
            lanes: vec![],
            static_reachability: None,
            static_blockers: vec![],
        }
    }

    fn make_lane(extra_args: Vec<String>) -> LaneSpec {
        LaneSpec {
            id: "default".to_string(),
            engine: EngineKind::KotlinJazzer,
            sanitizer: "none".to_string(),
            binary_path: None,
            extra_args,
        }
    }

    fn make_cfg(mem_mb: u64) -> BwrapConfig {
        BwrapConfig {
            limits: crate::sandbox::SandboxLimits {
                cpu_threads: 1,
                mem_limit_mb: mem_mb,
                timeout_secs: 60,
            },
            ..Default::default()
        }
    }

    #[test]
    fn engine_kind_is_kotlin_jazzer() {
        let adapter = KotlinFuzzAdapter;
        assert_eq!(adapter.engine_kind(), EngineKind::KotlinJazzer);
    }

    #[test]
    fn build_command_contains_jazzer_target_and_classpath() {
        let adapter = KotlinFuzzAdapter;
        let target = make_target("MyTarget");
        let lane = make_lane(vec![]);
        let cfg = make_cfg(2048);

        let invocation = adapter
            .build_command(&target, &lane, &cfg, 60)
            .expect("build_command");

        let joined = invocation.inner_argv.join(" ");
        assert!(joined.contains("java"));
        assert!(joined.contains("-cp"));
        assert!(joined.contains("com.code_intelligence.jazzer.Jazzer"));
        assert!(joined.contains("--target_class=MyTarget"));
        assert!(joined.contains("/corpus"));
        assert!(joined.contains("-artifact_prefix=/crashes/"));
        assert!(joined.contains("-Xmx2048m"));
    }

    #[test]
    fn build_command_caps_heap_at_4096() {
        let adapter = KotlinFuzzAdapter;
        let target = make_target("T");
        let lane = make_lane(vec![]);
        let cfg = make_cfg(8192);

        let invocation = adapter
            .build_command(&target, &lane, &cfg, 60)
            .expect("build_command");
        let joined = invocation.inner_argv.join(" ");
        assert!(joined.contains("-Xmx4096m"));
    }

    #[test]
    fn build_command_appends_extra_args() {
        let adapter = KotlinFuzzAdapter;
        let target = make_target("T");
        let lane = make_lane(vec!["-print_coverage=true".to_string()]);
        let cfg = make_cfg(1024);

        let invocation = adapter
            .build_command(&target, &lane, &cfg, 60)
            .expect("build_command");
        assert!(
            invocation.inner_argv.iter().any(|a| a == "-print_coverage=true")
        );
    }

    #[test]
    fn build_command_includes_max_total_time() {
        let adapter = KotlinFuzzAdapter;
        let target = make_target("T");
        let lane = make_lane(vec![]);
        let cfg = make_cfg(1024);

        let invocation = adapter
            .build_command(&target, &lane, &cfg, 120)
            .expect("build_command");
        let joined = invocation.inner_argv.join(" ");
        assert!(joined.contains("-max_total_time=120"));
    }

    #[test]
    fn parse_jvm_status_lines_do_not_crash() {
        let adapter = KotlinFuzzAdapter;
        let mut state = WorkerTelemetry::default();

        let line = "INFO: Loaded 3 inputs from 3 sources";
        assert_eq!(adapter.parse_log_line(line, &mut state), None);
    }

    #[test]
    fn detects_java_exception_crash() {
        let adapter = KotlinFuzzAdapter;
        let mut state = WorkerTelemetry::default();

        let line = "== Java Exception: java.lang.ArrayIndexOutOfBoundsException";
        match adapter.parse_log_line(line, &mut state) {
            Some(EngineEvent::Crash { summary, .. }) => {
                assert!(summary.contains("ArrayIndexOutOfBoundsException"));
            }
            other => panic!("expected crash, got {other:?}"),
        }
    }

    #[test]
    fn detects_exception_in_thread_crash() {
        let adapter = KotlinFuzzAdapter;
        let mut state = WorkerTelemetry::default();

        let line = "Exception in thread \"main\" java.lang.NullPointerException";
        assert!(matches!(
            adapter.parse_log_line(line, &mut state),
            Some(EngineEvent::Crash { .. })
        ));
    }

    #[test]
    fn detects_fuzzer_security_issue_crash() {
        let adapter = KotlinFuzzAdapter;
        let mut state = WorkerTelemetry::default();

        let line = "FuzzerSecurityIssueHigh: Potential XSS";
        assert!(matches!(
            adapter.parse_log_line(line, &mut state),
            Some(EngineEvent::Crash { .. })
        ));
    }

    #[test]
    fn detects_oom_crash() {
        let adapter = KotlinFuzzAdapter;
        let mut state = WorkerTelemetry::default();

        let line = "java.lang.OutOfMemoryError: Java heap space";
        assert_eq!(adapter.parse_log_line(line, &mut state), Some(EngineEvent::Oom));
    }

    #[test]
    fn build_command_binds_binary_path_into_extra_ro_binds() {
        let adapter = KotlinFuzzAdapter;
        let mut target = make_target("T");
        target.binary_path = Some(PathBuf::from("/build/target.jar"));
        let lane = make_lane(vec![]);
        let cfg = make_cfg(1024);

        let invocation = adapter
            .build_command(&target, &lane, &cfg, 60)
            .expect("build_command");

        assert!(
            invocation
                .extra_ro_binds
                .iter()
                .any(|(src, dst)| {
                    src.as_path() == std::path::Path::new("/build/target.jar")
                        && dst.as_path() == std::path::Path::new("/work/target_cp")
                }),
            "expected binary_path to be bound to /work/target_cp"
        );
    }

    #[test]
    fn parse_log_line_updates_libfuzzer_telemetry() {
        let adapter = KotlinFuzzAdapter;
        let mut state = WorkerTelemetry::default();

        let line = "#1024\tNEW    cov: 55 ft: 120 corp: 4/200b lim: 4096 exec/s: 256 rss: 80Mb";
        let ev = adapter.parse_log_line(line, &mut state);

        assert!(matches!(ev, Some(EngineEvent::MetricsUpdated)), "expected MetricsUpdated, got {ev:?}");
        assert_eq!(state.cov_edges, 55);
    }
}