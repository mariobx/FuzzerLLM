#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

use arena_core::manifest::{EngineKind, LaneSpec, TargetSpec};
use arena_core::protocol::WorkerTelemetry;
use crate::engines::{EngineEvent, EngineInvocation, FuzzEngineAdapter};
use crate::sandbox::{BwrapConfig, RunnerError};

/// Discover a Python interpreter inside a project `.venv`.
///
/// Returns `(venv_root, python_bin_path_inside_venv_rel)` where the second
/// element is relative to `venv_root` (e.g. `bin/python`).
///
/// Search order:
/// 1. `VIRTUAL_ENV` environment variable.
/// 2. `source_root/.venv` and up to 4 parent directories.
/// 3. `current_dir()/.venv` and up to 4 parent directories.
/// 4. `current_exe()` walking up to 6 parent directories.
///
/// Candidates are verified to exist; a candidate whose
/// `lib/python*/site-packages` contains `atheris` is preferred, otherwise the
/// first existing candidate is returned.
pub fn discover_venv_python(source_root: &Path) -> Option<(PathBuf, PathBuf)> {
    let mut candidates: Vec<PathBuf> = Vec::new();

    if let Some(venv) = std::env::var_os("VIRTUAL_ENV") {
        candidates.push(PathBuf::from(venv));
    }

    let mut push_ancestors = |start: &Path, max_up: usize| {
        let mut cur = Some(start);
        let mut depth = 0usize;
        while let Some(dir) = cur {
            candidates.push(dir.join(".venv"));
            if depth >= max_up {
                break;
            }
            cur = dir.parent();
            depth += 1;
        }
    };

    push_ancestors(source_root, 4);

    if let Ok(cwd) = std::env::current_dir() {
        push_ancestors(&cwd, 4);
    }

    if let Ok(exe) = std::env::current_exe() {
        let mut cur = exe.parent();
        let mut depth = 0usize;
        while let Some(dir) = cur {
            candidates.push(dir.join(".venv"));
            if depth >= 6 {
                break;
            }
            cur = dir.parent();
            depth += 1;
        }
    }

    let mut first_existing: Option<(PathBuf, PathBuf)> = None;

    for venv_root in candidates {
        for rel in ["bin/python", "bin/python3"] {
            let py = venv_root.join(rel);
            if !py.exists() {
                continue;
            }
            let rel_path = PathBuf::from(rel);
            if venv_has_atheris(&venv_root) {
                return Some((venv_root, rel_path));
            }
            if first_existing.is_none() {
                first_existing = Some((venv_root.clone(), rel_path));
            }
        }
    }

    first_existing
}

/// Check whether `<venv>/lib/python*/site-packages/atheris` exists.
fn venv_has_atheris(venv_root: &Path) -> bool {
    let lib_dir = venv_root.join("lib");
    let Ok(entries) = std::fs::read_dir(&lib_dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if !name_str.starts_with("python") {
            continue;
        }
        let site_packages = entry.path().join("site-packages");
        if site_packages.join("atheris").exists() {
            return true;
        }
    }
    false
}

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
        let discovered = discover_venv_python(&cfg.source_root_ro);

        let python_argv0 = match &discovered {
            Some((venv_root, rel_py)) => venv_root
                .join(rel_py)
                .to_string_lossy()
                .into_owned(),
            None => "python3".to_string(),
        };

        let mut inner_argv = vec![
            python_argv0,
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

        if let Some((venv_root, _)) = &discovered {
            extra_ro_binds.push((venv_root.clone(), venv_root.clone()));
        }
        if let Some((venv_root, rel_py)) = &discovered {
            let py_path = venv_root.join(rel_py);
            if let Ok(real_py) = std::fs::canonicalize(&py_path) {
                // Bind the installation prefix (parent of bin/, e.g. .../cpython-3.12.x/)
                // whenever the symlink resolves outside system /usr or the venv itself.
                if let Some(install_prefix) = real_py.parent().and_then(|p| p.parent()) {
                    let prefix_buf = install_prefix.to_path_buf();
                    let is_system = prefix_buf == Path::new("/")
                        || prefix_buf == Path::new("/usr")
                        || prefix_buf == Path::new("/usr/local");
                    if !is_system && !prefix_buf.starts_with(venv_root) {
                        let pair = (prefix_buf.clone(), prefix_buf);
                        if !extra_ro_binds.contains(&pair) {
                            extra_ro_binds.push(pair);
                        }
                    }
                }
            }
        }

        let mut extra_env = vec![
            ("PYTHONDONTWRITEBYTECODE".to_string(), "1".to_string()),
            ("PYTHONUNBUFFERED".to_string(), "1".to_string()),
            ("PYTHONPATH".to_string(), "/src:/src/src".to_string()),
        ];
        if let Some((venv_root, _)) = &discovered {
            extra_env.push((
                "VIRTUAL_ENV".to_string(),
                venv_root.to_string_lossy().into_owned(),
            ));
        }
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

        assert!(
            invocation.inner_argv.first().is_some_and(|p| {
                p == "python3"
                    || p.starts_with("/venv/bin/python")
                    || p.ends_with("/.venv/bin/python")
                    || p.ends_with("/.venv/bin/python3")
            }),
            "expected python3 or a venv python as argv[0], got {:?}",
            invocation.inner_argv
        );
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

    #[test]
    fn test_discover_venv_python_finds_local_venv() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let venv = root.join(".venv");
        let bin = venv.join("bin");
        let site_packages = venv
            .join("lib")
            .join("python3.12")
            .join("site-packages")
            .join("atheris");
        std::fs::create_dir_all(&bin).expect("create bin");
        std::fs::create_dir_all(&site_packages).expect("create site-packages");
        std::fs::write(bin.join("python"), b"#!/bin/sh\n").expect("write python");
        std::fs::write(site_packages.join("__init__.py"), b"").expect("write atheris init");

        let found = discover_venv_python(root);
        assert_eq!(
            found,
            Some((venv, PathBuf::from("bin/python"))),
            "expected to discover local .venv python"
        );
    }
}
