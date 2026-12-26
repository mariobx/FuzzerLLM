#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RunnerError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("bwrap unavailable: {0}")]
    BwrapUnavailable(String),
    #[error("toolchain unavailable: {0}")]
    ToolchainUnavailable(String),
    #[error("invalid config: {0}")]
    InvalidConfig(String),
    #[error("process failed: {0}")]
    ProcessFailed(String),
    #[error("bridge error: {0}")]
    BridgeError(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SandboxLimits {
    pub cpu_threads: u32,
    pub mem_limit_mb: u64,
    pub timeout_secs: u64,
}

impl Default for SandboxLimits {
    fn default() -> Self {
        Self {
            cpu_threads: 1,
            mem_limit_mb: 2048,
            timeout_secs: 0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct BwrapConfig {
    pub source_root_ro: PathBuf,
    pub work_dir_rw: PathBuf,
    pub corpus_dir_rw: PathBuf,
    pub crash_dir_rw: PathBuf,
    pub limits: SandboxLimits,
    pub extra_ro_binds: Vec<(PathBuf, PathBuf)>,
    pub extra_env: Vec<(String, String)>,
}

impl Default for BwrapConfig {
    fn default() -> Self {
        Self {
            source_root_ro: PathBuf::new(),
            work_dir_rw: PathBuf::new(),
            corpus_dir_rw: PathBuf::new(),
            crash_dir_rw: PathBuf::new(),
            limits: SandboxLimits::default(),
            extra_ro_binds: Vec::new(),
            extra_env: Vec::new(),
        }
    }
}

pub fn find_binary(name: &str) -> Option<PathBuf> {
    let mut search_dirs: Vec<PathBuf> = Vec::new();

    if let Ok(path_var) = std::env::var("PATH") {
        for dir in path_var.split(':') {
            if !dir.is_empty() {
                search_dirs.push(PathBuf::from(dir));
            }
        }
    }

    let home = std::env::var("HOME").unwrap_or_else(|_| "/root".to_string());
    search_dirs.push(PathBuf::from(&home).join(".cargo").join("bin"));
    search_dirs.push(PathBuf::from(&home).join(".local").join("bin"));
    search_dirs.push(PathBuf::from("/usr/local/bin"));
    search_dirs.push(PathBuf::from("/usr/bin"));

    for dir in &search_dirs {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }

    None
}

pub fn check_bwrap_available() -> Result<PathBuf, RunnerError> {
    find_binary("bwrap").ok_or_else(|| {
        RunnerError::BwrapUnavailable(
            "bwrap not found in PATH or common locations".to_string(),
        )
    })
}

fn is_secret_env_key(key: &str) -> bool {
    let upper = key.to_uppercase();
    let secret_keywords = [
        "API_KEY",
        "SECRET",
        "TOKEN",
        "PASSWORD",
        "PRIVATE_KEY",
        "SSH_AUTH_SOCK",
        "AWS_",
    ];
    let safe_prefixes = [
        "ASAN_",
        "UBSAN_",
        "AFL_",
        "GO",
        "PYTHON",
        "RUST",
    ];

    let has_secret_keyword = secret_keywords.iter().any(|kw| upper.contains(kw));
    if !has_secret_keyword {
        return false;
    }

    let has_safe_prefix = safe_prefixes.iter().any(|p| upper.starts_with(p));
    !has_safe_prefix
}

pub fn wrap_with_prlimit(limits: &SandboxLimits, extra_env: &[(String, String)], inner_argv: &[String]) -> Vec<String> {
    if find_binary("prlimit").is_none() || inner_argv.is_empty() {
        return inner_argv.to_vec();
    }
    let is_vm_heavy = extra_env
        .iter()
        .any(|(k, _)| k == "ASAN_OPTIONS" || k == "MSAN_OPTIONS" || k == "TSAN_OPTIONS")
        || inner_argv[0].ends_with("java")
        || inner_argv[0].ends_with("node")
        || inner_argv[0].ends_with("fuzzer_bin")
        || inner_argv[0].contains("asan");
    let nproc = (limits.cpu_threads.max(1) * 64).clamp(64, 512);
    let mut wrapped = vec![
        "prlimit".to_string(),
        format!("--nproc={nproc}"),
        "--fsize=268435456".to_string(),
    ];
    if limits.timeout_secs > 0 {
        wrapped.push(format!("--cpu={}", limits.timeout_secs));
    }
    if limits.mem_limit_mb > 0 && !is_vm_heavy {
        wrapped.push(format!("--as={}", limits.mem_limit_mb.saturating_mul(1024 * 1024)));
    }
    wrapped.push("--".to_string());
    wrapped.extend(inner_argv.iter().cloned());
    wrapped
}

pub fn build_bwrap_argv(cfg: &BwrapConfig, inner_argv: &[String]) -> Result<Vec<String>, RunnerError> {
    if inner_argv.is_empty() {
        return Err(RunnerError::InvalidConfig(
            "inner_argv must be non-empty".to_string(),
        ));
    }

    for (key, _) in &cfg.extra_env {
        if is_secret_env_key(key) {
            return Err(RunnerError::InvalidConfig(format!(
                "secret env var '{}' is not allowed in sandbox",
                key
            )));
        }
    }

    let mut argv: Vec<String> = vec![
        "--unshare-all".to_string(),
        "--unshare-net".to_string(),
        "--die-with-parent".to_string(),
        "--new-session".to_string(),
        "--cap-drop".to_string(),
        "ALL".to_string(),
        "--clearenv".to_string(),
    ];

    // Mount existing host system read-only directories
    let ro_system_dirs = [
        "/usr",
        "/lib",
        "/lib64",
        "/bin",
        "/sbin",
        "/etc/alternatives",
        "/etc/ld.so.cache",
        "/etc/ssl",
    ];
    for dir in &ro_system_dirs {
        let p = Path::new(dir);
        if p.exists() {
            argv.push("--ro-bind".to_string());
            argv.push(dir.to_string());
            argv.push(dir.to_string());
        }
    }

    // Mount virtual filesystems
    argv.push("--proc".to_string());
    argv.push("/proc".to_string());
    argv.push("--dev".to_string());
    argv.push("/dev".to_string());
    argv.push("--tmpfs".to_string());
    argv.push("/tmp".to_string());

    // Mount sandbox paths
    argv.push("--ro-bind".to_string());
    argv.push(cfg.source_root_ro.to_string_lossy().to_string());
    argv.push("/src".to_string());

    argv.push("--bind".to_string());
    argv.push(cfg.work_dir_rw.to_string_lossy().to_string());
    argv.push("/work".to_string());

    argv.push("--bind".to_string());
    argv.push(cfg.corpus_dir_rw.to_string_lossy().to_string());
    argv.push("/corpus".to_string());

    argv.push("--bind".to_string());
    argv.push(cfg.crash_dir_rw.to_string_lossy().to_string());
    argv.push("/crashes".to_string());

    // Mount extra_ro_binds if host path exists
    for (host_path, mount_point) in &cfg.extra_ro_binds {
        if host_path.exists() {
            argv.push("--ro-bind".to_string());
            argv.push(host_path.to_string_lossy().to_string());
            argv.push(mount_point.to_string_lossy().to_string());
        }
    }

    // Set working directory
    argv.push("--chdir".to_string());
    argv.push("/work".to_string());

    // Set scrubbed environment
    argv.push("--setenv".to_string());
    argv.push("PATH".to_string());
    argv.push("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string());

    argv.push("--setenv".to_string());
    argv.push("HOME".to_string());
    argv.push("/work".to_string());

    argv.push("--setenv".to_string());
    argv.push("TMPDIR".to_string());
    argv.push("/tmp".to_string());

    argv.push("--setenv".to_string());
    argv.push("LC_ALL".to_string());
    argv.push("C.UTF-8".to_string());

    // Sanitized extra_env
    for (key, value) in &cfg.extra_env {
        argv.push("--setenv".to_string());
        argv.push(key.clone());
        argv.push(value.clone());
    }

    // Separator and inner command
    argv.push("--".to_string());
    let wrapped = wrap_with_prlimit(&cfg.limits, &cfg.extra_env, inner_argv);
    for arg in wrapped {
        argv.push(arg);
    }

    Ok(argv)
}

pub fn sample_proc_stats(pid: u32) -> (f64, f64) {
    let status_path = format!("/proc/{}/status", pid);
    let stat_path = format!("/proc/{}/stat", pid);

    let mut rss_mb: f64 = 0.0;
    let mut cpu_metric: f64 = 0.0;

    if let Ok(content) = std::fs::read_to_string(&status_path) {
        for line in content.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                let kb_str = rest.trim();
                if let Ok(kb) = kb_str.parse::<f64>() {
                    rss_mb = kb / 1024.0;
                }
                break;
            }
        }
    }

    if let Ok(content) = std::fs::read_to_string(&stat_path) {
        let fields: Vec<&str> = content.split_whitespace().collect();
        if fields.len() >= 15 {
            if let (Ok(utime), Ok(stime)) = (fields[13].parse::<f64>(), fields[14].parse::<f64>()) {
                cpu_metric = utime + stime;
            }
        }
    }

    (rss_mb, cpu_metric)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_test_config() -> BwrapConfig {
        BwrapConfig {
            source_root_ro: PathBuf::from("/tmp/test_src"),
            work_dir_rw: PathBuf::from("/tmp/test_work"),
            corpus_dir_rw: PathBuf::from("/tmp/test_corpus"),
            crash_dir_rw: PathBuf::from("/tmp/test_crashes"),
            limits: SandboxLimits::default(),
            extra_ro_binds: vec![],
            extra_env: vec![],
        }
    }

    #[test]
    fn test_bwrap_argv_contains_hardening_flags() {
        let cfg = make_test_config();
        let inner = vec!["/bin/sh".to_string(), "-c".to_string(), "echo hello".to_string()];
        let argv = build_bwrap_argv(&cfg, &inner).expect("should build");

        let joined = argv.join(" ");
        assert!(joined.contains("--unshare-all"), "missing --unshare-all");
        assert!(joined.contains("--unshare-net"), "missing --unshare-net");
        assert!(joined.contains("--die-with-parent"), "missing --die-with-parent");
        assert!(joined.contains("--cap-drop"), "missing --cap-drop");
        assert!(joined.contains("ALL"), "missing ALL after --cap-drop");
        assert!(joined.contains("--clearenv"), "missing --clearenv");
    }

    #[test]
    fn test_bwrap_argv_contains_ro_bind_src() {
        let cfg = make_test_config();
        let inner = vec!["/bin/sh".to_string(), "-c".to_string(), "true".to_string()];
        let argv = build_bwrap_argv(&cfg, &inner).expect("should build");

        let joined = argv.join(" ");
        assert!(joined.contains("--ro-bind"), "missing --ro-bind");
        assert!(joined.contains("/src"), "missing /src mount point");
    }

    #[test]
    fn test_bwrap_argv_contains_bind_work() {
        let cfg = make_test_config();
        let inner = vec!["/bin/sh".to_string(), "-c".to_string(), "true".to_string()];
        let argv = build_bwrap_argv(&cfg, &inner).expect("should build");

        let joined = argv.join(" ");
        assert!(joined.contains("--bind"), "missing --bind");
        assert!(joined.contains("/work"), "missing /work mount point");
    }

    #[test]
    fn test_secret_env_rejected() {
        let mut cfg = make_test_config();
        cfg.extra_env.push(("OPENAI_API_KEY".to_string(), "sk-123".to_string()));
        let inner = vec!["/bin/sh".to_string(), "-c".to_string(), "true".to_string()];
        let result = build_bwrap_argv(&cfg, &inner);
        assert!(result.is_err(), "should reject OPENAI_API_KEY");
        match result {
            Err(RunnerError::InvalidConfig(msg)) => {
                assert!(msg.contains("OPENAI_API_KEY"), "error should mention the key");
            }
            _ => panic!("expected InvalidConfig error"),
        }
    }

    #[test]
    fn test_github_token_rejected() {
        let mut cfg = make_test_config();
        cfg.extra_env.push(("GITHUB_TOKEN".to_string(), "ghp_abc".to_string()));
        let inner = vec!["/bin/sh".to_string(), "-c".to_string(), "true".to_string()];
        let result = build_bwrap_argv(&cfg, &inner);
        assert!(result.is_err(), "should reject GITHUB_TOKEN");
    }

    #[test]
    fn test_safe_env_allowed() {
        let mut cfg = make_test_config();
        cfg.extra_env.push(("ASAN_OPTIONS".to_string(), "detect_leaks=1".to_string()));
        let inner = vec!["/bin/sh".to_string(), "-c".to_string(), "true".to_string()];
        let result = build_bwrap_argv(&cfg, &inner);
        assert!(result.is_ok(), "ASAN_OPTIONS should be allowed");
    }

    #[test]
    fn test_empty_inner_argv_rejected() {
        let cfg = make_test_config();
        let result = build_bwrap_argv(&cfg, &[]);
        assert!(result.is_err(), "empty inner_argv should be rejected");
    }

    #[test]
    fn test_sample_proc_stats_self() {
        let pid = std::process::id();
        let (rss, cpu) = sample_proc_stats(pid);
        assert!(rss >= 0.0, "RSS should be non-negative");
        assert!(cpu >= 0.0, "CPU metric should be non-negative");
    }

    #[test]
    fn test_sample_proc_stats_nonexistent() {
        let (rss, cpu) = sample_proc_stats(99999999);
        assert_eq!(rss, 0.0, "nonexistent PID should give 0.0 RSS");
        assert_eq!(cpu, 0.0, "nonexistent PID should give 0.0 CPU");
    }

    #[test]
    fn test_find_binary_nonexistent() {
        let result = find_binary("definitely_not_a_real_binary_xyz");
        assert!(result.is_none(), "should not find nonexistent binary");
    }

    #[test]
    fn test_check_bwrap_available() {
        let result = check_bwrap_available();
        // On systems without bwrap, this should return Err
        if let Ok(path) = &result {
            assert!(path.is_file(), "bwrap path should be a file");
        }
    }

    #[test]
    fn test_bwrap_real_sandbox_readonly_src() {
        let bwrap_path = match check_bwrap_available() {
            Ok(p) => p,
            Err(_) => return, // skip if bwrap not available
        };

        let tmp = std::env::temp_dir();
        let src_dir = tmp.join("arena_test_src");
        let work_dir = tmp.join("arena_test_work");
        let corpus_dir = tmp.join("arena_test_corpus");
        let crash_dir = tmp.join("arena_test_crashes");

        let _ = std::fs::create_dir_all(&src_dir);
        let _ = std::fs::create_dir_all(&work_dir);
        let _ = std::fs::create_dir_all(&corpus_dir);
        let _ = std::fs::create_dir_all(&crash_dir);

        let cfg = BwrapConfig {
            source_root_ro: src_dir.clone(),
            work_dir_rw: work_dir.clone(),
            corpus_dir_rw: corpus_dir.clone(),
            crash_dir_rw: crash_dir.clone(),
            limits: SandboxLimits::default(),
            extra_ro_binds: vec![],
            extra_env: vec![],
        };

        // Test 1: /src should be read-only
        let inner = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "touch /src/evil 2>/dev/null && echo WROTE || echo READONLY".to_string(),
        ];
        let argv = build_bwrap_argv(&cfg, &inner).expect("build argv");
        let output = std::process::Command::new(&bwrap_path)
            .args(&argv)
            .output()
            .expect("run bwrap");
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        assert!(
            stdout.contains("READONLY"),
            "expected /src to be read-only, got: {}",
            stdout
        );

        // Test 2: host secret env should be absent
        std::env::set_var("FAKE_SECRET_TOKEN", "should_not_leak");
        let inner2 = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "echo $FAKE_SECRET_TOKEN".to_string(),
        ];
        let argv2 = build_bwrap_argv(&cfg, &inner2).expect("build argv2");
        let output2 = std::process::Command::new(&bwrap_path)
            .args(&argv2)
            .output()
            .expect("run bwrap2");
        let stdout2 = String::from_utf8_lossy(&output2.stdout).to_string();
        assert!(
            stdout2.trim().is_empty(),
            "host secret env should be absent, got: '{}'",
            stdout2
        );
        std::env::remove_var("FAKE_SECRET_TOKEN");

        let _ = std::fs::remove_dir_all(&src_dir);
        let _ = std::fs::remove_dir_all(&work_dir);
        let _ = std::fs::remove_dir_all(&corpus_dir);
        let _ = std::fs::remove_dir_all(&crash_dir);
    }

    #[test]
    fn test_prlimit_skips_as_for_asan() {
        let mut cfg = make_test_config();
        cfg.extra_env.push(("ASAN_OPTIONS".to_string(), "detect_leaks=1".to_string()));
        cfg.limits.mem_limit_mb = 512;
        let inner = vec!["/bin/sh".to_string(), "-c".to_string(), "true".to_string()];
        if find_binary("prlimit").is_some() {
            let wrapped = wrap_with_prlimit(&cfg.limits, &cfg.extra_env, &inner);
            let joined = wrapped.join(" ");
            assert!(joined.contains("--nproc="), "missing --nproc=");
            assert!(joined.contains("--fsize="), "missing --fsize=");
            assert!(!joined.contains("--as="), "ASan must not get --as=");
        }
    }

    #[test]
    fn test_prlimit_applies_as_for_plain_binary() {
        let mut cfg = make_test_config();
        cfg.limits.mem_limit_mb = 512;
        cfg.limits.timeout_secs = 30;
        let inner = vec!["/bin/sh".to_string(), "-c".to_string(), "true".to_string()];
        if find_binary("prlimit").is_some() {
            let wrapped = wrap_with_prlimit(&cfg.limits, &cfg.extra_env, &inner);
            let joined = wrapped.join(" ");
            assert!(joined.contains("--as=536870912"), "missing --as=536870912");
            assert!(joined.contains("--cpu=30"), "missing --cpu=30");
        }
    }

    #[test]
    fn test_node_auth_token_rejected() {
        let inner = vec!["/bin/sh".to_string(), "-c".to_string(), "true".to_string()];
        let mut cfg = make_test_config();
        cfg.extra_env.push(("NODE_AUTH_TOKEN".to_string(), "npm_abc".to_string()));
        assert!(build_bwrap_argv(&cfg, &inner).is_err(), "NODE_AUTH_TOKEN must be rejected");
        let mut ok_cfg = make_test_config();
        ok_cfg.extra_env.push(("NODE_ENV".to_string(), "test".to_string()));
        assert!(build_bwrap_argv(&ok_cfg, &inner).is_ok(), "NODE_ENV must be allowed");
    }
}
