#![forbid(unsafe_code)]

//! Capability probing and Python crash replay/minimization inside bubblewrap.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::process::Command;

use arena_core::crash::{format_hex_slice, parse_crash_trace};
use arena_core::manifest::{EngineKind, LaneSpec, Language, TargetSpec};

use crate::engines::atheris::discover_venv_python;
use crate::sandbox::{
    build_bwrap_argv, check_bwrap_available, BwrapConfig, RunnerError, SandboxLimits,
};
use crate::war_room::{MinimizeReport, ReplayReport};

const MISSING_ARTIFACT: &str = "Crash artifact file is missing on disk";
const NO_BWRAP: &str = "bubblewrap (bwrap) sandbox is unavailable on this host";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CrashCapabilities {
    pub can_replay: bool,
    pub replay_unavailable_reason: Option<String>,
    pub can_minimize: bool,
    pub minimize_unavailable_reason: Option<String>,
    pub can_bisect: bool,
    pub bisect_unavailable_reason: Option<String>,
}

/// Probes which crash-triage actions are possible for this target/lane/artifact.
pub async fn check_crash_capabilities(
    target: &TargetSpec,
    lane: &LaneSpec,
    source_root: &Path,
    crash_artifact: &Path,
) -> CrashCapabilities {
    let artifact_ok = crash_artifact.is_file();
    let bwrap_ok = check_bwrap_available().is_ok();
    let is_python = target.language == Language::Python || lane.engine == EngineKind::Atheris;

    let replay_reason: Option<String> = if !artifact_ok {
        Some(MISSING_ARTIFACT.to_string())
    } else if !bwrap_ok {
        Some(NO_BWRAP.to_string())
    } else if is_python {
        if target.harness_path.is_file() {
            None
        } else {
            Some("Python harness file not found".to_string())
        }
    } else {
        let bin = lane.binary_path.as_ref().or(target.binary_path.as_ref());
        if matches!(bin, Some(p) if p.is_file()) {
            None
        } else {
            Some("Compiled fuzzing binary not found for this lane".to_string())
        }
    };

    let bisect_reason: Option<String> = if !matches!(
        target.language,
        Language::C | Language::Cpp | Language::Rust | Language::Python
    ) {
        Some(format!(
            "Automated git bisect supports C, C++, Rust, and Python targets in a git repository; this target is {}",
            target.language.as_str()
        ))
        } else if let Some(reason) = git_rejection(source_root).await {
            Some(reason)
        } else if !artifact_ok {
            Some(format!("Git bisect unavailable: {MISSING_ARTIFACT}"))
        } else if !bwrap_ok {
            Some(format!("Git bisect unavailable: {NO_BWRAP}"))
        } else {
            None
        };

    CrashCapabilities {
        can_replay: replay_reason.is_none(),
        can_minimize: replay_reason.is_none(),
        replay_unavailable_reason: replay_reason.clone(),
        minimize_unavailable_reason: replay_reason,
        can_bisect: bisect_reason.is_none(),
        bisect_unavailable_reason: bisect_reason,
    }
}

/// Returns `Some(reason)` when the source root cannot be bisected.
async fn git_rejection(source_root: &Path) -> Option<String> {
    let inside = Command::new("git")
        .arg("-C")
        .arg(source_root)
        .args(["rev-parse", "--is-inside-work-tree"])
        .output()
        .await;
    let is_repo = matches!(
        &inside,
        Ok(o) if o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "true"
    );
    if !is_repo {
        return Some("Source root is not a git repository".to_string());
    }

    let count = Command::new("git")
        .arg("-C")
        .arg(source_root)
        .args(["rev-list", "--count", "HEAD"])
        .output()
        .await;
    let commits = match count {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout)
            .trim()
            .parse::<usize>()
            .unwrap_or(0),
        _ => 0,
    };
    if commits < 2 {
        Some("Git repository needs at least 2 commits to bisect".to_string())
    } else {
        None
    }
}

/// Resolves the Python interpreter and the extra mounts/env needed inside bwrap.
type PythonBwrapEnv = (String, Vec<(PathBuf, PathBuf)>, Vec<(String, String)>);
fn build_python_bwrap_env_and_binds(
    source_root: &Path,
    target: &TargetSpec,
) -> PythonBwrapEnv {
    let mut binds: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut env: Vec<(String, String)> = vec![
        ("PYTHONDONTWRITEBYTECODE".to_string(), "1".to_string()),
        ("PYTHONUNBUFFERED".to_string(), "1".to_string()),
        ("PYTHONPATH".to_string(), "/src:/src/src".to_string()),
    ];

    let discovered = discover_venv_python(source_root);
    let python_bin = match &discovered {
        Some((venv_root, rel_py)) => venv_root.join(rel_py).to_string_lossy().into_owned(),
        None => "python3".to_string(),
    };
    let python = PathBuf::from(&python_bin);

    binds.push((
        target.harness_path.clone(),
        PathBuf::from("/work/fuzz_harness.py"),
    ));

    if let Some((venv_root, _)) = &discovered {
        if venv_root.is_dir() {
            binds.push((venv_root.clone(), venv_root.clone()));
            env.push((
                "VIRTUAL_ENV".to_string(),
                venv_root.to_string_lossy().into_owned(),
            ));
        }
    }

    let canon = std::fs::canonicalize(&python).unwrap_or_else(|_| python.clone());
    if let Some(prefix) = canon.parent().and_then(Path::parent) {
        let system_prefixes = [Path::new("/"), Path::new("/usr"), Path::new("/usr/local")];
        if !system_prefixes.contains(&prefix) && prefix.is_dir() {
            let already = binds.iter().any(|(src, _)| src == prefix);
            if !already {
                binds.push((prefix.to_path_buf(), prefix.to_path_buf()));
            }
        }
    }

    (python_bin, binds, env)
}

/// Returns the last `max_bytes` of `s`, adjusted forward to a UTF-8 char boundary.
fn tail_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut start = s.len() - max_bytes;
    while start < s.len() && !s.is_char_boundary(start) {
        start += 1;
    }
    s[start..].to_string()
}

fn stderr_indicates_crash(stderr: &str) -> bool {
    stderr.contains("Traceback (most recent call last):")
        || stderr.contains("Uncaught Python exception")
        || stderr.contains("AddressSanitizer")
}

/// Replays a Python crash artifact `runs` times (clamped to 1..=20) inside bwrap.
pub async fn replay_python_crash_in_bwrap(
    target: &TargetSpec,
    _lane: &LaneSpec,
    source_root: &Path,
    crash_artifact: &Path,
    runs: u32,
    limits: &SandboxLimits,
) -> Result<ReplayReport, RunnerError> {
    let attempts = runs.clamp(1, 20);
    let bwrap_bin = check_bwrap_available()?;

    let work_root = tempfile::tempdir()?;
    std::fs::copy(crash_artifact, work_root.path().join("crash_input"))?;

    let (python_bin, extra_ro_binds, extra_env) =
        build_python_bwrap_env_and_binds(source_root, target);
    let cfg = BwrapConfig {
        source_root_ro: source_root.to_path_buf(),
        work_dir_rw: work_root.path().to_path_buf(),
        corpus_dir_rw: work_root.path().to_path_buf(),
        crash_dir_rw: work_root.path().to_path_buf(),
        extra_ro_binds,
        extra_env,
        limits: limits.clone(),
    };
    let inner = vec![
        python_bin,
        "/work/fuzz_harness.py".to_string(),
        "/work/crash_input".to_string(),
    ];
    let argv = build_bwrap_argv(&cfg, &inner)?;

    let mut reproduced: u32 = 0;
    let mut last_stderr = String::new();
    for _ in 0..attempts {
        let run = Command::new(&bwrap_bin).args(argv.clone()).output();
        let out = match tokio::time::timeout(Duration::from_secs(10), run).await {
            Ok(Ok(out)) => out,
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => continue,
        };
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        if !out.status.success() || stderr_indicates_crash(&stderr) {
            reproduced += 1;
        }
        last_stderr = stderr;
    }

    let trace = parse_crash_trace(&last_stderr);
    let reliability_pct = f64::from(reproduced) * 100.0 / f64::from(attempts);

    Ok(ReplayReport {
        runs: attempts,
        reproduced,
        reliability_pct,
        verified_signature: Some(trace.signature),
        error_kind: Some(trace.error_kind),
        stderr_tail: tail_utf8(&last_stderr, 2048),
    })
}

/// Minimizes a Python crash artifact: tries Atheris minimization first, then ddmin.
pub async fn minimize_python_crash_in_bwrap(
    target: &TargetSpec,
    lane: &LaneSpec,
    source_root: &Path,
    crash_artifact: &Path,
    out_path: &Path,
    limits: &SandboxLimits,
) -> Result<MinimizeReport, RunnerError> {
    let orig = std::fs::read(crash_artifact)?;
    let before_bytes = orig.len();
    let bwrap_bin = check_bwrap_available()?;

    let work_root = tempfile::tempdir()?;
    std::fs::write(work_root.path().join("crash_input"), &orig)?;

    let (python_bin, extra_ro_binds, extra_env) =
        build_python_bwrap_env_and_binds(source_root, target);
    let cfg = BwrapConfig {
        source_root_ro: source_root.to_path_buf(),
        work_dir_rw: work_root.path().to_path_buf(),
        corpus_dir_rw: work_root.path().to_path_buf(),
        crash_dir_rw: work_root.path().to_path_buf(),
        extra_ro_binds,
        extra_env,
        limits: limits.clone(),
    };

    // Phase 1: Atheris/libFuzzer-native minimization inside the sandbox.
    let inner = vec![
        python_bin,
        "/work/fuzz_harness.py".to_string(),
        "-minimize_crash=1".to_string(),
        "-max_total_time=12".to_string(),
        "-exact_artifact_path=/work/minimized.bin".to_string(),
        "/work/crash_input".to_string(),
    ];
    let argv = build_bwrap_argv(&cfg, &inner)?;
    let run = Command::new(&bwrap_bin).args(argv).output();
    let _ = tokio::time::timeout(Duration::from_secs(18), run).await;

    let mut method = "python-ddmin";
    let mut best: Vec<u8> = orig.clone();
    if let Ok(m) = std::fs::read(work_root.path().join("minimized.bin")) {
        if !m.is_empty() && m.len() < before_bytes {
            best = m;
            method = "atheris-minimize";
        }
    }

    // Phase 2: chunked ddmin fallback, bounded to 16 replay attempts.
    if method == "python-ddmin" {
        let candidate_path = work_root.path().join("candidate.bin");
        let mut attempts_used = 0usize;
        let mut chunk = best.len() / 2;
        while chunk >= 1 && best.len() > 1 && attempts_used < 16 {
            let mut improved = false;
            let mut start = 0usize;
            while start < best.len() && attempts_used < 16 {
                let end = (start + chunk).min(best.len());
                let mut cand = Vec::with_capacity(best.len() - (end - start));
                cand.extend_from_slice(&best[..start]);
                cand.extend_from_slice(&best[end..]);
                if cand.is_empty() {
                    start = end;
                    continue;
                }
                attempts_used += 1;
                std::fs::write(&candidate_path, &cand)?;
                let report = replay_python_crash_in_bwrap(
                    target,
                    lane,
                    source_root,
                    &candidate_path,
                    1,
                    limits,
                )
                .await?;
                if report.reproduced > 0 {
                    best = cand;
                    improved = true;
                } else {
                    start = end;
                }
            }
            if !improved {
                chunk /= 2;
            }
        }
    }

    std::fs::write(out_path, &best)?;
    let hex_rows = format_hex_slice(&best, 0, best.len().min(512));
    let after_bytes = best.len();

    Ok(MinimizeReport {
        before_bytes,
        after_bytes,
        minimized_path: out_path.to_path_buf(),
        method: method.to_string(),
        hex_rows,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_target(
        harness_path: PathBuf,
        corpus_dir: PathBuf,
    ) -> TargetSpec {
        let _ = Language::Python;
        TargetSpec {
            id: "t".to_string(),
            name: "T".to_string(),
            language: Language::Python,
            harness_path,
            binary_path: None,
            corpus_dir,
            dict_path: None,
            source_files: Vec::new(),
            lanes: Vec::new(),
            static_reachability: None,
            static_blockers: Vec::new(),
        }
    }

    #[test]
    fn tail_utf8_preserves_char_boundaries() {
        let s = format!("{}é", "a");
        // 'é' is two bytes (0xc3 0xa9)
        let out = tail_utf8(&s, 2);
        assert_eq!(out, "é");
    }

    #[test]
    fn tail_utf8_returns_full_when_short() {
        let s = "hello";
        assert_eq!(tail_utf8(s, 64), "hello");
    }

    #[test]
    fn stderr_crash_detection() {
        assert!(stderr_indicates_crash("Traceback (most recent call last):"));
        assert!(stderr_indicates_crash("Uncaught Python exception"));
        assert!(stderr_indicates_crash("==12345==ERROR: AddressSanitizer: heap-buffer-overflow"));
        assert!(!stderr_indicates_crash("all good"));
    }

    #[test]
    fn builds_target_spec_with_exact_fields() {
        let target = make_target(PathBuf::from("/tmp/fuzz_harness.py"), PathBuf::from("/tmp/corpus"));
        assert_eq!(target.id, "t");
        assert_eq!(target.name, "T");
        assert_eq!(target.language, Language::Python);
        assert!(target.binary_path.is_none());
        assert!(target.dict_path.is_none());
        assert!(target.source_files.is_empty());
        assert!(target.lanes.is_empty());
        assert!(target.static_reachability.is_none());
        assert!(target.static_blockers.is_empty());
    }
}
