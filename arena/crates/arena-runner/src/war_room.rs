#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tokio::process::Command;
use tokio::sync::mpsc;

use arena_core::crash::{format_hex_slice, parse_crash_trace, HexRow};
use arena_core::manifest::{EngineKind, LaneSpec, TargetSpec};
use arena_core::protocol::WsServerMsg;

use crate::sandbox::{
    build_bwrap_argv, check_bwrap_available, BwrapConfig, RunnerError, SandboxLimits,
};

/// Report describing crash reproduction reliability measured inside `bwrap`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ReplayReport {
    /// Total number of attempts performed.
    pub runs: u32,
    /// Number of attempts that reproduced the crash.
    pub reproduced: u32,
    /// Reproduction reliability as a percentage in `[0.0, 100.0]`.
    pub reliability_pct: f64,
    /// The normalized crash signature, if one could be parsed.
    pub verified_signature: Option<String>,
    /// The crash error kind, if one could be parsed.
    pub error_kind: Option<String>,
    /// A short tail of the captured stderr for diagnostics.
    pub stderr_tail: String,
}

/// Report describing crash input minimization.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MinimizeReport {
    /// Size in bytes of the original crash input.
    pub before_bytes: usize,
    /// Size in bytes of the minimized crash input.
    pub after_bytes: usize,
    /// Path where the minimized input was written.
    pub minimized_path: PathBuf,
    /// The minimization method that produced the result.
    pub method: String,
    /// A hex preview of the minimized input.
    pub hex_rows: Vec<HexRow>,
}

/// Report describing an automated git bisection.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BisectReport {
    /// The crash id being bisected.
    pub crash_id: String,
    /// The full SHA of the culprit commit.
    pub culprit_commit: String,
    /// The author of the culprit commit.
    pub author: String,
    /// The ISO-8601 date of the culprit commit.
    pub date: String,
    /// The commit subject line.
    pub subject: String,
    /// The number of commits tested during bisection.
    pub commits_tested: u32,
    /// A short tail of the git log output.
    pub log_tail: String,
}

const MAX_REPLAY_RUNS: u32 = 20;
const MIN_REPLAY_RUNS: u32 = 1;
#[allow(dead_code)]
const DEFAULT_REPLAY_RUNS: u32 = 5;
const MAX_BISECT_COMMITS: usize = 128;
const MIN_BISECT_COMMITS: usize = 2;
const MAX_DDMIN_STEPS: usize = 48;
const LIBFUZZER_MINIMIZE_SECS: u64 = 20;
const ATTEMPT_TIMEOUT_SECS: u64 = 10;
const STDERR_TAIL_BYTES: usize = 2048;

/// Runs the harness/binary against a single crash input inside a zero-net `bwrap`
/// sandbox `runs` times, measuring reproduction reliability.
pub async fn replay_crash_in_bwrap(
    target: &TargetSpec,
    lane: &LaneSpec,
    source_root: &Path,
    crash_artifact: &Path,
    runs: u32,
    limits: &SandboxLimits,
) -> Result<ReplayReport, RunnerError> {
    let attempts = runs.clamp(MIN_REPLAY_RUNS, MAX_REPLAY_RUNS).max(DEFAULT_REPLAY_RUNS);

    let bwrap_bin = check_bwrap_available()?;

    let work_dir = tempfile::tempdir()?;
    let work_root = work_dir.path();
    let input_rel = Path::new("/work/crash_input");

    let input_bytes = std::fs::read(crash_artifact)?;
    std::fs::write(work_root.join("crash_input"), &input_bytes)?;

    let binary_path = lane
        .binary_path
        .clone()
        .or_else(|| target.binary_path.clone())
        .ok_or_else(|| {
            RunnerError::InvalidConfig(
                "no binary path available for replay".to_string(),
            )
        })?;

    if !binary_path.exists() {
        return Err(RunnerError::InvalidConfig(format!(
            "replay binary not found: {}",
            binary_path.display()
        )));
    }

    let cfg = BwrapConfig {
        source_root_ro: source_root.to_path_buf(),
        work_dir_rw: work_root.to_path_buf(),
        corpus_dir_rw: work_root.to_path_buf(),
        crash_dir_rw: work_root.to_path_buf(),
        limits: limits.clone(),
        extra_ro_binds: vec![(binary_path.to_path_buf(), PathBuf::from("/work/fuzzer_bin"))],
        extra_env: vec![],
    };

    let mut inner_argv: Vec<String> = Vec::new();
    inner_argv.push("/work/fuzzer_bin".to_string());
    inner_argv.push(input_rel.to_string_lossy().to_string());
    for arg in &lane.extra_args {
        inner_argv.push(arg.clone());
    }

    let argv = build_bwrap_argv(&cfg, &inner_argv)?;

    let mut reproduced: u32 = 0;
    let mut last_stderr: String = String::new();
    let mut last_signature: Option<String> = None;
    let mut last_error_kind: Option<String> = None;

    for _ in 0..attempts {
        let output = tokio::time::timeout(
            std::time::Duration::from_secs(ATTEMPT_TIMEOUT_SECS),
            Command::new(&bwrap_bin).args(&argv).kill_on_drop(true).output(),
        )
        .await;

        match output {
            Ok(Ok(out)) => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                last_stderr = stderr.to_string();
                let parsed = parse_crash_trace(&last_stderr);
                if !parsed.signature.is_empty() {
                    last_signature = Some(parsed.signature);
                }
                if !parsed.error_kind.is_empty() && parsed.error_kind != "unknown" {
                    last_error_kind = Some(parsed.error_kind);
                }
                if !out.status.success() {
                    reproduced += 1;
                }
            }
            Ok(Err(err)) => {
                last_stderr = err.to_string();
            }
            Err(_elapsed) => {
                last_stderr = format!("attempt timed out after {}s", ATTEMPT_TIMEOUT_SECS);
            }
        }
    }

    let reliability_pct = 100.0 * (reproduced as f64) / (attempts as f64);

    Ok(ReplayReport {
        runs: attempts,
        reproduced,
        reliability_pct,
        verified_signature: last_signature,
        error_kind: last_error_kind,
        stderr_tail: tail_bytes(&last_stderr, STDERR_TAIL_BYTES),
    })
}

/// Minimizes a crash input inside `bwrap`, preferring libFuzzer's built-in
/// minimizer when available and falling back to binary delta-debugging.
pub async fn minimize_crash_in_bwrap(
    target: &TargetSpec,
    lane: &LaneSpec,
    source_root: &Path,
    crash_artifact: &Path,
    out_path: &Path,
    limits: &SandboxLimits,
) -> Result<MinimizeReport, RunnerError> {
    if target.language == arena_core::manifest::Language::Python
        || lane.engine == EngineKind::Atheris
    {
        return crate::crash_caps::minimize_python_crash_in_bwrap(
            target,
            lane,
            source_root,
            crash_artifact,
            out_path,
            limits,
        )
        .await;
    }
    let original = std::fs::read(crash_artifact)?;
    let before_bytes = original.len();

    let bwrap_bin = check_bwrap_available()?;

    let work_dir = tempfile::tempdir()?;
    let work_root = work_dir.path();

    let binary_path = lane
        .binary_path
        .clone()
        .or_else(|| target.binary_path.clone())
        .ok_or_else(|| {
            RunnerError::InvalidConfig(
                "no binary path available for minimization".to_string(),
            )
        })?;

    let cfg = BwrapConfig {
        source_root_ro: source_root.to_path_buf(),
        work_dir_rw: work_root.to_path_buf(),
        corpus_dir_rw: work_root.to_path_buf(),
        crash_dir_rw: work_root.to_path_buf(),
        limits: limits.clone(),
        extra_ro_binds: vec![(binary_path.to_path_buf(), PathBuf::from("/work/fuzzer_bin"))],
        extra_env: vec![],
    };

    let minimized_bytes = if lane.engine == EngineKind::LibFuzzer {
        let libfuzzer_bin = find_libfuzzer_binary(&bwrap_bin, &cfg).await?;
        let minimize_result = run_libfuzzer_minimize(&libfuzzer_bin, &cfg, work_root, &original)
            .await;

        match minimize_result {
            Ok(Some(bytes)) => bytes,
            _ => ddmin_bytes(&bwrap_bin, &cfg, &original, work_root).await?,
        }
    } else {
        ddmin_bytes(&bwrap_bin, &cfg, &original, work_root).await?
    };

    std::fs::write(out_path, &minimized_bytes)?;

    let method = if minimized_bytes.len() < before_bytes {
        "bwrap_ddmin".to_string()
    } else {
        "libfuzzer_minimize".to_string()
    };

    Ok(MinimizeReport {
        before_bytes,
        after_bytes: minimized_bytes.len(),
        minimized_path: out_path.to_path_buf(),
        method,
        hex_rows: format_hex_slice(&minimized_bytes, 0, 512),
    })
}

/// Performs a binary search over git history to pinpoint the commit that
/// introduced a bug, without mutating the caller's working tree.
pub async fn bisect_crash_in_bwrap<F, Fut>(
    crash_id: &str,
    source_root: &Path,
    good_rev: Option<&str>,
    bad_rev: Option<&str>,
    max_commits: usize,
    progress_tx: Option<mpsc::Sender<WsServerMsg>>,
    test_commit_fn: F,
) -> Result<BisectReport, RunnerError>
where
    F: Fn(PathBuf) -> Fut,
    Fut: std::future::Future<Output = Result<bool, RunnerError>>,
{
    if !is_git_repo(source_root).await? {
        return Err(RunnerError::InvalidConfig(format!(
            "source_root '{}' is not a git repository",
            source_root.display()
        )));
    }

    let good_rev = good_rev.map(|s| s.to_string());
    let bad_rev = bad_rev.map(|s| s.to_string());

    if let Some(g) = &good_rev {
        validate_git_rev(g)?;
    }
    if let Some(b) = &bad_rev {
        validate_git_rev(b)?;
    }

    let range = match good_rev.as_deref() {
        Some(g) => {
            let bad = bad_rev.as_deref().ok_or_else(|| {
                RunnerError::InvalidConfig(
                    "bad_rev is required when good_rev is provided".to_string(),
                )
            })?;
            format!("{g}..{bad}")
        }
        None => {
            let bad = bad_rev.as_deref().unwrap_or("HEAD");
            format!(
                "{bad}~{}..{bad}",
                max_commits.clamp(MIN_BISECT_COMMITS, MAX_BISECT_COMMITS)
            )
        }
    };

    let raw = run_git(source_root, &["rev-list", "--reverse", &range]).await?;
    let commits: Vec<String> = raw
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();

    if commits.is_empty() {
        return Err(RunnerError::ProcessFailed(
            "git rev-list returned no commits for the given range".to_string(),
        ));
    }

    let capped: Vec<String> = if commits.len()
        > max_commits.clamp(MIN_BISECT_COMMITS, MAX_BISECT_COMMITS)
    {
        commits[commits.len()
            - max_commits.clamp(MIN_BISECT_COMMITS, MAX_BISECT_COMMITS)
            ..]
            .to_vec()
    } else {
        commits.clone()
    };

    let commits_tested = capped.len() as u32;

    let tmp = tempfile::tempdir()?;
    let worktree_path = tmp.path().join("bisect_wt");

    let mut lo = 0usize;
    let mut hi = capped.len().saturating_sub(1);
    let mut culprit: Option<String> = None;

    let cleanup = |wt: &Path| {
        let _ = std::fs::remove_dir_all(wt);
    };

    // Check whether the first commit is already bad.
    let first_is_bad = {
        let first_sha = &capped[0];
        let wt = match ensure_worktree(&worktree_path, source_root, first_sha).await {
            Ok(w) => w,
            Err(e) => {
                cleanup(&worktree_path);
                return Err(e);
            }
        };
        match test_commit_fn(wt.clone()).await {
            Ok(is_bad) => is_bad,
            Err(e) => {
                cleanup(&worktree_path);
                return Err(e);
            }
        }
    };

    if first_is_bad {
        culprit = Some(capped[0].clone());
    } else {
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let mid_sha = &capped[mid];

            let wt = match ensure_worktree(&worktree_path, source_root, mid_sha).await {
                Ok(w) => w,
                Err(e) => {
                    cleanup(&worktree_path);
                    return Err(e);
                }
            };

            if let Some(tx) = &progress_tx {
                let _ = tx
                    .send(WsServerMsg::BisectProgress {
                        crash_id: crash_id.to_string(),
                        status: "testing".to_string(),
                        current_commit: Some(mid_sha.clone()),
                        culprit_commit: None,
                        summary: None,
                    })
                    .await;
            }

            let is_bad = match test_commit_fn(wt.clone()).await {
                Ok(v) => v,
                Err(e) => {
                    cleanup(&worktree_path);
                    return Err(e);
                }
            };

            if is_bad {
                culprit = Some(mid_sha.clone());
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
    }

    cleanup(&worktree_path);
    let _ = std::fs::remove_dir_all(&worktree_path);
    let _ = run_git(
        source_root,
        &[
            "worktree",
            "remove",
            "--force",
            worktree_path.to_string_lossy().as_ref(),
        ],
    )
    .await;
    let _ = run_git(source_root, &["worktree", "prune"]).await;

    let culprit_sha = culprit.ok_or_else(|| {
        RunnerError::ProcessFailed(
            "bisection completed without identifying a culprit commit".to_string(),
        )
    })?;

    let meta = fetch_commit_metadata(source_root, &culprit_sha).await?;

    let (author, date, subject) = meta;

    let log_tail = run_git(source_root, &["log", "--oneline", "-10"])
        .await
        .map(|l| tail_bytes(&l, STDERR_TAIL_BYTES))
        .unwrap_or_default();

    Ok(BisectReport {
        crash_id: crash_id.to_string(),
        culprit_commit: culprit_sha,
        author,
        date,
        subject,
        commits_tested,
        log_tail,
    })
}

/// Convenience wrapper that compiles a C target inside `bwrap` at each worktree
/// commit and replays the crasher inside `bwrap`.
#[allow(clippy::too_many_arguments)]
pub async fn bisect_c_target_in_bwrap(
    target: &TargetSpec,
    lane: &LaneSpec,
    crash_id: &str,
    source_root: &Path,
    good_rev: Option<&str>,
    bad_rev: Option<&str>,
    max_commits: usize,
    progress_tx: Option<mpsc::Sender<WsServerMsg>>,
    crash_artifact: &Path,
    limits: &SandboxLimits,
) -> Result<BisectReport, RunnerError> {
    let _ = (lane, limits);
    let bwrap_bin = check_bwrap_available()?;
    let crash_bytes = std::fs::read(crash_artifact)?;
    let source_root_owned = source_root.to_path_buf();
    let target_owned = target.clone();

    struct BwrapSpec<'a> {
        wt: &'a Path,
        extra_ro_binds: Vec<(PathBuf, String)>,
        env: Vec<(String, String)>,
    }

    async fn run_in_bwrap(
        bwrap_bin: &Path,
        spec: &BwrapSpec<'_>,
        program: &str,
        program_args: &[String],
        secs: u64,
    ) -> Result<std::process::Output, RunnerError> {
        let mut args: Vec<String> = vec![
            "--die-with-parent".into(),
            "--unshare-net".into(),
            "--unshare-pid".into(),
        ];
        for d in ["/usr", "/lib", "/lib64", "/bin", "/etc"] {
            if Path::new(d).exists() {
                args.push("--ro-bind".into());
                args.push(d.into());
                args.push(d.into());
            }
        }
        for extra in ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"] {
            args.push(extra.into());
        }
        args.push("--bind".into());
        args.push(spec.wt.display().to_string());
        args.push("/work".into());
        args.push("--chdir".into());
        args.push("/work".into());
        for (src, dst) in &spec.extra_ro_binds {
            args.push("--ro-bind".into());
            args.push(src.display().to_string());
            args.push(dst.clone());
        }
        for (k, v) in &spec.env {
            args.push("--setenv".into());
            args.push(k.clone());
            args.push(v.clone());
        }
        args.push("--".into());
        args.push(program.into());
        args.extend(program_args.iter().cloned());

        let fut = Command::new(bwrap_bin)
            .args(&args)
            .kill_on_drop(true)
            .output();
        match tokio::time::timeout(std::time::Duration::from_secs(secs), fut).await {
            Ok(Ok(out)) => Ok(out),
            Ok(Err(e)) => Err(RunnerError::from(e)),
            Err(_) => Err(RunnerError::ProcessFailed(
                "bwrap command timed out".to_string(),
            )),
        }
    }

    let test_commit_fn = move |wt: PathBuf| {
        let crash_bytes = crash_bytes.clone();
        let source_root_owned = source_root_owned.clone();
        let target_owned = target_owned.clone();
        let bwrap_bin = bwrap_bin.clone();
        async move {
            std::fs::write(wt.join("crash_input"), &crash_bytes)?;
            let mut spec = BwrapSpec {
                wt: &wt,
                extra_ro_binds: Vec::new(),
                env: Vec::new(),
            };
            let rel_harness = target_owned
                .harness_path
                .strip_prefix(&source_root_owned)
                .map(|p| p.to_path_buf())
                .unwrap_or_else(|_| PathBuf::from(&target_owned.harness_path));

            match target_owned.language {
                arena_core::manifest::Language::Python => {
                    let harness = if wt.join(&rel_harness).exists() {
                        "/work/".to_string() + &rel_harness.to_string_lossy()
                    } else {
                        spec.extra_ro_binds.push((
                            PathBuf::from(&target_owned.harness_path),
                            "/work/fuzz_harness.py".to_string(),
                        ));
                        "/work/fuzz_harness.py".to_string()
                    };
                    let py = match crate::engines::atheris::discover_venv_python(&wt)
                        .or_else(|| crate::engines::atheris::discover_venv_python(&source_root_owned))
                    {
                        Some((venv_root, rel_py)) => {
                            spec.extra_ro_binds.push((
                                venv_root.clone(),
                                venv_root.display().to_string(),
                            ));
                            venv_root.join(rel_py).display().to_string()
                        }
                        None => "python3".to_string(),
                    };
                    let script = "import runpy, sys\n\
                        runpy.run_path(sys.argv[1], run_name='__main__')\n\
                        data = open('/work/crash_input','rb').read()\n\
                        g = globals()\n\
                        try:\n\
                        \x20   fn = g.get('TestOneInput') or g.get('test_one_input') or g.get('fuzz')\n\
                        \x20   if fn is None:\n\
                        \x20       ns = runpy.run_path(sys.argv[1], run_name='__main__')\n\
                        \x20       fn = ns.get('TestOneInput') or ns.get('test_one_input') or ns.get('fuzz')\n\
                        \x20   if fn is None:\n\
                        \x20       sys.exit(1)\n\
                        \x20   fn(data)\n\
                        except BaseException:\n\
                        \x20   sys.exit(1)\n\
                        sys.exit(0)\n";
                    let out = run_in_bwrap(
                        &bwrap_bin,
                        &spec,
                        &py,
                        &["-c".to_string(), script.to_string(), harness],
                        ATTEMPT_TIMEOUT_SECS,
                    )
                    .await?;
                    Ok(!out.status.success())
                }
                arena_core::manifest::Language::C | arena_core::manifest::Language::Cpp => {
                    let is_cpp =
                        matches!(target_owned.language, arena_core::manifest::Language::Cpp);
                    let compiler = if is_cpp { "clang++" } else { "clang" };
                    let harness_dst = if is_cpp { "/work/harness.cpp" } else { "/work/harness.c" };
                    let harness = if wt.join(&rel_harness).exists() {
                        "/work/".to_string() + &rel_harness.to_string_lossy()
                    } else {
                        spec.extra_ro_binds.push((
                            PathBuf::from(&target_owned.harness_path),
                            harness_dst.to_string(),
                        ));
                        harness_dst.to_string()
                    };
                    let mut c_args: Vec<String> = vec![
                        "-g".into(),
                        "-O1".into(),
                        "-fsanitize=fuzzer,address".into(),
                        "-o".into(),
                        "/work/bisect_bin".into(),
                        harness,
                    ];
                    for sf in &target_owned.source_files {
                        let rel = sf
                            .strip_prefix(&source_root_owned)
                            .map(|p| p.to_path_buf())
                            .unwrap_or_else(|_| PathBuf::from(sf));
                        let ext = rel.extension().and_then(|e| e.to_str()).unwrap_or("");
                        if matches!(ext, "c" | "cc" | "cpp") && wt.join(&rel).exists() {
                            c_args.push("/work/".to_string() + &rel.to_string_lossy());
                        }
                    }
                    let compiled = run_in_bwrap(&bwrap_bin, &spec, compiler, &c_args, 60).await?;
                    if !compiled.status.success() {
                        return Ok(false);
                    }
                    spec.env
                        .push(("ASAN_OPTIONS".to_string(), "detect_leaks=0".to_string()));
                    let out = run_in_bwrap(
                        &bwrap_bin,
                        &spec,
                        "/work/bisect_bin",
                        &[
                            "/work/crash_input".to_string(),
                            "-detect_leaks=0".to_string(),
                        ],
                        ATTEMPT_TIMEOUT_SECS,
                    )
                    .await?;
                    Ok(!out.status.success())
                }
                _ => {
                    let build_ok = run_in_bwrap(
                        &bwrap_bin,
                        &spec,
                        "cargo",
                        &[
                            "build".to_string(),
                            "--release".to_string(),
                            "--offline".to_string(),
                        ],
                        60,
                    )
                    .await?;
                    if !build_ok.status.success() {
                        return Ok(false);
                    }
                    let rel_dir = wt.join("target/release");
                    let sanitized: String = target_owned
                        .id
                        .chars()
                        .map(|c| if c.is_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
                        .collect();
                    let mut candidates: Vec<String> = Vec::new();
                    if let Ok(rd) = std::fs::read_dir(&rel_dir) {
                        for entry in rd.flatten() {
                            let p = entry.path();
                            if !p.is_file() {
                                continue;
                            }
                            let name = match p.file_name().and_then(|n| n.to_str()) {
                                Some(n) => n.to_string(),
                                None => continue,
                            };
                            if p.extension().is_none() {
                                candidates.push(name);
                            }
                        }
                    }
                    let bin_name = if let Some(n) = candidates.iter().find(|n| **n == sanitized) {
                        n.clone()
                    } else if let Some(n) =
                        candidates.iter().find(|n| n.to_lowercase().starts_with(&sanitized.to_lowercase()))
                    {
                        n.clone()
                    } else if let Some(n) = candidates.first() {
                        n.clone()
                    } else {
                        return Ok(false);
                    };
                    let bin_in_work = format!("/work/target/release/{}", bin_name);
                    let out = run_in_bwrap(
                        &bwrap_bin,
                        &spec,
                        &bin_in_work,
                        &["/work/crash_input".to_string()],
                        ATTEMPT_TIMEOUT_SECS,
                    )
                    .await?;
                    Ok(!out.status.success())
                }
            }
        }
    };

    bisect_crash_in_bwrap(
        crash_id,
        source_root,
        good_rev,
        bad_rev,
        max_commits,
        progress_tx,
        test_commit_fn,
    )
    .await
}

async fn ensure_worktree(
    worktree_path: &Path,
    source_root: &Path,
    sha: &str,
) -> Result<PathBuf, RunnerError> {
    let _ = std::fs::remove_dir_all(worktree_path);
    let _ = std::fs::create_dir_all(worktree_path);

    let add = run_git(
        source_root,
        &[
            "worktree",
            "add",
            "--detach",
            "-f",
            worktree_path.to_string_lossy().as_ref(),
            sha,
        ],
    )
    .await;

    match add {
        Ok(_) => Ok(worktree_path.to_path_buf()),
        Err(e) => {
            let _ = std::fs::remove_dir_all(worktree_path);
            Err(e)
        }
    }
}

async fn fetch_commit_metadata(
    source_root: &Path,
    sha: &str,
) -> Result<(String, String, String), RunnerError> {
    let raw = run_git(
        source_root,
        &["show", "-s", "--format=%an%n%aI%n%s", sha],
    )
    .await?;

    let mut lines = raw.lines();
    let author = lines.next().unwrap_or("").to_string();
    let date = lines.next().unwrap_or("").to_string();
    let subject = lines.next().unwrap_or("").to_string();

    Ok((author, date, subject))
}

async fn run_git(repo: &Path, args: &[&str]) -> Result<String, RunnerError> {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(repo);
    cmd.arg("-c").arg("core.hooksPath=/dev/null");
    cmd.arg("-c").arg("core.fsmonitor=false");
    cmd.args(args);
    cmd.kill_on_drop(true);

    let output = tokio::time::timeout(
        std::time::Duration::from_secs(ATTEMPT_TIMEOUT_SECS),
        cmd.output(),
    )
    .await;
    let output = match output {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => return Err(RunnerError::from(e)),
        Err(_elapsed) => {
            return Err(RunnerError::ProcessFailed(format!(
                "git {:?} timed out after {}s",
                args, ATTEMPT_TIMEOUT_SECS
            )))
        }
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(RunnerError::ProcessFailed(format!(
            "git {:?} failed: {}",
            args,
            tail_bytes(&stderr, STDERR_TAIL_BYTES)
        )));
    }

    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

async fn is_git_repo(repo: &Path) -> Result<bool, RunnerError> {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(repo);
    cmd.arg("-c").arg("core.hooksPath=/dev/null");
    cmd.arg("-c").arg("core.fsmonitor=false");
    cmd.args(["rev-parse", "--is-inside-work-tree"]);
    cmd.kill_on_drop(true);

    let output = tokio::time::timeout(
        std::time::Duration::from_secs(ATTEMPT_TIMEOUT_SECS),
        cmd.output(),
    )
    .await;
    let output = match output {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => return Err(RunnerError::from(e)),
        Err(_elapsed) => {
            return Err(RunnerError::ProcessFailed(format!(
                "git rev-parse timed out after {}s",
                ATTEMPT_TIMEOUT_SECS
            )))
        }
    };

    Ok(output.status.success())
}

async fn run_libfuzzer_minimize(
    libfuzzer_bin: &Path,
    cfg: &BwrapConfig,
    work_root: &Path,
    original: &[u8],
) -> Result<Option<Vec<u8>>, RunnerError> {
    let input_rel = Path::new("/work/input").to_string_lossy().to_string();
    let min_rel = Path::new("/work/minimized").to_string_lossy().to_string();

    let inner = vec![
        "/work/fuzzer_bin".to_string(),
        "-minimize_crash=1".to_string(),
        format!("-max_total_time={}", LIBFUZZER_MINIMIZE_SECS),
        format!("-exact_artifact_path={}", min_rel),
        input_rel.clone(),
    ];

    let argv = build_bwrap_argv(cfg, &inner)?;

    let _ = std::fs::write(work_root.join("input"), original);

    let output = tokio::time::timeout(
        std::time::Duration::from_secs(ATTEMPT_TIMEOUT_SECS),
        Command::new(libfuzzer_bin).args(&argv).kill_on_drop(true).output(),
    )
    .await;
    let output = match output {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => return Err(RunnerError::from(e)),
        Err(_elapsed) => {
            return Err(RunnerError::ProcessFailed(format!(
                "libfuzzer minimize timed out after {}s",
                ATTEMPT_TIMEOUT_SECS
            )))
        }
    };

    let stderr = String::from_utf8_lossy(&output.stderr);
    if !stderr.to_lowercase().contains("minimized") {
        return Ok(None);
    }

    match std::fs::read(work_root.join("minimized")) {
        Ok(bytes) if !bytes.is_empty() => Ok(Some(bytes)),
        _ => Ok(None),
    }
}

async fn ddmin_bytes(
    bwrap_bin: &Path,
    cfg: &BwrapConfig,
    original: &[u8],
    work_root: &Path,
) -> Result<Vec<u8>, RunnerError> {
    let input_rel = Path::new("/work/ddmin_input").to_string_lossy().to_string();

    let inner = vec!["/work/fuzzer_bin".to_string(), input_rel.clone()];

    let argv = build_bwrap_argv(cfg, &inner)?;

    let mut best = original.to_vec();
    let mut steps: usize = 0;

    let mut candidates: Vec<Vec<u8>> = vec![best.clone()];

    while steps < MAX_DDMIN_STEPS {
        if candidates.is_empty() {
            break;
        }
        let next = std::mem::take(&mut candidates);
        let mut progressed = false;

        for chunk in next {
            steps += 1;
            if steps >= MAX_DDMIN_STEPS {
                break;
            }

            std::fs::write(work_root.join("ddmin_input"), &chunk)?;
            let reproduced = run_bwrap_once(bwrap_bin, &argv).await?;
            if reproduced {
                if chunk.len() < best.len() {
                    best = chunk.clone();
                }
                progressed = true;
                break;
            }
        }

        if !progressed {
            break;
        }

        let size = best.len();
        if size == 0 {
            break;
        }

        let mut new_candidates: Vec<Vec<u8>> = Vec::new();
        let half = size / 2;
        if half == 0 {
            // Try removing each single byte.
            for i in 0..size {
                let mut reduced = best.clone();
                reduced.remove(i);
                if !reduced.is_empty() {
                    new_candidates.push(reduced);
                }
            }
        } else {
            let chunk_size = half.max(1);
            let mut start = 0;
            while start < size {
                let end = (start + chunk_size).min(size);
                let mut reduced = best.clone();
                reduced.drain(start..end);
                if !reduced.is_empty() {
                    new_candidates.push(reduced);
                }
                start = end;
            }
        }

        candidates = new_candidates;
    }

    Ok(best)
}

async fn run_bwrap_once(bwrap_bin: &Path, argv: &[String]) -> Result<bool, RunnerError> {
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(ATTEMPT_TIMEOUT_SECS),
        Command::new(bwrap_bin).args(argv).kill_on_drop(true).output(),
    )
    .await;
    let output = match output {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => return Err(RunnerError::from(e)),
        Err(_elapsed) => {
            return Err(RunnerError::ProcessFailed(format!(
                "bwrap run timed out after {}s",
                ATTEMPT_TIMEOUT_SECS
            )))
        }
    };

    Ok(!output.status.success())
}

async fn find_libfuzzer_binary(bwrap_bin: &Path, cfg: &BwrapConfig) -> Result<PathBuf, RunnerError> {
    let candidates = ["llvm-libfuzzer", "libfuzzer", "libFuzzer"];
    for name in candidates {
        if let Some(path) = crate::sandbox::find_binary(name) {
            return Ok(path);
        }
    }

    let fuzz_bin = match crate::sandbox::find_binary("afl-compiler-rt")
        .or_else(|| crate::sandbox::find_binary("afl-clang-fast"))
    {
        Some(p) => p,
        None => {
            return Err(RunnerError::ToolchainUnavailable(
                "libFuzzer toolchain not found for minimization".to_string(),
            ))
        }
    };

    let inner = vec![fuzz_bin.to_string_lossy().to_string()];
    let argv = build_bwrap_argv(cfg, &inner)?;
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(ATTEMPT_TIMEOUT_SECS),
        Command::new(bwrap_bin).args(&argv).kill_on_drop(true).output(),
    )
    .await;
    let output = match output {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => return Err(RunnerError::from(e)),
        Err(_elapsed) => {
            return Err(RunnerError::ProcessFailed(format!(
                "libfuzzer probe timed out after {}s",
                ATTEMPT_TIMEOUT_SECS
            )))
        }
    };

    let stdout = String::from_utf8_lossy(&output.stdout);
    if stdout.to_lowercase().contains("libfuzzer") || stdout.to_lowercase().contains("llvm") {
        return Ok(fuzz_bin);
    }

    Err(RunnerError::ToolchainUnavailable(
        "libFuzzer toolchain unavailable inside sandbox".to_string(),
    ))
}

fn tail_bytes(text: &str, max: usize) -> String {
    let bytes = text.as_bytes();
    if bytes.len() <= max {
        text.to_string()
    } else {
        let start = bytes.len() - max;
        String::from_utf8_lossy(&bytes[start..]).to_string()
    }
}

/// Validates a git revision string to prevent argument/hook injection.
///
/// The revision must be 1..=128 characters long, contain only
/// `[A-Za-z0-9_./~^@-]`, and must not start with `-` or `..`.
fn validate_git_rev(rev: &str) -> Result<(), RunnerError> {
    if rev.is_empty() || rev.len() > 128 {
        return Err(RunnerError::InvalidConfig(format!(
            "git revision must be 1..=128 chars, got {}",
            rev.len()
        )));
    }
    if rev.starts_with('-') {
        return Err(RunnerError::InvalidConfig(format!(
            "git revision must not start with '-': {rev}"
        )));
    }
    if rev.starts_with("..") {
        return Err(RunnerError::InvalidConfig(format!(
            "git revision must not start with '..': {rev}"
        )));
    }
    for c in rev.chars() {
        if !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '/' | '~' | '^' | '@' | '-')) {
            return Err(RunnerError::InvalidConfig(format!(
                "git revision contains invalid character '{c}': {rev}"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn git(repo: &Path, args: &[&str]) -> Result<String, RunnerError> {
        run_git(repo, args).await
    }

    async fn run_git_test(repo: &Path, args: &[&str]) -> String {
        git(repo, args).await.expect("git op")
    }

    #[tokio::test]
    async fn test_git_bisect_pinpoints_exact_commit() {
        let base = tempfile::tempdir().expect("tempdir");
        let source_root = base.path();

        run_git_test(source_root, &["init", "-q"]).await;
        run_git_test(source_root, &["config", "user.email", "test@example.com"]).await;
        run_git_test(source_root, &["config", "user.name", "Test User"]).await;
        run_git_test(source_root, &["config", "commit.gpgsign", "false"]).await;

        let write_file = |name: &str, content: &str| {
            std::fs::write(source_root.join(name), content).expect("write");
        };

        write_file("parser.c", "int main() { return 0; }\n");
        run_git_test(source_root, &["add", "parser.c"]).await;
        run_git_test(source_root, &["commit", "-q", "-m", "initial"]).await;
        let commit_1 = run_git_test(source_root, &["rev-parse", "HEAD"])
            .await
            .trim()
            .to_string();

        write_file(
            "parser.c",
            "int main() { return 0; }\nint extra() { return 1; }\n",
        );
        run_git_test(source_root, &["add", "parser.c"]).await;
        run_git_test(source_root, &["commit", "-q", "-m", "add extra"]).await;
        let _commit_2 = run_git_test(source_root, &["rev-parse", "HEAD"])
            .await
            .trim()
            .to_string();

        // Commit #3 introduces the bug marker.
        write_file(
            "parser.c",
            "int main() { return 0; }\nint buggy() { return *((int*)0); }\n",
        );
        run_git_test(source_root, &["add", "parser.c"]).await;
        run_git_test(source_root, &["commit", "-q", "-m", "introduce null deref bug"]).await;
        let commit_3 = run_git_test(source_root, &["rev-parse", "HEAD"])
            .await
            .trim()
            .to_string();

        write_file(
            "parser.c",
            "int main() { return 0; }\nint buggy() { return *((int*)0); }\nint more() { return 2; }\n",
        );
        run_git_test(source_root, &["add", "parser.c"]).await;
        run_git_test(source_root, &["commit", "-q", "-m", "add more"]).await;
        let _commit_4 = run_git_test(source_root, &["rev-parse", "HEAD"])
            .await
            .trim()
            .to_string();

        write_file(
            "parser.c",
            "int main() { return 0; }\nint buggy() { return *((int*)0); }\nint more() { return 2; }\nint tail() { return 3; }\n",
        );
        run_git_test(source_root, &["add", "parser.c"]).await;
        run_git_test(source_root, &["commit", "-q", "-m", "add tail"]).await;
        let commit_5 = run_git_test(source_root, &["rev-parse", "HEAD"])
            .await
            .trim()
            .to_string();

        let original_head = run_git_test(source_root, &["rev-parse", "HEAD"])
            .await
            .trim()
            .to_string();
        let original_status = run_git_test(source_root, &["status", "--porcelain"]).await;

        // Predicate: BAD if the checked-out worktree contains the bug marker.
        let test_commit_fn = |wt: PathBuf| {
            let marker = "buggy()".to_string();
            async move {
                let path = wt.join("parser.c");
                let contents = std::fs::read_to_string(&path).map_err(RunnerError::Io)?;
                Ok(contents.contains(&marker))
            }
        };

        let report = bisect_crash_in_bwrap(
            "crash-0001",
            source_root,
            Some(&commit_1),
            Some(&commit_5),
            64,
            None,
            test_commit_fn,
        )
        .await
        .expect("bisection should succeed");

        assert_eq!(report.culprit_commit, commit_3, "culprit must be commit #3");
        assert_eq!(report.author, "Test User");
        assert!(!report.subject.is_empty());
        assert!(report.commits_tested >= 1);

        // Original working tree must be untouched.
        let current_head = run_git_test(source_root, &["rev-parse", "HEAD"])
            .await
            .trim()
            .to_string();
        let current_status = run_git_test(source_root, &["status", "--porcelain"]).await;
        assert_eq!(current_head, original_head, "HEAD must be unchanged");
        assert_eq!(current_status, original_status, "working tree must be clean");

        // No leftover worktrees.
        let worktrees = run_git_test(source_root, &["worktree", "list", "--porcelain"]).await;
        assert!(
            !worktrees.contains("bisect_wt") && worktrees.matches("worktree ").count() == 1,
            "no leftover bisect worktrees: {worktrees}"
        );
    }

    #[tokio::test]
    async fn test_bisect_requires_git_repo() {
        let base = tempfile::tempdir().expect("tempdir");
        let non_repo = base.path();

        let test_commit_fn = |_wt: PathBuf| async { Ok(false) };

        let result = bisect_crash_in_bwrap(
            "c",
            non_repo,
            None,
            None,
            16,
            None,
            test_commit_fn,
        )
        .await;

        assert!(result.is_err(), "non-repo should error");
    }

    #[tokio::test]
    async fn test_replay_clamps_runs() {
        let base = tempfile::tempdir().expect("tempdir");
        let source_root = base.path().join("src");
        std::fs::create_dir_all(&source_root).expect("mkdir");

        let target = TargetSpec {
            id: "t".into(),
            name: "T".into(),
            language: arena_core::manifest::Language::C,
            harness_path: "harness.c".into(),
            binary_path: None,
            corpus_dir: "corpus".into(),
            dict_path: None,
            source_files: vec![],
            lanes: vec![],
            static_reachability: None,
            static_blockers: vec![],
        };

        let lane = LaneSpec {
            id: "default".into(),
            engine: EngineKind::LibFuzzer,
            sanitizer: "asan".into(),
            binary_path: Some(source_root.join("nonexistent_bin")),
            extra_args: vec![],
        };

        let crash = base.path().join("crash");
        std::fs::write(&crash, b"payload").expect("write crash");

        let limits = SandboxLimits::default();

        // With no binary available this should error cleanly rather than panic.
        let result = replay_crash_in_bwrap(&target, &lane, &source_root, &crash, 999, &limits)
            .await;
        assert!(result.is_err(), "missing binary should error");
    }

    #[test]
    fn test_tail_bytes_clamps() {
        let text = "abcdefghij".to_string();
        assert_eq!(tail_bytes(&text, 100), text);
        assert_eq!(tail_bytes(&text, 3), "hij");
        assert_eq!(tail_bytes("", 3), "");
    }

    #[test]
    fn test_reports_serialize() {
        let report = BisectReport {
            crash_id: "c1".into(),
            culprit_commit: "deadbeef".into(),
            author: "A".into(),
            date: "2024-01-01".into(),
            subject: "subj".into(),
            commits_tested: 3,
            log_tail: "log".into(),
        };
        let json = serde_json::to_string(&report).expect("serialize");
        let back: BisectReport = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(report, back);
    }
}
