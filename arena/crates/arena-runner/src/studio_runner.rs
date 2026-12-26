#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

use arena_core::StudioRunFolder;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot};

use crate::sandbox::RunnerError;

/// Keys/prefixes that should never be passed through to a studio subprocess.
const FORBIDDEN_SECRET_MARKERS: &[&str] = &[
    "API_KEY",
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PRIVATE_KEY",
    "CREDENTIAL",
    "AWS_",
    "GITHUB_",
    "OPENAI_",
    "ANTHROPIC_",
    "SSH_",
    "NODE_AUTH",
];

/// Directories that are never traversed when discovering studio run folders.
const SKIP_DIRS: &[&str] = &[".git", "node_modules", "target", ".venv", "__pycache__"];

/// Marker files that identify a studio run folder.
const MARKER_FILES: &[&str] = &["ranking.json", "summary.json", "manifest.json"];

/// Maximum directory depth explored when discovering run folders.
const MAX_DISCOVERY_DEPTH: usize = 3;

/// Prefixes used to detect inline secrets that must be redacted from output.
const SECRET_PREFIXES: &[&str] = &["sk-", "ghp_", "hf_", "xai-", "Bearer "];

/// Minimum token body length (in bytes) required before redaction triggers.
const MIN_TOKEN_BODY_LEN: usize = 8;

/// Validate `raw` as a contained studio path.
///
/// Rejects empty strings, NUL bytes, and `..` components. The path is
/// canonicalized before being checked against `allowed_roots` (when non-empty).
pub fn validate_studio_path(raw: &str, allowed_roots: &[PathBuf]) -> Result<PathBuf, RunnerError> {
    if raw.is_empty() {
        return Err(RunnerError::InvalidConfig(
            "studio path must not be empty".to_string(),
        ));
    }
    if raw.contains('\0') {
        return Err(RunnerError::InvalidConfig(
            "studio path must not contain NUL bytes".to_string(),
        ));
    }

    let raw_path = Path::new(raw);
    for component in raw_path.components() {
        if component == Component::ParentDir {
            return Err(RunnerError::InvalidConfig(
                "studio path must not contain '..'".to_string(),
            ));
        }
    }

    let canon = std::fs::canonicalize(raw_path).map_err(|e| {
        RunnerError::InvalidConfig(format!("failed to canonicalize studio path: {e}"))
    })?;

    let mut roots: Vec<PathBuf> = Vec::new();
    for root in allowed_roots {
        if let Ok(root_canon) = std::fs::canonicalize(root) {
            roots.push(root_canon);
        }
    }

    if !roots.is_empty() {
        let allowed = roots
            .iter()
            .any(|root| canon == *root || canon.starts_with(root));
        if !allowed {
            return Err(RunnerError::InvalidConfig(
                "path outside allowed roots".to_string(),
            ));
        }
    }

    Ok(canon)
}

/// Build a scrubbed environment for studio subprocesses.
///
/// Any key matching a forbidden secret marker (case-insensitive) is dropped.
/// The returned vector always contains the studio mode and unbuffered markers.
pub fn sanitize_studio_env(extra_env: &[(String, String)]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();

    for (key, value) in extra_env {
        let upper = key.to_ascii_uppercase();
        let forbidden = FORBIDDEN_SECRET_MARKERS
            .iter()
            .any(|marker| upper.contains(marker));
        if !forbidden {
            out.push((key.clone(), value.clone()));
        }
    }

    out.push(("FUZZERLLM_STUDIO_MODE".to_string(), "1".to_string()));
    out.push(("PYTHONUNBUFFERED".to_string(), "1".to_string()));

    out
}

/// Redact inline secret tokens from `input`.
///
/// Tokens with a recognized prefix followed by at least [`MIN_TOKEN_BODY_LEN`]
/// contiguous non-whitespace bytes have their body replaced with `[REDACTED]`.
/// Operates on UTF-8 char boundaries and never panics.
pub fn redact_secrets(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        // Try to match a prefix starting at `i`.
        let mut matched: Option<&str> = None;
        for prefix in SECRET_PREFIXES {
            if input[i..].starts_with(prefix) {
                matched = Some(prefix);
                break;
            }
        }

        if let Some(prefix) = matched {
            let body_start = i + prefix.len();
            // Find end of the contiguous non-whitespace token body.
            let mut body_end = body_start;
            while body_end < len {
                let ch = input[body_end..].chars().next().unwrap_or('\u{0}');
                if ch.is_whitespace() {
                    break;
                }
                body_end += ch.len_utf8();
            }
            let body = &input[body_start..body_end];
            if body.len() >= MIN_TOKEN_BODY_LEN {
                out.push_str(prefix);
                out.push_str("[REDACTED]");
                i = body_end;
                continue;
            }
        }

        // No redaction; copy the next full character.
        let ch = input[i..].chars().next().unwrap_or('\u{0}');
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

/// Discover studio run folders beneath the given roots.
///
/// Traverses up to [`MAX_DISCOVERY_DEPTH`] levels deep, skipping common build
/// and VCS directories, and returns folders that contain studio marker files.
/// Results are bounded by `max_results.clamp(1, 128)`.
pub fn discover_studio_run_folders(roots: &[PathBuf], max_results: usize) -> Vec<StudioRunFolder> {
    let limit = max_results.clamp(1, 128);
    let mut results: Vec<StudioRunFolder> = Vec::new();
    let mut visited: HashSet<PathBuf> = HashSet::new();

    for root in roots {
        if results.len() >= limit {
            break;
        }
        if !root.exists() {
            continue;
        }
        let canonical = std::fs::canonicalize(root).unwrap_or_else(|_| root.clone());
        if !visited.insert(canonical.clone()) {
            continue;
        }
        walk_for_run_folders(&canonical, 0, limit, &mut results);
    }

    results
}

fn walk_for_run_folders(
    dir: &Path,
    depth: usize,
    limit: usize,
    results: &mut Vec<StudioRunFolder>,
) {
    if results.len() >= limit {
        return;
    }

    if is_studio_run_folder(dir) {
        results.push(build_run_folder(dir));
        if results.len() >= limit {
            return;
        }
    }

    if depth >= MAX_DISCOVERY_DEPTH {
        return;
    }

    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => return,
    };

    let mut subdirs: Vec<PathBuf> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if SKIP_DIRS.iter().any(|skip| *skip == name_str) {
            continue;
        }
        subdirs.push(path);
    }
    subdirs.sort();

    for subdir in subdirs {
        if results.len() >= limit {
            return;
        }
        walk_for_run_folders(&subdir, depth + 1, limit, results);
    }
}

fn is_studio_run_folder(dir: &Path) -> bool {
    for marker in MARKER_FILES {
        if dir.join(marker).is_file() {
            return true;
        }
    }
    dir.join("Dockerfile").is_file() && dir.join("build.sh").is_file()
}

fn build_run_folder(dir: &Path) -> StudioRunFolder {
    let name = dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| dir.to_string_lossy().into_owned());

    let id = dir
        .canonicalize()
        .unwrap_or_else(|_| dir.to_path_buf())
        .to_string_lossy()
        .into_owned();

    let created_at_ms = std::fs::metadata(dir)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);

    let (target_count, languages) = inspect_targets(dir);
    let has_oss_fuzz = dir.join("build.sh").is_file() && dir.join("Dockerfile").is_file();

    StudioRunFolder {
        id,
        name,
        path: dir.to_string_lossy().into_owned(),
        created_at_ms: created_at_ms as i64,
        target_count,
        languages,
        has_oss_fuzz,
    }
}

fn inspect_targets(dir: &Path) -> (u32, Vec<String>) {
    let ranking_path = dir.join("ranking.json");
    let contents = match std::fs::read_to_string(&ranking_path) {
        Ok(c) => c,
        Err(_) => return (0, Vec::new()),
    };

    let parsed: Value = match serde_json::from_str(&contents) {
        Ok(v) => v,
        Err(_) => return (0, Vec::new()),
    };

    let mut languages: HashSet<String> = HashSet::new();
    let mut target_count = 0u32;

    let entries = if let Some(arr) = parsed.as_array() {
        arr.clone()
    } else if let Some(arr) = parsed.get("targets").and_then(|v| v.as_array()) {
        arr.clone()
    } else {
        Vec::new()
    };

    for entry in entries {
        target_count += 1;
        if let Some(lang) = entry.get("language").and_then(|v| v.as_str()) {
            languages.insert(lang.to_string());
        }
    }

    let mut langs: Vec<String> = languages.into_iter().collect();
    langs.sort();

    (target_count, langs)
}

/// Handle to a supervised studio job, allowing cancellation.
pub struct StudioJobHandle {
    pub job_id: String,
    cancel_tx: Option<oneshot::Sender<()>>,
}

impl StudioJobHandle {
    /// Create a new handle.
    pub fn new(job_id: String, cancel_tx: Option<oneshot::Sender<()>>) -> Self {
        Self { job_id, cancel_tx }
    }

    /// Trigger cancellation of the job. Returns `true` if a cancel signal was sent.
    pub fn cancel(&mut self) -> bool {
        match self.cancel_tx.take() {
            Some(tx) => tx.send(()).is_ok(),
            None => false,
        }
    }
}

/// Run a studio bridge subprocess with streaming JSON events.
///
/// Spawns `program` with `prefix_args` plus `["arena-bridge", "--stream"]`,
/// writing `payload` to stdin and streaming stdout events. Progress events are
/// forwarded to `event_tx`; the final "result" event is returned.
#[allow(clippy::too_many_arguments)]
pub async fn run_studio_bridge_streaming(
    program: &str,
    prefix_args: &[String],
    payload: Value,
    event_tx: mpsc::Sender<Value>,
    mut cancel_rx: oneshot::Receiver<()>,
) -> Result<Value, RunnerError> {
    let mut cmd = Command::new(program);
    cmd.args(prefix_args);
    cmd.args(["arena-bridge", "--stream"]);
    cmd.kill_on_drop(true);
    cmd.stdin(std::process::Stdio::piped());
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());

    // Scrub environment: keep only safe inherited variables.
    cmd.env_clear();
    for key in ["PATH", "HOME", "VIRTUAL_ENV"] {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }
    for (key, value) in sanitize_studio_env(&[]) {
        cmd.env(key, value);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| RunnerError::ProcessFailed(format!("failed to spawn studio bridge: {e}")))?;

    // Write payload to stdin and close.
    if let Some(mut stdin) = child.stdin.take() {
        let payload_bytes = serde_json::to_vec(&payload)
            .map_err(|e| RunnerError::ProcessFailed(format!("failed to encode payload: {e}")))?;
        if let Err(e) = stdin.write_all(&payload_bytes).await {
            // Best-effort kill and cleanup.
            let _ = child.kill().await;
            return Err(RunnerError::ProcessFailed(format!(
                "failed to write studio payload: {e}"
            )));
        }
        let _ = stdin.shutdown().await;
        drop(stdin);
    }

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| RunnerError::ProcessFailed("studio bridge missing stdout".to_string()))?;
    let mut reader = BufReader::new(stdout);

    let mut final_result: Option<Value> = None;
    let mut line = String::new();

    loop {
        line.clear();
        let n = tokio::select! {
            biased;
            _ = &mut cancel_rx => {
                let _ = child.kill().await;
                return Err(RunnerError::ProcessFailed("studio job cancelled".to_string()));
            }
            res = reader.read_line(&mut line) => {
                res.map_err(|e| RunnerError::ProcessFailed(format!("failed reading stdout: {e}")))?
            }
        };

        if n == 0 {
            break;
        }

        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            continue;
        }

        let redacted = redact_secrets(trimmed);
        let parsed: Value = match serde_json::from_str(&redacted) {
            Ok(v) => v,
            Err(_) => continue,
        };

        let event = parsed.get("event").and_then(|v| v.as_str()).unwrap_or("");
        match event {
            "progress" => {
                let _ = event_tx.send(parsed).await;
            }
            "result" => {
                final_result = Some(parsed);
            }
            _ => {}
        }
    }

    let status = child
        .wait()
        .await
        .map_err(|e| RunnerError::ProcessFailed(format!("failed waiting for studio bridge: {e}")))?;

    if !status.success() {
        return Err(RunnerError::ProcessFailed(format!(
            "studio bridge exited with status {status}"
        )));
    }

    final_result.ok_or_else(|| {
        RunnerError::ProcessFailed("studio bridge produced no result event".to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(prefix: &str) -> PathBuf {
        let mut base = std::env::temp_dir();
        let n = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
        let pid = std::process::id();
        base.push(format!("{prefix}-{pid}-{n}"));
        fs::create_dir_all(&base).expect("create temp dir");
        base
    }

    #[test]
    fn validate_path_valid_within_root() {
        let root = temp_dir("arena-root");
        let sub = root.join("run");
        fs::create_dir_all(&sub).unwrap();

        let resolved = validate_studio_path(sub.to_str().unwrap(), std::slice::from_ref(&root)).unwrap();
        assert!(resolved.starts_with(fs::canonicalize(&root).unwrap()));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn validate_path_rejects_parent_dir() {
        let err = validate_studio_path("../etc/passwd", &[]).unwrap_err();
        assert!(matches!(err, RunnerError::InvalidConfig(_)));
    }

    #[test]
    fn validate_path_rejects_outside_root() {
        let root = temp_dir("arena-root-2");
        let other = temp_dir("arena-other");
        let file = other.join("x");
        fs::write(&file, b"hi").unwrap();

        let err = validate_studio_path(file.to_str().unwrap(), std::slice::from_ref(&root)).unwrap_err();
        assert!(matches!(err, RunnerError::InvalidConfig(_)));

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&other);
    }

    #[test]
    fn validate_path_rejects_empty_and_nul() {
        assert!(matches!(
            validate_studio_path("", &[]).unwrap_err(),
            RunnerError::InvalidConfig(_)
        ));
        assert!(matches!(
            validate_studio_path("foo\0bar", &[]).unwrap_err(),
            RunnerError::InvalidConfig(_)
        ));
    }

    #[test]
    fn sanitize_env_filters_secrets() {
        let extra = vec![
            ("OPENAI_API_KEY".to_string(), "sk-abc".to_string()),
            ("my_secret_value".to_string(), "x".to_string()),
            ("github_Token".to_string(), "y".to_string()),
            ("SSH_AGENT_PID".to_string(), "123".to_string()),
            ("LOG_LEVEL".to_string(), "debug".to_string()),
        ];
        let env = sanitize_studio_env(&extra);

        let keys: Vec<&str> = env.iter().map(|(k, _)| k.as_str()).collect();
        assert!(!keys.iter().any(|k| k.contains("API_KEY")));
        assert!(!keys.iter().any(|k| k.eq_ignore_ascii_case("my_secret_value")));
        assert!(!keys.iter().any(|k| k.eq_ignore_ascii_case("github_token")));
        assert!(!keys.iter().any(|k| k.contains("SSH_")));
        assert!(keys.contains(&"LOG_LEVEL"));
        assert!(env
            .iter()
            .any(|(k, v)| k == "FUZZERLLM_STUDIO_MODE" && v == "1"));
        assert!(env.iter().any(|(k, v)| k == "PYTHONUNBUFFERED" && v == "1"));
    }

    #[test]
    fn redact_secrets_handles_tokens() {
        let input = "key sk-abcdefgh123 and ghp_zzzzzzzzzz and Bearer abcdefghij plus normal";
        let out = redact_secrets(input);
        assert!(out.contains("sk-[REDACTED]"));
        assert!(out.contains("ghp_[REDACTED]"));
        assert!(out.contains("Bearer [REDACTED]"));
        assert!(out.contains("normal"));
        assert!(!out.contains("abcdefgh123"));
        assert!(!out.contains("zzzzzzzzzz"));
        assert!(!out.contains("abcdefghij"));
    }

    #[test]
    fn redact_secrets_short_token_untouched() {
        let input = "prefix sk-short";
        let out = redact_secrets(input);
        assert!(out.contains("sk-short"));
    }

    #[test]
    fn redact_secrets_multibyte_utf8() {
        let input = "ok ✓ sk-日本語トークン文字列 and café";
        let out = redact_secrets(input);
        assert!(out.contains("sk-[REDACTED]"));
        assert!(out.contains("ok ✓"));
        assert!(out.contains("café"));
    }

    #[test]
    fn discover_finds_run_folders() {
        let root = temp_dir("arena-discover");
        let run = root.join("run1");
        fs::create_dir_all(&run).unwrap();
        fs::write(run.join("ranking.json"), b"[]").unwrap();

        let skipped = root.join("node_modules");
        fs::create_dir_all(&skipped).unwrap();
        fs::write(skipped.join("ranking.json"), b"[]").unwrap();

        let found = discover_studio_run_folders(std::slice::from_ref(&root), 10);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "run1");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn discover_respects_max_results() {
        let root = temp_dir("arena-discover-limit");
        for i in 0..5 {
            let run = root.join(format!("run{i}"));
            fs::create_dir_all(&run).unwrap();
            fs::write(run.join("manifest.json"), b"{}").unwrap();
        }
        let found = discover_studio_run_folders(std::slice::from_ref(&root), 2);
        assert_eq!(found.len(), 2);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn job_handle_cancel_sends_once() {
        let (tx, mut rx) = oneshot::channel::<()>();
        let mut handle = StudioJobHandle::new("job-1".to_string(), Some(tx));
        assert!(handle.cancel());
        assert!(rx.try_recv().is_ok());
        assert!(!handle.cancel());
    }
}