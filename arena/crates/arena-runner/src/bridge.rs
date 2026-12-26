#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;

use arena_core::protocol::WsServerMsg;
use crate::sandbox::RunnerError;

/// Configuration for the Python bridge subprocess.
#[derive(Debug, Clone)]
pub struct PythonBridgeConfig {
    /// Path to the `fuzzerllm` binary that implements the `arena-bridge` subcommand.
    pub bin_path: PathBuf,
    /// Timeout (seconds) for quick, non-streaming bridge calls.
    pub quick_timeout_secs: u64,
    /// Timeout (seconds) for the AI-boost streaming call.
    pub boost_timeout_secs: u64,
}

impl Default for PythonBridgeConfig {
    fn default() -> Self {
        Self {
            bin_path: PathBuf::from("fuzzerllm"),
            quick_timeout_secs: 15,
            boost_timeout_secs: 120,
        }
    }
}

impl PythonBridgeConfig {
    /// Resolve the bridge binary path.
    ///
    /// Resolution order:
    /// 1. `FUZZERLLM_BIN` environment variable, if set.
    /// 2. `<repo_hint>/.venv/bin/fuzzerllm`, if that path exists.
    /// 3. `<current_dir>/.venv/bin/fuzzerllm`, if that path exists.
    /// 4. Walk ancestors (up to 6 levels) of `std::env::current_exe()` and
    ///    check for `.venv/bin/fuzzerllm` in each ancestor.
    /// 5. `fuzzerllm` on `PATH` (resolved via `find_binary`), if available.
    /// 6. Falls back to the literal string `fuzzerllm` (relying on the OS to find it).
    pub fn detect(repo_hint: Option<&Path>) -> Self {
        let mut cfg = PythonBridgeConfig::default();

        if let Ok(bin) = std::env::var("FUZZERLLM_BIN") {
            if !bin.is_empty() {
                cfg.bin_path = PathBuf::from(bin);
                return cfg;
            }
        }

        if let Some(repo) = repo_hint {
            let venv_bin = repo.join(".venv").join("bin").join("fuzzerllm");
            if venv_bin.is_file() {
                cfg.bin_path = venv_bin;
                return cfg;
            }
        }

        if let Ok(cwd) = std::env::current_dir() {
            let venv_bin = cwd.join(".venv").join("bin").join("fuzzerllm");
            if venv_bin.is_file() {
                cfg.bin_path = venv_bin;
                return cfg;
            }
        }

        if let Ok(exe) = std::env::current_exe() {
            for ancestor in exe.ancestors().take(6) {
                let venv_bin = ancestor.join(".venv").join("bin").join("fuzzerllm");
                if venv_bin.is_file() {
                    cfg.bin_path = venv_bin;
                    return cfg;
                }
            }
        }

        if let Some(found) = crate::sandbox::find_binary("fuzzerllm") {
            cfg.bin_path = found;
        }

        cfg
    }
}

/// Response from the `false_crash_check` bridge action.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FalseCrashCheckResponse {
    pub ok: bool,
    #[serde(default)]
    pub low_risk: bool,
    #[serde(default)]
    pub risks: Vec<Value>,
    pub error: Option<String>,
}

/// Response from the `export_sarif` bridge action.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SarifExportResponse {
    pub ok: bool,
    pub sarif_path: Option<String>,
    pub sarif: Option<Value>,
    pub error: Option<String>,
}

/// Response from the `ai_boost` bridge action.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AiBoostResponse {
    pub ok: bool,
    #[serde(default)]
    pub target_id: String,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub seeds_added: Vec<String>,
    #[serde(default)]
    pub evolved_harness: Option<String>,
    #[serde(default)]
    pub cov_before: u64,
    #[serde(default)]
    pub cov_after: Option<u64>,
    pub error: Option<String>,
}

/// Response from the `triage_false_crash` bridge action.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FalseCrashTriageResponse {
    pub ok: bool,
    #[serde(default)]
    pub verdict: String,
    #[serde(default)]
    pub crash_frame_in_harness: bool,
    #[serde(default)]
    pub false_crash_score: f64,
    #[serde(default)]
    pub confidence: f64,
    #[serde(default)]
    pub top_frame: String,
    #[serde(default)]
    pub error_kind: String,
    #[serde(default)]
    pub violations: Vec<Value>,
    #[serde(default)]
    pub suggested_harness_guards: Vec<String>,
    pub error: Option<String>,
}

/// Response from the `exploit_advisory` bridge action.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExploitAdvisoryResponse {
    pub ok: bool,
    #[serde(default)]
    pub crash_id: String,
    #[serde(default)]
    pub error_kind: String,
    #[serde(default)]
    pub sanitizer: String,
    #[serde(default)]
    pub access_type: String,
    #[serde(default)]
    pub exploitability: String,
    #[serde(default)]
    pub cwe_id: String,
    #[serde(default)]
    pub cwe_title: String,
    #[serde(default)]
    pub cvss_estimate: f64,
    #[serde(default)]
    pub cvss_vector: String,
    #[serde(default)]
    pub rationale: String,
    #[serde(default)]
    pub remediation_steps: Vec<String>,
    #[serde(default)]
    pub advisory_markdown: String,
    pub error: Option<String>,
}

/// Response from the `bandit_schedule` bridge action.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BanditScheduleResponse {
    pub ok: bool,
    #[serde(default)]
    pub total_cores: u32,
    #[serde(default)]
    pub total_rounds: u32,
    #[serde(default)]
    pub exploration_c: f64,
    #[serde(default)]
    pub rebalanced: bool,
    #[serde(default)]
    pub decisions: Vec<Value>,
    pub error: Option<String>,
}

/// Response from the `root_cause` bridge action.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RootCauseResponse {
    pub ok: bool,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub confidence: f64,
    #[serde(default)]
    pub crash_file: Option<String>,
    #[serde(default)]
    pub crash_line: Option<u32>,
    #[serde(default)]
    pub crash_function: Option<String>,
    #[serde(default)]
    pub offending_statement: String,
    #[serde(default)]
    pub explanation: String,
    #[serde(default)]
    pub suggested_guard: String,
    #[serde(default)]
    pub unified_diff_hint: String,
    #[serde(default)]
    pub cwe_id: String,
    #[serde(default)]
    pub markdown: String,
    pub error: Option<String>,
}

/// Response from the `rank_seeds` bridge action.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SeedRankResponse {
    pub ok: bool,
    #[serde(default)]
    pub corpus_dir: String,
    #[serde(default)]
    pub total_seeds: u64,
    #[serde(default)]
    pub unique_seeds: u64,
    #[serde(default)]
    pub duplicate_seeds: u64,
    #[serde(default)]
    pub hot_count: u64,
    #[serde(default)]
    pub prune_count: u64,
    #[serde(default)]
    pub entries: Vec<Value>,
    pub error: Option<String>,
}

/// Response from the `branch_seeds` bridge action.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BranchSeedsResponse {
    pub ok: bool,
    #[serde(default)]
    pub corpus_dir: String,
    #[serde(default)]
    pub constraints_found: u64,
    #[serde(default)]
    pub seeds_written: u64,
    #[serde(default)]
    pub seed_filenames: Vec<String>,
    pub error: Option<String>,
}

/// Preview of a single synthesized seed returned by the unified synthesis engine.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SynthesisSeedPreview {
    pub filename: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub hex_preview: String,
    pub ascii_preview: String,
    #[serde(default)]
    pub rationale: String,
}

/// Unified response from the `synthesize_seeds` bridge action (all 4 engines).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UnifiedSynthesisResponse {
    pub ok: bool,
    #[serde(default)]
    pub engine: String,
    #[serde(default)]
    pub target_id: String,
    #[serde(default)]
    pub corpus_before: u64,
    #[serde(default)]
    pub corpus_after: u64,
    #[serde(default)]
    pub seeds_added: u64,
    #[serde(default)]
    pub constraints_found: u64,
    #[serde(default)]
    pub seeds: Vec<SynthesisSeedPreview>,
    #[serde(default)]
    pub stages: Vec<Value>,
    pub error: Option<String>,
}

/// Client for the Python `arena-bridge` subprocess.
///
/// All subprocess output is treated as untrusted: no `unsafe` is used and no
/// `.unwrap()` is called on subprocess output.
pub struct PythonBridge {
    cfg: PythonBridgeConfig,
}

async fn spawn_with_retry(
        cmd: &mut Command,
        bin_path: &std::path::Path,
    ) -> Result<tokio::process::Child, RunnerError> {
        for attempt in 0..6u64 {
            match cmd.spawn() {
                Ok(child) => return Ok(child),
                Err(e) => {
                    let is_busy = e.raw_os_error() == Some(26)
                        || e.kind() == std::io::ErrorKind::ExecutableFileBusy;
                    if is_busy && attempt < 5 {
                        tokio::time::sleep(Duration::from_millis(15 * (attempt + 1))).await;
                        continue;
                    }
                    return Err(RunnerError::BridgeError(format!(
                        "failed to spawn bridge {:?}: {}",
                        bin_path, e
                    )));
                }
            }
        }
        Err(RunnerError::BridgeError(format!(
            "failed to spawn bridge {:?}: exhausted retries",
            bin_path
        )))
    }

impl PythonBridge {
    pub fn new(cfg: PythonBridgeConfig) -> Self {
        Self { cfg }
    }

    /// Spawn the bridge binary with the given argv and feed `request` on stdin.
    ///
    /// Returns the child's stdout as a UTF-8 string. Any non-UTF-8 output is
    /// replaced with the replacement character rather than failing the call.
    async fn spawn_collect(
        &self,
        argv: &[String],
        request: &str,
        timeout: Duration,
    ) -> Result<String, RunnerError> {
        self.spawn_collect_with_env(argv, request, timeout, &[]).await
    }

    /// Spawn the bridge binary with the given argv, optional extra environment
    /// variables, and feed `request` on stdin.
    ///
    /// Environment variables are passed ONLY to the child process environment
    /// and are never placed on argv or serialized into logs.
    async fn spawn_collect_with_env(
        &self,
        argv: &[String],
        request: &str,
        timeout: Duration,
        env_vars: &[(String, String)],
    ) -> Result<String, RunnerError> {
        let mut cmd = Command::new(&self.cfg.bin_path);
        cmd.args(argv)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        for (k, v) in env_vars {
            cmd.env(k, v);
        }

        let mut child =
            spawn_with_retry(&mut cmd, &self.cfg.bin_path).await?;

        let mut stdin = child.stdin.take().ok_or_else(|| {
            RunnerError::BridgeError("bridge stdin was not piped".to_string())
        })?;

        let write = tokio::time::timeout(
            timeout,
            stdin.write_all(request.as_bytes()),
        )
        .await;
        match write {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                if e.kind() == std::io::ErrorKind::BrokenPipe {
                    // The child exited before we finished writing the request.
                    // Do not kill it or return early; fall through to collecting
                    // its exit code and stderr so the child's error message is
                    // surfaced to the caller.
                } else {
                    let _ = stdin.shutdown().await;
                    let _ = child.kill().await;
                    return Err(RunnerError::BridgeError(format!(
                        "failed to write request to bridge: {}",
                        e
                    )));
                }
            }
            Err(_) => {
                let _ = stdin.shutdown().await;
                let _ = child.kill().await;
                return Err(RunnerError::BridgeError(format!(
                    "timed out writing request after {:?}",
                    timeout
                )));
            }
        }
        drop(stdin);

        let output = tokio::time::timeout(timeout, child.wait_with_output()).await.map_err(|_| {
            RunnerError::BridgeError(format!("timed out waiting for bridge after {:?}", timeout))
        })?;
        let output = output.map_err(|e| {
            RunnerError::BridgeError(format!("failed to wait for bridge: {}", e))
        })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let trimmed = stderr.trim();
            return Err(RunnerError::BridgeError(format!(
                "bridge exited with status {}: {}",
                output.status,
                if trimmed.is_empty() {
                    "no stderr".to_string()
                } else {
                    trimmed.to_string()
                }
            )));
        }

        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }

    /// Spawn the bridge binary with streaming stdout.
    ///
    /// Returns a line reader over the child's stdout. The caller is responsible
    /// for reading lines and eventually dropping the child.
    async fn spawn_stream(
        &self,
        argv: &[String],
        request: &str,
        timeout: Duration,
    ) -> Result<(tokio::process::Child, BufReader<tokio::process::ChildStdout>), RunnerError> {
        let mut child = Command::new(&self.cfg.bin_path)
            .args(argv)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| {
                RunnerError::BridgeError(format!(
                    "failed to spawn bridge {:?}: {}",
                    self.cfg.bin_path, e
                ))
            })?;

        let stdout = child.stdout.take().ok_or_else(|| {
            RunnerError::BridgeError("bridge stdout was not piped".to_string())
        })?;
        let reader = BufReader::new(stdout);

        let mut stdin = child.stdin.take().ok_or_else(|| {
            RunnerError::BridgeError("bridge stdin was not piped".to_string())
        })?;

        let write = tokio::time::timeout(
            timeout,
            stdin.write_all(request.as_bytes()),
        )
        .await;
        match write {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                let _ = stdin.shutdown().await;
                let _ = child.kill().await;
                return Err(RunnerError::BridgeError(format!(
                    "failed to write request to bridge: {}",
                    e
                )));
            }
            Err(_) => {
                let _ = stdin.shutdown().await;
                let _ = child.kill().await;
                return Err(RunnerError::BridgeError(format!(
                    "timed out writing request after {:?}",
                    timeout
                )));
            }
        }
        drop(stdin);

        Ok((child, reader))
    }

    /// Run the `false_crash_check` bridge action.
    pub async fn check_false_crash(
        &self,
        language: &str,
        harness_path: &Path,
    ) -> Result<FalseCrashCheckResponse, RunnerError> {
        let payload = serde_json::json!({
            "action": "false_crash_check",
            "language": language,
            "harness_path": harness_path.to_string_lossy(),
        });
        let request = serde_json::to_string(&payload)
            .map_err(|e| RunnerError::BridgeError(format!("failed to serialize request: {}", e)))?;

        let argv = vec!["arena-bridge".to_string()];
        let stdout = self
            .spawn_collect(&argv, &request, Duration::from_secs(self.cfg.quick_timeout_secs))
            .await?;

        let value: Value = serde_json::from_str(&stdout).map_err(|e| {
            RunnerError::BridgeError(format!("failed to parse bridge JSON response: {}: {}", e, stdout))
        })?;

        let resp: FalseCrashCheckResponse = serde_json::from_value(value).map_err(|e| {
            RunnerError::BridgeError(format!("failed to deserialize FalseCrashCheckResponse: {}", e))
        })?;

        Ok(resp)
    }

    /// Run the `export_sarif` bridge action.
    pub async fn export_sarif(
        &self,
        crashes: &[Value],
        out_path: &Path,
    ) -> Result<SarifExportResponse, RunnerError> {
        let payload = serde_json::json!({
            "action": "export_sarif",
            "crashes": crashes,
            "out_path": out_path.to_string_lossy(),
        });
        let request = serde_json::to_string(&payload)
            .map_err(|e| RunnerError::BridgeError(format!("failed to serialize request: {}", e)))?;

        let argv = vec!["arena-bridge".to_string()];
        let stdout = self
            .spawn_collect(&argv, &request, Duration::from_secs(self.cfg.quick_timeout_secs))
            .await?;

        let value: Value = serde_json::from_str(&stdout).map_err(|e| {
            RunnerError::BridgeError(format!("failed to parse bridge JSON response: {}: {}", e, stdout))
        })?;

        let resp: SarifExportResponse = serde_json::from_value(value).map_err(|e| {
            RunnerError::BridgeError(format!("failed to deserialize SarifExportResponse: {}", e))
        })?;

        Ok(resp)
    }

    /// Run the `triage_false_crash` bridge action (M246 FalseCrashReducer).
    pub async fn triage_false_crash(
        &self,
        stack_trace: &str,
        error_kind: &str,
        language: &str,
        harness_path: Option<&Path>,
        target_path: Option<&Path>,
    ) -> Result<FalseCrashTriageResponse, RunnerError> {
        let payload = serde_json::json!({
            "action": "triage_false_crash",
            "stack_trace": stack_trace,
            "error_kind": error_kind,
            "language": language,
            "harness_path": harness_path.map(|p| p.to_string_lossy().to_string()),
            "target_path": target_path.map(|p| p.to_string_lossy().to_string()),
        });
        let request = serde_json::to_string(&payload)
            .map_err(|e| RunnerError::BridgeError(format!("failed to serialize request: {}", e)))?;

        let argv = vec!["arena-bridge".to_string()];
        let stdout = self
            .spawn_collect(&argv, &request, Duration::from_secs(self.cfg.quick_timeout_secs))
            .await?;

        let value: Value = serde_json::from_str(&stdout).map_err(|e| {
            RunnerError::BridgeError(format!("failed to parse bridge JSON response: {}: {}", e, stdout))
        })?;

        let resp: FalseCrashTriageResponse = serde_json::from_value(value).map_err(|e| {
            RunnerError::BridgeError(format!("failed to deserialize FalseCrashTriageResponse: {}", e))
        })?;

        Ok(resp)
    }

    /// Run the `exploit_advisory` bridge action.
    pub async fn exploit_advisory(
        &self,
        crash_id: &str,
        error_kind: &str,
        raw_stderr: &str,
        sanitizer: &str,
        target_name: &str,
        pov_sha256: &str,
    ) -> Result<ExploitAdvisoryResponse, RunnerError> {
        let payload = serde_json::json!({
            "action": "exploit_advisory",
            "crash_id": crash_id,
            "error_kind": error_kind,
            "raw_stderr": raw_stderr,
            "sanitizer": sanitizer,
            "target_name": target_name,
            "pov_sha256": pov_sha256,
        });
        let request = serde_json::to_string(&payload)
            .map_err(|e| RunnerError::BridgeError(format!("failed to serialize request: {}", e)))?;

        let argv = vec!["arena-bridge".to_string()];
        let stdout = self
            .spawn_collect(&argv, &request, Duration::from_secs(self.cfg.quick_timeout_secs))
            .await?;

        let value: Value = serde_json::from_str(&stdout).map_err(|e| {
            RunnerError::BridgeError(format!("failed to parse bridge JSON response: {}: {}", e, stdout))
        })?;

        let resp: ExploitAdvisoryResponse = serde_json::from_value(value).map_err(|e| {
            RunnerError::BridgeError(format!("failed to deserialize ExploitAdvisoryResponse: {}", e))
        })?;

        Ok(resp)
    }

    /// Run the `bandit_schedule` bridge action.
    pub async fn bandit_schedule(
        &self,
        targets: &[Value],
        total_cores: u32,
        total_rounds: u32,
    ) -> Result<BanditScheduleResponse, RunnerError> {
        let payload = serde_json::json!({
            "action": "bandit_schedule",
            "targets": targets,
            "total_cores": total_cores,
            "total_rounds": total_rounds,
        });
        let request = serde_json::to_string(&payload)
            .map_err(|e| RunnerError::BridgeError(format!("failed to serialize request: {}", e)))?;

        let argv = vec!["arena-bridge".to_string()];
        let stdout = self
            .spawn_collect(&argv, &request, Duration::from_secs(self.cfg.quick_timeout_secs))
            .await?;

        let value: Value = serde_json::from_str(&stdout).map_err(|e| {
            RunnerError::BridgeError(format!("failed to parse bridge JSON response: {}: {}", e, stdout))
        })?;

        let resp: BanditScheduleResponse = serde_json::from_value(value).map_err(|e| {
            RunnerError::BridgeError(format!("failed to deserialize BanditScheduleResponse: {}", e))
        })?;

        Ok(resp)
    }

    /// Run the `root_cause` bridge action.
    pub async fn analyze_root_cause(
        &self,
        raw_stderr: &str,
        source_path: Option<&Path>,
        language: &str,
        error_kind: &str,
    ) -> Result<RootCauseResponse, RunnerError> {
        let payload = serde_json::json!({
            "action": "root_cause",
            "raw_stderr": raw_stderr,
            "source_path": source_path.map(|p| p.to_string_lossy().into_owned()),
            "language": language,
            "error_kind": error_kind,
        });
        let request = serde_json::to_string(&payload)
            .map_err(|e| RunnerError::BridgeError(format!("failed to serialize request: {}", e)))?;

        let argv = vec!["arena-bridge".to_string()];
        let stdout = self
            .spawn_collect(&argv, &request, Duration::from_secs(self.cfg.quick_timeout_secs))
            .await?;

        let value: Value = serde_json::from_str(&stdout).map_err(|e| {
            RunnerError::BridgeError(format!("failed to parse bridge JSON response: {}: {}", e, stdout))
        })?;

        let resp: RootCauseResponse = serde_json::from_value(value).map_err(|e| {
            RunnerError::BridgeError(format!("failed to deserialize RootCauseResponse: {}", e))
        })?;

        Ok(resp)
    }

    /// Run the `rank_seeds` bridge action.
    pub async fn rank_corpus_seeds(&self, corpus_dir: &Path) -> Result<SeedRankResponse, RunnerError> {
        let payload = serde_json::json!({
            "action": "rank_seeds",
            "corpus_dir": corpus_dir.to_string_lossy(),
        });
        let request = serde_json::to_string(&payload)
            .map_err(|e| RunnerError::BridgeError(format!("failed to serialize request: {}", e)))?;

        let argv = vec!["arena-bridge".to_string()];
        let stdout = self
            .spawn_collect(&argv, &request, Duration::from_secs(self.cfg.quick_timeout_secs))
            .await?;

        let value: Value = serde_json::from_str(&stdout).map_err(|e| {
            RunnerError::BridgeError(format!("failed to parse bridge JSON response: {}: {}", e, stdout))
        })?;

        let resp: SeedRankResponse = serde_json::from_value(value).map_err(|e| {
            RunnerError::BridgeError(format!("failed to deserialize SeedRankResponse: {}", e))
        })?;

        Ok(resp)
    }

    /// Run the `branch_seeds` bridge action.
    pub async fn synthesize_branch_seeds(
        &self,
        source_files: &[PathBuf],
        corpus_dir: &Path,
        max_seeds: u32,
    ) -> Result<BranchSeedsResponse, RunnerError> {
        let payload = serde_json::json!({
            "action": "branch_seeds",
            "source_files": source_files.iter().map(|p| p.to_string_lossy().into_owned()).collect::<Vec<_>>(),
            "corpus_dir": corpus_dir.to_string_lossy(),
            "max_seeds": max_seeds,
        });
        let request = serde_json::to_string(&payload)
            .map_err(|e| RunnerError::BridgeError(format!("failed to serialize request: {}", e)))?;

        let argv = vec!["arena-bridge".to_string()];
        let stdout = self
            .spawn_collect(&argv, &request, Duration::from_secs(self.cfg.quick_timeout_secs))
            .await?;

        let value: Value = serde_json::from_str(&stdout).map_err(|e| {
            RunnerError::BridgeError(format!("failed to parse bridge JSON response: {}: {}", e, stdout))
        })?;

        let resp: BranchSeedsResponse = serde_json::from_value(value).map_err(|e| {
            RunnerError::BridgeError(format!("failed to deserialize BranchSeedsResponse: {}", e))
        })?;

        Ok(resp)
    }

    /// Run the unified 4-engine `synthesize_seeds` bridge action.
    ///
    /// SECURITY INVARIANT: provider credentials (`base_url`, `api_key`, `model`,
    /// `protocol`) are passed ONLY as child process environment variables
    /// (`FUZZERLLM_SYNTH_BASE_URL`, `FUZZERLLM_SYNTH_API_KEY`,
    /// `FUZZERLLM_SYNTH_MODEL`, `FUZZERLLM_SYNTH_PROTOCOL`). They are NEVER
    /// placed on command-line argv and NEVER serialized into the request
    /// payload or logs.
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    pub async fn synthesize_seeds(
        &self,
        target_id: &str,
        engine: &str,
        source_files: &[PathBuf],
        corpus_dir: &Path,
        max_seeds: u32,
        blocker_file: Option<&str>,
        blocker_line: Option<u32>,
        blocker_kind: Option<&str>,
        provider_env: Option<(&str, Option<&str>, Option<&str>, Option<&str>)>,
    ) -> Result<UnifiedSynthesisResponse, RunnerError> {
        let payload = serde_json::json!({
            "action": "synthesize_seeds",
            "target_id": target_id,
            "engine": engine,
            "source_files": source_files
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect::<Vec<_>>(),
            "corpus_dir": corpus_dir.to_string_lossy(),
            "max_seeds": max_seeds,
            "blocker_file": blocker_file,
            "blocker_line": blocker_line,
            "blocker_kind": blocker_kind,
        });
        let request = serde_json::to_string(&payload)
            .map_err(|e| RunnerError::BridgeError(format!("failed to serialize request: {}", e)))?;

        // Build child-only environment variables for provider credentials.
        // These are never placed on argv and never serialized into the payload.
        let mut env_vars: Vec<(String, String)> = Vec::new();
        if let Some((base_url, api_key, model, protocol)) = provider_env {
            env_vars.push((
                "FUZZERLLM_SYNTH_BASE_URL".to_string(),
                base_url.to_string(),
            ));
            if let Some(key) = api_key {
                env_vars.push(("FUZZERLLM_SYNTH_API_KEY".to_string(), key.to_string()));
            }
            if let Some(m) = model {
                env_vars.push(("FUZZERLLM_SYNTH_MODEL".to_string(), m.to_string()));
            }
            if let Some(p) = protocol {
                env_vars.push(("FUZZERLLM_SYNTH_PROTOCOL".to_string(), p.to_string()));
            }
        }

        let argv = vec!["arena-bridge".to_string()];
        let stdout = self
            .spawn_collect_with_env(
                &argv,
                &request,
                Duration::from_secs(self.cfg.boost_timeout_secs),
                &env_vars,
            )
            .await?;

        let value: Value = serde_json::from_str(&stdout).map_err(|e| {
            RunnerError::BridgeError(format!(
                "failed to parse bridge JSON response: {}: {}",
                e, stdout
            ))
        })?;

        let resp: UnifiedSynthesisResponse = serde_json::from_value(value).map_err(|e| {
            RunnerError::BridgeError(format!(
                "failed to deserialize UnifiedSynthesisResponse: {}",
                e
            ))
        })?;

        Ok(resp)
    }

    /// Run the `ai_boost` bridge action with streaming progress.
    ///
    /// Progress events (`"event": "progress"`) are forwarded to `progress_tx`
    /// (if provided) as `WsServerMsg::BoostProgress`. The final result line
    /// (`"event": "result"`, or a plain JSON object with an `"ok"` field) is
    /// deserialized into `AiBoostResponse`.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_ai_boost(
        &self,
        target_id: &str,
        bundle_dir: &Path,
        corpus_dir: &Path,
        uncovered_blockers: &[Value],
        mode: &str,
        dangerously_execute: bool,
        progress_tx: Option<mpsc::Sender<WsServerMsg>>,
    ) -> Result<AiBoostResponse, RunnerError> {
        let payload = serde_json::json!({
            "action": "ai_boost",
            "target_id": target_id,
            "bundle_dir": bundle_dir.to_string_lossy(),
            "corpus_dir": corpus_dir.to_string_lossy(),
            "uncovered_blockers": uncovered_blockers,
            "mode": mode,
            "dangerously_execute": dangerously_execute,
        });
        let request = serde_json::to_string(&payload)
            .map_err(|e| RunnerError::BridgeError(format!("failed to serialize request: {}", e)))?;

        let argv = vec!["arena-bridge".to_string(), "--stream".to_string()];
        let (mut child, mut reader) = self
            .spawn_stream(&argv, &request, Duration::from_secs(self.cfg.boost_timeout_secs))
            .await?;

        // Enforce an overall deadline for the entire boost operation.
        let deadline = Instant::now() + Duration::from_secs(self.cfg.boost_timeout_secs);

        // Drain stderr in a background task (bounded) so stderr pipe buffers
        // can never deadlock the child.
        let stderr = child.stderr.take();
        if let Some(mut stderr) = stderr {
            let (stderr_tx, _stderr_rx) = mpsc::channel::<Vec<u8>>(16);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match stderr.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => {
                            if stderr_tx.send(buf[..n].to_vec()).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            });
        }

        let mut last_result: Option<AiBoostResponse> = None;

        loop {
            // Check the overall deadline.
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                let _ = child.kill().await;
                return Err(RunnerError::BridgeError(format!(
                    "timed out reading bridge stream after {:?}",
                    Duration::from_secs(self.cfg.boost_timeout_secs)
                )));
            }

            let line = {
                let mut buf = Vec::new();
                let read = tokio::time::timeout(
                    remaining,
                    reader.read_until(b'\n', &mut buf),
                )
                .await;
                match read {
                    Ok(Ok(0)) => break,
                    Ok(Ok(_)) => Some(buf),
                    Ok(Err(e)) => {
                        let _ = child.kill().await;
                        return Err(RunnerError::BridgeError(format!(
                            "failed to read bridge stream: {}",
                            e
                        )));
                    }
                    Err(_) => {
                        let _ = child.kill().await;
                        return Err(RunnerError::BridgeError(format!(
                            "timed out reading bridge stream after {:?}",
                            Duration::from_secs(self.cfg.boost_timeout_secs)
                        )));
                    }
                }
            };

            let Some(bytes) = line else { continue };
            let text = String::from_utf8_lossy(&bytes);
            let trimmed = text.trim();
            if trimmed.is_empty() {
                continue;
            }

            let value: Value = match serde_json::from_str(trimmed) {
                Ok(v) => v,
                Err(e) => {
                    let _ = child.kill().await;
                    return Err(RunnerError::BridgeError(format!(
                        "failed to parse bridge JSONL line: {}: {}",
                        e, trimmed
                    )));
                }
            };

            let event = value.get("event").and_then(Value::as_str);
            match event {
                Some("progress") => {
                    let target = value
                        .get("target_id")
                        .and_then(Value::as_str)
                        .unwrap_or(target_id)
                        .to_string();
                    let stage = value
                        .get("stage")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let message = value
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let cov_before = value
                        .get("cov_before")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let cov_after = value.get("cov_after").and_then(Value::as_u64);
                    let done = value.get("done").and_then(Value::as_bool).unwrap_or(false);

                    let msg = WsServerMsg::BoostProgress {
                        target_id: target,
                        stage,
                        message,
                        cov_before,
                        cov_after,
                        done,
                    };

                    if let Some(tx) = &progress_tx {
                        if tx.send(msg).await.is_err() {
                            let _ = child.kill().await;
                            return Err(RunnerError::BridgeError(
                                "progress receiver dropped".to_string(),
                            ));
                        }
                    }
                }
                Some("result") => {
                    let resp: AiBoostResponse = serde_json::from_value(value).map_err(|e| {
                        RunnerError::BridgeError(format!(
                            "failed to deserialize AiBoostResponse: {}",
                            e
                        ))
                    })?;
                    last_result = Some(resp);
                    break;
                }
                _ => {
                    // Plain JSON object with an "ok" field is treated as the final result.
                    if value.get("ok").is_some() {
                        let resp: AiBoostResponse = serde_json::from_value(value).map_err(|e| {
                            RunnerError::BridgeError(format!(
                                "failed to deserialize AiBoostResponse: {}",
                                e
                            ))
                        })?;
                        last_result = Some(resp);
                        break;
                    }
                }
            }
        }

        let _ = child.wait().await;

        last_result.ok_or_else(|| {
            RunnerError::BridgeError("bridge produced no result".to_string())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    static TMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn write_mock_script(path: &Path, contents: &str) {
    use std::io::Write;

    let seq = TMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let pid = std::process::id();
    let mut tmp = path.to_path_buf();
    if let Some(name) = path.file_name() {
        let tmp_name = format!("{}.tmp.{}.{}", name.to_string_lossy(), pid, seq);
        tmp.set_file_name(tmp_name);
    } else {
        tmp = path.to_path_buf();
    }

    let mut file = std::fs::File::create(&tmp).expect("create mock script temp file");
    file.write_all(contents.as_bytes()).expect("write mock script temp file");
    file.sync_all().expect("sync mock script temp file");
    drop(file);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))
            .expect("set mock script permissions");
    }

    std::fs::rename(&tmp, path).expect("rename mock script into place");
}

    fn mock_bin_dir() -> PathBuf {
        let dir = std::env::temp_dir().join("arena_bridge_test_bin");
        let _ = std::fs::create_dir_all(&dir);
        dir
    }

    fn mock_bin(name: &str) -> PathBuf {
        let mut p = mock_bin_dir();
        p.push(name);
        p
    }

    #[tokio::test]
    async fn test_check_false_crash_parses_response() {
        let bin = mock_bin("mock_false_crash.py");
        write_mock_script(
            &bin,
            r#"#!/usr/bin/env python3
import sys, json
data = json.load(sys.stdin)
assert data["action"] == "false_crash_check"
assert data["language"] == "rust"
assert "harness_path" in data
print(json.dumps({
    "ok": True,
    "low_risk": False,
    "risks": [{"kind": "timing", "score": 0.5}],
    "error": None,
}))
"#,
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bin, PermissionsExt::from_mode(0o755))
                .expect("chmod mock script");
        }

        let cfg = PythonBridgeConfig {
            bin_path: bin,
            quick_timeout_secs: 15,
            boost_timeout_secs: 120,
        };
        let bridge = PythonBridge::new(cfg);

        let result = bridge
            .check_false_crash("rust", Path::new("/tmp/harness.rs"))
            .await;
        assert!(result.is_ok(), "expected ok, got {:?}", result);
        let resp = result.unwrap();
        assert!(resp.ok);
        assert!(!resp.low_risk);
        assert_eq!(resp.risks.len(), 1);
        assert!(resp.error.is_none());
    }

    #[tokio::test]
    async fn test_export_sarif_parses_response() {
        let bin = mock_bin("mock_sarif.py");
        write_mock_script(
            &bin,
            r#"#!/usr/bin/env python3
import sys, json
data = json.load(sys.stdin)
assert data["action"] == "export_sarif"
assert "crashes" in data
assert "out_path" in data
print(json.dumps({
    "ok": True,
    "sarif_path": "/tmp/out.sarif",
    "sarif": {"$schema": "https://json.schemastore.org/sarif-2.1.0.json"},
    "error": None,
}))
"#,
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bin, PermissionsExt::from_mode(0o755))
                .expect("chmod mock script");
        }

        let cfg = PythonBridgeConfig {
            bin_path: bin,
            quick_timeout_secs: 15,
            boost_timeout_secs: 120,
        };
        let bridge = PythonBridge::new(cfg);

        let crashes = vec![serde_json::json!({"id": "c1"}), serde_json::json!({"id": "c2"})];
        let result = bridge.export_sarif(&crashes, Path::new("/tmp/out.sarif")).await;
        assert!(result.is_ok(), "expected ok, got {:?}", result);
        let resp = result.unwrap();
        assert!(resp.ok);
        assert_eq!(resp.sarif_path.as_deref(), Some("/tmp/out.sarif"));
        assert!(resp.sarif.is_some());
    }

    #[tokio::test]
    async fn test_run_ai_boost_streams_and_parses_result() {
        let bin = mock_bin("mock_boost.py");
        write_mock_script(
            &bin,
            r#"#!/usr/bin/env python3
import sys, json
data = json.load(sys.stdin)
assert data["action"] == "ai_boost"
assert data["target_id"] == "target-1"
assert data["mode"] == "fast"
assert data["dangerously_execute"] is True
sys.stdout.write(json.dumps({
    "event": "progress",
    "stage": "collecting",
    "message": "gathering seeds",
    "cov_before": 100,
    "cov_after": 120,
    "done": False,
}) + "\n")
sys.stdout.flush()
sys.stdout.write(json.dumps({
    "event": "progress",
    "stage": "evolving",
    "message": "evolving harness",
    "cov_before": 120,
    "cov_after": 150,
    "done": False,
}) + "\n")
sys.stdout.flush()
sys.stdout.write(json.dumps({
    "event": "result",
    "ok": True,
    "target_id": "target-1",
    "mode": "fast",
    "seeds_added": ["s1", "s2"],
    "evolved_harness": "def harness(x): ...",
    "cov_before": 100,
    "cov_after": 150,
    "error": None,
}) + "\n")
sys.stdout.flush()
"#,
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bin, PermissionsExt::from_mode(0o755))
                .expect("chmod mock script");
        }

        let cfg = PythonBridgeConfig {
            bin_path: bin,
            quick_timeout_secs: 15,
            boost_timeout_secs: 120,
        };
        let bridge = PythonBridge::new(cfg);

        let (tx, mut rx) = mpsc::channel::<WsServerMsg>(8);
        let result = bridge
            .run_ai_boost(
                "target-1",
                Path::new("/tmp/bundle"),
                Path::new("/tmp/corpus"),
                &[],
                "fast",
                true,
                Some(tx),
            )
            .await;
        assert!(result.is_ok(), "expected ok, got {:?}", result);
        let resp = result.unwrap();
        assert!(resp.ok);
        assert_eq!(resp.target_id, "target-1");
        assert_eq!(resp.mode, "fast");
        assert_eq!(resp.seeds_added, vec!["s1", "s2"]);
        assert_eq!(resp.cov_before, 100);
        assert_eq!(resp.cov_after, Some(150));
        assert!(resp.error.is_none());

        // Verify we received the two progress events.
        let mut progress_count = 0;
        while let Some(msg) = rx.recv().await {
            if matches!(msg, WsServerMsg::BoostProgress { .. }) {
                progress_count += 1;
            }
        }
        assert_eq!(progress_count, 2, "expected 2 progress events");
    }

    #[tokio::test]
    async fn test_detect_finds_venv_fuzzerllm_in_repo_hint() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = std::env::temp_dir().join("arena_bridge_detect_test");
        let _ = std::fs::remove_dir_all(&tmp);
        let venv_bin = tmp.join(".venv").join("bin");
        let _ = std::fs::create_dir_all(&venv_bin);
        let fuzzerllm = venv_bin.join("fuzzerllm");
        std::fs::write(&fuzzerllm, "#!/bin/sh\n").expect("write fuzzerllm");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&fuzzerllm, PermissionsExt::from_mode(0o755))
                .expect("chmod fuzzerllm");
        }

        // Ensure FUZZERLLM_BIN is unset so the repo_hint path is exercised.
        std::env::remove_var("FUZZERLLM_BIN");

        let cfg = PythonBridgeConfig::detect(Some(&tmp));
        assert_eq!(cfg.bin_path, fuzzerllm, "detect should find venv fuzzerllm in repo hint");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn test_rank_corpus_seeds_parses_response() {
        let bin = mock_bin("mock_rank_seeds.py");
        write_mock_script(
            &bin,
            r#"#!/usr/bin/env python3
import sys, json
data = json.load(sys.stdin)
assert data["action"] == "rank_seeds"
assert "corpus_dir" in data
print(json.dumps({
    "ok": True,
    "corpus_dir": "/tmp/corpus",
    "total_seeds": 10,
    "unique_seeds": 8,
    "duplicate_seeds": 2,
    "hot_count": 3,
    "prune_count": 1,
    "entries": [{"seed": "a", "score": 0.9}, {"seed": "b", "score": 0.5}],
    "error": None,
}))
"#,
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bin, PermissionsExt::from_mode(0o755))
                .expect("chmod mock script");
        }

        let cfg = PythonBridgeConfig {
            bin_path: bin,
            quick_timeout_secs: 15,
            boost_timeout_secs: 120,
        };
        let bridge = PythonBridge::new(cfg);

        let result = bridge.rank_corpus_seeds(Path::new("/tmp/corpus")).await;
        assert!(result.is_ok(), "expected ok, got {:?}", result);
        let resp = result.unwrap();
        assert!(resp.ok);
        assert_eq!(resp.corpus_dir, "/tmp/corpus");
        assert_eq!(resp.total_seeds, 10);
        assert_eq!(resp.unique_seeds, 8);
        assert_eq!(resp.duplicate_seeds, 2);
        assert_eq!(resp.hot_count, 3);
        assert_eq!(resp.prune_count, 1);
        assert_eq!(resp.entries.len(), 2);
        assert!(resp.error.is_none());
    }

    #[tokio::test]
    async fn test_analyze_root_cause_parses_response() {
        let bin = mock_bin("mock_root_cause.py");
        write_mock_script(
            &bin,
            r#"#!/usr/bin/env python3
import sys, json
data = json.load(sys.stdin)
assert data["action"] == "root_cause"
assert data["language"] == "c"
assert data["error_kind"] == "heap-use-after-free"
print(json.dumps({
    "ok": True,
    "category": "use-after-free",
    "confidence": 0.92,
    "crash_file": "src/parse.c",
    "crash_line": 42,
    "crash_function": "parse_header",
    "offending_statement": "free(buf); use(buf);",
    "explanation": "Buffer freed before last use.",
    "suggested_guard": "Move free() after last dereference.",
    "unified_diff_hint": "-free(buf);\n+use(buf);\n+free(buf);",
    "cwe_id": "CWE-416",
    "markdown": "Root Cause: use-after-free in parse_header.",
    "error": None,
}))
"#,
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bin, PermissionsExt::from_mode(0o755))
                .expect("chmod mock script");
        }

        let cfg = PythonBridgeConfig {
            bin_path: bin,
            quick_timeout_secs: 15,
            boost_timeout_secs: 120,
        };
        let bridge = PythonBridge::new(cfg);

        let result = bridge
            .analyze_root_cause(
                "AddressSanitizer: heap-use-after-free",
                Some(Path::new("src/parse.c")),
                "c",
                "heap-use-after-free",
            )
            .await;
        assert!(result.is_ok(), "expected ok, got {:?}", result);
        let resp = result.unwrap();
        assert!(resp.ok);
        assert_eq!(resp.category, "use-after-free");
        assert!((resp.confidence - 0.92).abs() < 1e-6);
        assert_eq!(resp.crash_file.as_deref(), Some("src/parse.c"));
        assert_eq!(resp.crash_line, Some(42));
        assert_eq!(resp.crash_function.as_deref(), Some("parse_header"));
        assert_eq!(resp.cwe_id, "CWE-416");
        assert!(resp.error.is_none());
    }

    #[tokio::test]
    async fn test_synthesize_branch_seeds_parses_response() {
        let bin = mock_bin("mock_branch_seeds.py");
        write_mock_script(
            &bin,
            r#"#!/usr/bin/env python3
import sys, json
data = json.load(sys.stdin)
assert data["action"] == "branch_seeds"
assert "source_files" in data
assert "corpus_dir" in data
assert "max_seeds" in data
print(json.dumps({
    "ok": True,
    "corpus_dir": "/tmp/corpus",
    "constraints_found": 5,
    "seeds_written": 3,
    "seed_filenames": ["seed1.bin", "seed2.bin", "seed3.bin"],
    "error": None,
}))
"#,
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bin, PermissionsExt::from_mode(0o755))
                .expect("chmod mock script");
        }

        let cfg = PythonBridgeConfig {
            bin_path: bin,
            quick_timeout_secs: 15,
            boost_timeout_secs: 120,
        };
        let bridge = PythonBridge::new(cfg);

        let sources = vec![PathBuf::from("src/a.c"), PathBuf::from("src/b.c")];
        let result = bridge
            .synthesize_branch_seeds(&sources, Path::new("/tmp/corpus"), 10)
            .await;
        assert!(result.is_ok(), "expected ok, got {:?}", result);
        let resp = result.unwrap();
        assert!(resp.ok);
        assert_eq!(resp.corpus_dir, "/tmp/corpus");
        assert_eq!(resp.constraints_found, 5);
        assert_eq!(resp.seeds_written, 3);
        assert_eq!(resp.seed_filenames, vec!["seed1.bin", "seed2.bin", "seed3.bin"]);
        assert!(resp.error.is_none());
    }

    #[tokio::test]
    async fn test_synthesize_seeds_parses_response() {
        let bin = mock_bin("mock_synthesize_seeds.py");
        write_mock_script(
            &bin,
            r#"#!/usr/bin/env python3
import sys, json, os
data = json.load(sys.stdin)
assert data["action"] == "synthesize_seeds"
assert data["target_id"] == "target-1"
assert data["engine"] == "unified"
assert data["source_files"] == ["src/a.c", "src/b.c"]
assert data["corpus_dir"] == "/tmp/corpus"
assert data["max_seeds"] == 7
assert data["blocker_file"] == "src/a.c"
assert data["blocker_line"] == 42
assert data["blocker_kind"] == "branch"
# Provider credentials must arrive via environment only, never in the payload.
assert "api_key" not in data
assert "base_url" not in data
assert "model" not in data
assert "protocol" not in data
assert os.environ.get("FUZZERLLM_SYNTH_BASE_URL") == "https://example.invalid"
assert os.environ.get("FUZZERLLM_SYNTH_API_KEY") == "sk-test-secret"
assert os.environ.get("FUZZERLLM_SYNTH_MODEL") == "test-model"
assert os.environ.get("FUZZERLLM_SYNTH_PROTOCOL") == "openai"
print(json.dumps({
    "ok": True,
    "engine": "unified",
    "target_id": "target-1",
    "corpus_before": 4,
    "corpus_after": 6,
    "seeds_added": 2,
    "constraints_found": 3,
    "seeds": [
        {
            "filename": "seed_0001.bin",
            "size_bytes": 16,
            "sha256": "abc123",
            "hex_preview": "41424344",
            "ascii_preview": "ABCD",
            "rationale": "covers branch",
        },
        {
            "filename": "seed_0002.bin",
            "size_bytes": 8,
            "sha256": "def456",
            "hex_preview": "45464748",
            "ascii_preview": "EFGH",
        },
    ],
    "stages": [{"stage": "branch", "seeds": 1}, {"stage": "llm", "seeds": 1}],
    "error": None,
}))
"#,
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bin, PermissionsExt::from_mode(0o755))
                .expect("chmod mock script");
        }

        let cfg = PythonBridgeConfig {
            bin_path: bin,
            quick_timeout_secs: 15,
            boost_timeout_secs: 120,
        };
        let bridge = PythonBridge::new(cfg);

        let sources = vec![PathBuf::from("src/a.c"), PathBuf::from("src/b.c")];
        let result = bridge
            .synthesize_seeds(
                "target-1",
                "unified",
                &sources,
                Path::new("/tmp/corpus"),
                7,
                Some("src/a.c"),
                Some(42),
                Some("branch"),
                Some((
                    "https://example.invalid",
                    Some("sk-test-secret"),
                    Some("test-model"),
                    Some("openai"),
                )),
            )
            .await;
        assert!(result.is_ok(), "expected ok, got {:?}", result);
        let resp = result.unwrap();
        assert!(resp.ok);
        assert_eq!(resp.engine, "unified");
        assert_eq!(resp.target_id, "target-1");
        assert_eq!(resp.corpus_before, 4);
        assert_eq!(resp.corpus_after, 6);
        assert_eq!(resp.seeds_added, 2);
        assert_eq!(resp.constraints_found, 3);
        assert_eq!(resp.seeds.len(), 2);
        assert_eq!(resp.seeds[0].filename, "seed_0001.bin");
        assert_eq!(resp.seeds[0].size_bytes, 16);
        assert_eq!(resp.seeds[0].sha256, "abc123");
        assert_eq!(resp.seeds[0].hex_preview, "41424344");
        assert_eq!(resp.seeds[0].ascii_preview, "ABCD");
        assert_eq!(resp.seeds[0].rationale, "covers branch");
        assert_eq!(resp.seeds[1].filename, "seed_0002.bin");
        assert_eq!(resp.seeds[1].rationale, "");
        assert_eq!(resp.stages.len(), 2);
        assert!(resp.error.is_none());
    }
}
