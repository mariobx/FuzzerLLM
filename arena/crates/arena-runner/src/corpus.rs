#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use arena_core::crash::{format_hex_slice, HexRow};
use arena_core::manifest::{EngineKind, LaneSpec, TargetSpec};

use crate::sandbox::{
    build_bwrap_argv, check_bwrap_available, BwrapConfig, RunnerError, SandboxLimits,
};

/// Maximum size (in bytes) of a seed that may be injected into a corpus.
pub const MAX_INJECT_SEED_BYTES: usize = 2 * 1024 * 1024;

/// Maximum size (in bytes) of a fuzz dictionary file.
pub const MAX_DICT_BYTES: usize = 512 * 1024;

/// A single seed entry describing a corpus input file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SeedEntry {
    /// Stable identifier for the seed.
    pub id: String,
    /// The filename within the corpus directory.
    pub filename: String,
    /// The lane id this seed belongs to.
    pub lane_id: String,
    /// The size of the seed in bytes.
    pub size_bytes: u64,
    /// The SHA-256 digest of the seed contents, as lowercase hex.
    pub sha256: String,
    /// The Shannon entropy of the seed contents in bits/byte.
    pub entropy: f64,
    /// The last-modified time, in milliseconds since the Unix epoch.
    pub modified_ms: i64,
    /// A printable ASCII preview of the seed contents.
    pub preview_ascii: String,
}

/// The result of minimizing a corpus.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CorpusMinimizeResult {
    /// The number of seeds before minimization.
    pub before_count: usize,
    /// The number of seeds after minimization.
    pub after_count: usize,
    /// The total number of bytes before minimization.
    pub before_bytes: u64,
    /// The total number of bytes after minimization.
    pub after_bytes: u64,
    /// The method used to minimize the corpus.
    pub method: String,
}

/// Computes the Shannon entropy of a byte slice in bits/byte.
///
/// The result is always in the range `0.0..=8.0`, and is `0.0` for an empty
/// slice.
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }

    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }

    let total = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for &count in counts.iter() {
        if count == 0 {
            continue;
        }
        let p = count as f64 / total;
        entropy -= p * p.log2();
    }

    entropy.clamp(0.0, 8.0)
}

/// Sanitizes a seed filename, rejecting unsafe names.
///
/// Rejects empty names, names containing `/`, `\`, `..`, NUL bytes, or names
/// longer than 128 characters. Returns a cleaned, safe filename on success.
pub fn sanitize_seed_filename(name: &str) -> Result<String, RunnerError> {
    if name.is_empty() {
        return Err(RunnerError::InvalidConfig(
            "seed filename must not be empty".to_string(),
        ));
    }

    if name.len() > 128 {
        return Err(RunnerError::InvalidConfig(
            "seed filename must be at most 128 characters".to_string(),
        ));
    }

    if name.contains('\0') {
        return Err(RunnerError::InvalidConfig(
            "seed filename must not contain NUL bytes".to_string(),
        ));
    }

    if name.contains('/') || name.contains('\\') {
        return Err(RunnerError::InvalidConfig(
            "seed filename must not contain path separators".to_string(),
        ));
    }

    if name == ".." || name.starts_with("..") || name.ends_with("..") {
        return Err(RunnerError::InvalidConfig(
            "seed filename must not contain '..'".to_string(),
        ));
    }

    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." || trimmed.contains("..") {
        return Err(RunnerError::InvalidConfig(
            "seed filename must not be empty, '.', or contain '..'".to_string(),
        ));
    }

    Ok(trimmed.to_string())
}

/// Lists seed files in a corpus directory.
///
/// Lists regular, non-hidden files sorted by modification time descending,
/// computing the SHA-256 digest, Shannon entropy, and a printable ASCII preview
/// for each. Returns the total count of matching files and the requested page.
pub fn list_seeds(
    corpus_dir: &Path,
    lane_id: &str,
    offset: usize,
    limit: usize,
) -> Result<(usize, Vec<SeedEntry>), RunnerError> {
    let entries = std::fs::read_dir(corpus_dir)
        .map_err(RunnerError::Io)?
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_file()
                && entry_is_hidden(path)
                && !path
                    .file_name()
                    .map(|name| name.to_string_lossy().contains(".."))
                    .unwrap_or(false)
        })
        .filter_map(|path| {
            let filename = path.file_name()?.to_string_lossy().to_string();
            let meta = std::fs::metadata(path.as_path()).ok()?;
            let size_bytes = meta.len();
            let modified_ms = meta
                .modified()
                .ok()
                .map(|t| {
                    t.duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_millis() as i64)
                        .unwrap_or(0)
                })
                .unwrap_or(0);
            let bytes = std::fs::read(path.as_path()).ok()?;
            let mut hasher = Sha256::new();
            hasher.update(&bytes);
            let digest = hasher.finalize();
            let sha256: String = digest.iter().map(|b| format!("{:02x}", b)).collect();
            let entropy = shannon_entropy(&bytes);
            let preview_ascii = ascii_preview(&bytes);

            Some(SeedEntry {
                id: sha256.clone(),
                filename,
                lane_id: lane_id.to_string(),
                size_bytes,
                sha256,
                entropy,
                modified_ms,
                preview_ascii,
            })
        })
        .collect::<Vec<_>>();

    let mut sorted: Vec<SeedEntry> = entries;
    sorted.sort_by(|a, b| {
        b.modified_ms
            .cmp(&a.modified_ms)
            .then_with(|| a.filename.cmp(&b.filename))
    });

    let total_count = sorted.len();
    let page: Vec<SeedEntry> = if limit == 0 {
        Vec::new()
    } else {
        sorted
            .into_iter()
            .skip(offset)
            .take(limit)
            .collect()
    };

    Ok((total_count, page))
}

/// Reads a hex dump of a seed file.
///
/// Validates the filename via `sanitize_seed_filename`, verifies the canonical
/// path stays inside `corpus_dir`, and returns the total number of bytes in the
/// file along with the hex rows for the requested range.
pub fn read_seed_hex(
    corpus_dir: &Path,
    filename: &str,
    offset: usize,
    len: usize,
) -> Result<(usize, Vec<HexRow>), RunnerError> {
    let safe = sanitize_seed_filename(filename)?;

    let canonical_root = canonicalize_strict(corpus_dir)?;
    let target = canonical_root.join(&safe);
    let canonical_target = canonicalize_strict(&target)?;

    if !canonical_target.starts_with(&canonical_root) {
        return Err(RunnerError::InvalidConfig(format!(
            "seed path escapes corpus directory: {}",
            safe
        )));
    }

    let bytes = std::fs::read(&canonical_target).map_err(RunnerError::Io)?;
    let total = bytes.len();
    let rows = format_hex_slice(&bytes, offset, len);
    Ok((total, rows))
}

/// Injects a seed into every active corpus directory for a target.
///
/// Rejects empty seeds or seeds larger than `MAX_INJECT_SEED_BYTES`, hashes the
/// contents with SHA-256, and writes the seed atomically (temp file + rename)
/// into every corpus directory so running fuzzers pick it up live.
pub fn inject_seed(
    corpus_dirs: &[PathBuf],
    filename_hint: Option<&str>,
    bytes: &[u8],
) -> Result<SeedEntry, RunnerError> {
    if bytes.is_empty() {
        return Err(RunnerError::InvalidConfig(
            "seed must not be empty".to_string(),
        ));
    }

    if bytes.len() > MAX_INJECT_SEED_BYTES {
        return Err(RunnerError::InvalidConfig(format!(
            "seed exceeds maximum size of {} bytes (got {})",
            MAX_INJECT_SEED_BYTES,
            bytes.len()
        )));
    }

    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let sha256: String = digest.iter().map(|b| format!("{:02x}", b)).collect();

    let filename = match filename_hint {
        Some(hint) => sanitize_seed_filename(hint)?,
        None => format!("seed_{}.bin", &sha256[..16]),
    };

    let entropy = shannon_entropy(bytes);
    let preview_ascii = ascii_preview(bytes);

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);

    for dir in corpus_dirs {
        if !dir.exists() {
            std::fs::create_dir_all(dir).map_err(RunnerError::Io)?;
        }
        let target_path = dir.join(&filename);
        atomic_write_bytes(&target_path, bytes)?;
        set_modified_time(&target_path, now_ms)?;
    }

    Ok(SeedEntry {
        id: sha256.clone(),
        filename: filename.clone(),
        lane_id: String::new(),
        size_bytes: bytes.len() as u64,
        sha256,
        entropy,
        modified_ms: now_ms,
        preview_ascii,
    })
}

/// Validates a fuzz dictionary's contents.
///
/// Enforces the maximum size, rejects NUL bytes, and checks that every
/// non-empty, non-comment line matches the libFuzzer/AFL++ dictionary format.
pub fn validate_fuzz_dict(content: &str) -> Result<(), RunnerError> {
    if content.len() > MAX_DICT_BYTES {
        return Err(RunnerError::InvalidConfig(format!(
            "dictionary exceeds maximum size of {} bytes (got {})",
            MAX_DICT_BYTES,
            content.len()
        )));
    }

    if content.contains('\0') {
        return Err(RunnerError::InvalidConfig(
            "dictionary must not contain NUL bytes".to_string(),
        ));
    }

    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        validate_dict_line(trimmed)
            .map_err(|msg| RunnerError::InvalidConfig(format!("line {}: {}", idx + 1, msg)))?;
    }

    Ok(())
}

/// Reads a fuzz dictionary file.
pub fn read_dict(dict_path: &Path) -> Result<String, RunnerError> {
    let content = std::fs::read_to_string(dict_path).map_err(RunnerError::Io)?;
    validate_fuzz_dict(&content)?;
    Ok(content)
}

/// Writes a fuzz dictionary file atomically after validating its contents.
pub fn write_dict(dict_path: &Path, content: &str) -> Result<(), RunnerError> {
    validate_fuzz_dict(content)?;
    if let Some(parent) = dict_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(RunnerError::Io)?;
        }
    }
    atomic_write_bytes(dict_path, content.as_bytes())?;
    Ok(())
}

/// Minimizes a corpus inside a sandbox, or falls back to SHA-256 deduplication.
///
/// Counts the corpus before minimization. For `LibFuzzer` targets whose binary
/// exists and for which `bwrap` is available, runs the fuzzer's corpus merging
/// inside a zero-network sandbox. Otherwise, performs pure SHA-256 exact
/// deduplication.
pub async fn minimize_corpus_in_bwrap(
    target: &TargetSpec,
    _lane: &LaneSpec,
    source_root: &Path,
    work_dir: &Path,
    limits: &SandboxLimits,
) -> Result<CorpusMinimizeResult, RunnerError> {
    let corpus_dir = &target.corpus_dir;

    let before_count = count_seed_files(corpus_dir)?;
    let before_bytes = total_seed_bytes(corpus_dir)?;

    let before_result = CorpusMinimizeResult {
        before_count,
        after_count: before_count,
        before_bytes,
        after_bytes: before_bytes,
        method: String::new(),
    };

    let binary_path = resolve_binary_path(target, _lane);

    let use_libfuzzer_merge = matches!(_lane.engine, EngineKind::LibFuzzer)
        && binary_path.as_ref().map(|p| p.is_file()).unwrap_or(false)
        && check_bwrap_available().is_ok();

    if let (true, Some(ref bin)) = (use_libfuzzer_merge, binary_path) {
        return minimize_libfuzzer_merge(
            target,
            _lane,
            source_root,
            work_dir,
            limits,
            bin,
            before_result,
        )
        .await;
    }

    minimize_sha256_dedup(corpus_dir, before_result)
}

fn resolve_binary_path(target: &TargetSpec, lane: &LaneSpec) -> Option<PathBuf> {
    if let Some(explicit) = &lane.binary_path {
        return Some(explicit.clone());
    }
    target.binary_path.clone()
}

async fn minimize_libfuzzer_merge(
    target: &TargetSpec,
    _lane: &LaneSpec,
    source_root: &Path,
    work_dir: &Path,
    limits: &SandboxLimits,
    binary_path: &Path,
    before: CorpusMinimizeResult,
) -> Result<CorpusMinimizeResult, RunnerError> {
    let corpus_dir = target.corpus_dir.clone();

    let cfg = BwrapConfig {
        source_root_ro: source_root.to_path_buf(),
        work_dir_rw: work_dir.to_path_buf(),
        corpus_dir_rw: corpus_dir.clone(),
        crash_dir_rw: work_dir.join("crashes"),
        limits: limits.clone(),
        extra_ro_binds: vec![],
        extra_env: vec![],
    };

    let inner_argv = vec![
        binary_path.to_string_lossy().to_string(),
        "-merge=1".to_string(),
        format!("/work/cmin_out{}", corpus_dir_to_string(&corpus_dir)),
        "/corpus".to_string(),
    ];

    let argv = build_bwrap_argv(&cfg, &inner_argv)?;

    let bwrap_path = check_bwrap_available()?;
    let output = std::process::Command::new(&bwrap_path)
        .args(&argv)
        .output()
        .map_err(RunnerError::Io)?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(RunnerError::ProcessFailed(format!(
            "libfuzzer merge failed (exit {:?}): {}",
            output.status.code(),
            stderr
        )));
    }

    let cmin_out = work_dir.join("cmin_out");
    replace_corpus_with_dir(&corpus_dir, &cmin_out)?;

    let after_count = count_seed_files(&corpus_dir)?;
    let after_bytes = total_seed_bytes(&corpus_dir)?;

    Ok(CorpusMinimizeResult {
        before_count: before.before_count,
        after_count,
        before_bytes: before.before_bytes,
        after_bytes,
        method: "libfuzzer_merge".to_string(),
    })
}

fn corpus_dir_to_string(corpus_dir: &Path) -> String {
    corpus_dir
        .to_string_lossy()
        .trim_end_matches('/')
        .to_string()
}

fn minimize_sha256_dedup(
    corpus_dir: &Path,
    before: CorpusMinimizeResult,
) -> Result<CorpusMinimizeResult, RunnerError> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut removed_bytes: u64 = 0;
    let mut removed_count: usize = 0;

    let files = std::fs::read_dir(corpus_dir)
        .map_err(RunnerError::Io)?
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| path.is_file() && entry_is_hidden(path))
        .collect::<Vec<_>>();

    for path in files {
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(_) => continue,
        };
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        let digest = hasher.finalize();
        let sha256: String = digest.iter().map(|b| format!("{:02x}", b)).collect();

        if seen.insert(sha256) {
            continue;
        }

        removed_bytes += bytes.len() as u64;
        removed_count += 1;
        let _ = std::fs::remove_file(&path);
    }

    let after_count = before.before_count - removed_count;
    let after_bytes = before.before_bytes.saturating_sub(removed_bytes);

    Ok(CorpusMinimizeResult {
        before_count: before.before_count,
        after_count,
        before_bytes: before.before_bytes,
        after_bytes,
        method: "sha256_dedup".to_string(),
    })
}

fn count_seed_files(corpus_dir: &Path) -> Result<usize, RunnerError> {
    let entries = std::fs::read_dir(corpus_dir)
        .map_err(RunnerError::Io)?
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| path.is_file() && entry_is_hidden(path))
        .count();
    Ok(entries)
}

fn total_seed_bytes(corpus_dir: &Path) -> Result<u64, RunnerError> {
    let entries = std::fs::read_dir(corpus_dir)
        .map_err(RunnerError::Io)?
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| path.is_file() && entry_is_hidden(path))
        .filter_map(|path| std::fs::metadata(path).ok())
        .map(|meta| meta.len())
        .sum();
    Ok(entries)
}

fn replace_corpus_with_dir(corpus_dir: &Path, replacement: &Path) -> Result<(), RunnerError> {
    if !replacement.exists() {
        return Ok(());
    }

    let tmp_backup = corpus_dir.with_extension("corpus_backup_tmp");
    if tmp_backup.exists() {
        let _ = std::fs::remove_dir_all(&tmp_backup);
    }
    std::fs::rename(corpus_dir, &tmp_backup).map_err(RunnerError::Io)?;

    match std::fs::rename(replacement, corpus_dir) {
        Ok(()) => {
            let _ = std::fs::remove_dir_all(&tmp_backup);
            Ok(())
        }
        Err(rename_err) => {
            let _ = std::fs::rename(&tmp_backup, corpus_dir);
            Err(RunnerError::Io(rename_err))
        }
    }
}

fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> Result<(), RunnerError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            RunnerError::InvalidConfig(format!("invalid path (no parent): {}", path.display()))
        })?;

    std::fs::create_dir_all(parent).map_err(RunnerError::Io)?;

    let tmp_name = format!(".tmp_seed_{}_{}", std::process::id(), rand_suffix());
    let tmp_path = parent.join(&tmp_name);

    match std::fs::write(&tmp_path, bytes) {
        Ok(()) => match std::fs::rename(&tmp_path, path) {
            Ok(()) => Ok(()),
            Err(rename_err) => {
                let _ = std::fs::remove_file(&tmp_path);
                Err(RunnerError::Io(rename_err))
            }
        },
        Err(write_err) => {
            let _ = std::fs::remove_file(&tmp_path);
            Err(RunnerError::Io(write_err))
        }
    }
}

fn set_modified_time(path: &Path, modified_ms: i64) -> Result<(), RunnerError> {
    let ts = std::time::UNIX_EPOCH + std::time::Duration::from_millis(modified_ms.max(0) as u64);
    if let Ok(file) = std::fs::OpenOptions::new().write(true).open(path) {
        let _ = file.set_modified(ts);
    }
    Ok(())
}

fn canonicalize_strict(path: &Path) -> Result<PathBuf, RunnerError> {
    std::fs::canonicalize(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => RunnerError::InvalidConfig(format!(
            "path does not exist: {}",
            path.display()
        )),
        _ => RunnerError::Io(e),
    })
}

fn entry_is_hidden(path: &Path) -> bool {
    match path.file_name() {
        Some(name) => {
            let lossy = name.to_string_lossy();
            !lossy.starts_with('.')
        }
        None => false,
    }
}

fn ascii_preview(bytes: &[u8]) -> String {
    let limit = bytes.len().min(96);
    let slice = &bytes[..limit];
    slice
        .iter()
        .map(|b| {
            if (0x20..=0x7E).contains(b) {
                *b as char
            } else {
                '.'
            }
        })
        .collect()
}

fn validate_dict_line(line: &str) -> Result<(), String> {
    let has_double = line.matches('"').count();
    let has_single = line.matches('\'').count();

    if has_double > 0 {
        if !has_double.is_multiple_of(2) {
            return Err("unbalanced double quotes".to_string());
        }
        let inner = extract_quoted_value(line, '"');
        if inner.is_empty() {
            return Err("empty quoted value".to_string());
        }
        return Ok(());
    }

    if has_single > 0 {
        if !has_single.is_multiple_of(2) {
            return Err("unbalanced single quotes".to_string());
        }
        let inner = extract_quoted_value(line, '\'');
        if inner.is_empty() {
            return Err("empty quoted value".to_string());
        }
        return Ok(());
    }

    // Bare identifier: must be a valid identifier token.
    if line
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '+')
        && !line.is_empty()
    {
        return Ok(());
    }

    Err("invalid dictionary token".to_string())
}

fn extract_quoted_value(line: &str, quote: char) -> String {
    let bytes: Vec<u8> = line.bytes().collect();
    let mut result = String::new();
    let mut in_quotes = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == quote as u8 {
            in_quotes = !in_quotes;
        } else if in_quotes {
            if let Some(c) = char::from_u32(b as u32) {
                result.push(c);
            }
        }
        i += 1;
    }
    result
}

fn rand_suffix() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id() as u128;
    format!("{:x}{:x}", nanos, pid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_shannon_entropy_empty() {
        assert_eq!(shannon_entropy(&[]), 0.0);
    }

    #[test]
    fn test_shannon_entropy_all_zero() {
        assert_eq!(shannon_entropy(&[0u8; 16]), 0.0);
    }

    #[test]
    fn test_shannon_entropy_uniform() {
        let bytes: Vec<u8> = (0..=255).collect();
        let entropy = shannon_entropy(&bytes);
        assert!((entropy - 8.0).abs() < 1e-9, "entropy was {entropy}");
    }

    #[test]
    fn test_shannon_entropy_bounded() {
        let bytes: Vec<u8> = (0..=255).collect();
        let entropy = shannon_entropy(&bytes);
        assert!((0.0..=8.0).contains(&entropy));
    }

    #[test]
    fn test_shannon_entropy_low() {
        let bytes = vec![0x41u8; 100];
        assert_eq!(shannon_entropy(&bytes), 0.0);
    }

    #[test]
    fn test_sanitize_empty() {
        assert!(sanitize_seed_filename("").is_err());
    }

    #[test]
    fn test_sanitize_path_separator() {
        assert!(sanitize_seed_filename("a/b").is_err());
        assert!(sanitize_seed_filename("a\\b").is_err());
    }

    #[test]
    fn test_sanitize_dotdot() {
        assert!(sanitize_seed_filename("../etc/passwd").is_err());
        assert!(sanitize_seed_filename("etc/passwd").is_err());
    }

    #[test]
    fn test_sanitize_nul() {
        assert!(sanitize_seed_filename("a\0b").is_err());
    }

    #[test]
    fn test_sanitize_too_long() {
        let long = "a".repeat(129);
        assert!(sanitize_seed_filename(&long).is_err());
    }

    #[test]
    fn test_sanitize_valid() {
        let clean = sanitize_seed_filename("  seed_001.bin  ").expect("should sanitize");
        assert_eq!(clean, "seed_001.bin");
    }

    #[test]
    fn test_sanitize_exact_128() {
        let name = "a".repeat(128);
        assert!(sanitize_seed_filename(&name).is_ok());
    }

    #[test]
    fn test_list_seeds_and_inject() {
        let tmp = std::env::temp_dir().join(format!("arena_corpus_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);

        let entry = inject_seed(std::slice::from_ref(&tmp), Some("seed_a.bin"), b"hello world").unwrap();
        assert_eq!(entry.filename, "seed_a.bin");
        assert_eq!(entry.size_bytes, 11);
        assert!(!entry.sha256.is_empty());

        let entry2 = inject_seed(std::slice::from_ref(&tmp), Some("seed_b.bin"), b"hello world").unwrap();
        assert_eq!(entry2.sha256, entry.sha256);

        let (total, page) = list_seeds(&tmp, "lane_1", 0, 16).unwrap();
        assert_eq!(total, 2);
        assert_eq!(page.len(), 2);
        assert!(page.iter().all(|e| e.lane_id == "lane_1"));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_list_seeds_pagination() {
        let tmp = std::env::temp_dir().join(format!("arena_corpus_page_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);

        for i in 0..5 {
            inject_seed(
                std::slice::from_ref(&tmp),
                Some(&format!("seed_{i:02}.bin")),
                format!("payload-{i}").as_bytes(),
            )
            .unwrap();
        }

        let (total, page0) = list_seeds(&tmp, "l", 0, 2).unwrap();
        assert_eq!(total, 5);
        assert_eq!(page0.len(), 2);

        let (_total, page1) = list_seeds(&tmp, "l", 2, 2).unwrap();
        assert_eq!(page1.len(), 2);

        let (_total2, page2) = list_seeds(&tmp, "l", 4, 2).unwrap();
        assert_eq!(page2.len(), 1);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_list_seeds_hides_hidden() {
        let tmp = std::env::temp_dir().join(format!("arena_corpus_hidden_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);

        inject_seed(std::slice::from_ref(&tmp), Some("visible.bin"), b"visible").unwrap();
        std::fs::write(tmp.join(".hidden.bin"), b"hidden").unwrap();

        let (total, _) = list_seeds(&tmp, "l", 0, 16).unwrap();
        assert_eq!(total, 1);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_read_seed_hex() {
        let tmp = std::env::temp_dir().join(format!("arena_corpus_hex_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);

        inject_seed(std::slice::from_ref(&tmp), Some("data.bin"), &[0x41, 0x42, 0x43, 0x00, 0x0A]).unwrap();

        let (total, rows) = read_seed_hex(&tmp, "data.bin", 0, 16).unwrap();
        assert_eq!(total, 5);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].offset, 0);
        assert_eq!(rows[0].hex_bytes, vec!["41", "42", "43", "00", "0A"]);
        assert_eq!(rows[0].ascii, "ABC..");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_read_seed_hex_rejects_traversal() {
        let tmp = std::env::temp_dir().join(format!("arena_corpus_hextrav_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let result = read_seed_hex(&tmp, "../etc/passwd", 0, 16);
        assert!(result.is_err());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_read_seed_hex_rejects_empty() {
        let tmp = std::env::temp_dir().join(format!("arena_corpus_hexempty_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let result = read_seed_hex(&tmp, "", 0, 16);
        assert!(result.is_err());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_inject_rejects_empty() {
        let tmp = std::env::temp_dir().join(format!("arena_corpus_empty_{}", std::process::id()));
        let result = inject_seed(std::slice::from_ref(&tmp), None, &[]);
        assert!(result.is_err());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_inject_rejects_too_large() {
        let tmp = std::env::temp_dir().join(format!("arena_corpus_big_{}", std::process::id()));
        let big = vec![0x41u8; MAX_INJECT_SEED_BYTES + 1];
        let result = inject_seed(std::slice::from_ref(&tmp), None, &big);
        assert!(result.is_err());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_inject_multiple_dirs() {
        let tmp1 = std::env::temp_dir().join(format!("arena_corpus_multi1_{}", std::process::id()));
        let tmp2 = std::env::temp_dir().join(format!("arena_corpus_multi2_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp1);
        let _ = std::fs::create_dir_all(&tmp2);

        inject_seed(&[tmp1.clone(), tmp2.clone()], Some("shared.bin"), b"shared").unwrap();

        assert!(tmp1.join("shared.bin").exists());
        assert!(tmp2.join("shared.bin").exists());

        let _ = std::fs::remove_dir_all(&tmp1);
        let _ = std::fs::remove_dir_all(&tmp2);
    }

    #[test]
    fn test_validate_dict_valid() {
        let valid = r#"# comment line
"GET"
"POST"
method="GET"
"{"
"}"
"#;
        assert!(validate_fuzz_dict(valid).is_ok());
    }

    #[test]
    fn test_validate_dict_rejects_unbalanced() {
        let bad = r#""GET"
"unterminated
"#;
        assert!(validate_fuzz_dict(bad).is_err());
    }

    #[test]
    fn test_validate_dict_rejects_nul() {
        let bad = "GET\x00POST";
        assert!(validate_fuzz_dict(bad).is_err());
    }

    #[test]
    fn test_validate_dict_rejects_too_large() {
        let bad = "a".repeat(MAX_DICT_BYTES + 1);
        assert!(validate_fuzz_dict(&bad).is_err());
    }

    #[test]
    fn test_validate_dict_bare_identifier() {
        assert!(validate_fuzz_dict("Authorization").is_ok());
        assert!(validate_fuzz_dict("X-Forwarded-For").is_ok());
    }

    #[test]
    fn test_validate_dict_rejects_malformed() {
        assert!(validate_fuzz_dict("no quotes or ident").is_err());
        assert!(validate_fuzz_dict("''").is_err());
    }

    #[test]
    fn test_read_write_dict_roundtrip() {
        let tmp = std::env::temp_dir().join(format!("arena_dict_{}", std::process::id()));
        let dict_path = tmp.join("fuzz.dict");

        let content = r#"# my dict
"GET"
"POST"
"#;
        write_dict(&dict_path, content).unwrap();
        assert!(dict_path.exists());

        let read = read_dict(&dict_path).unwrap();
        assert_eq!(read, content);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_write_dict_rejects_bad() {
        let tmp = std::env::temp_dir().join(format!("arena_dict_bad_{}", std::process::id()));
        let dict_path = tmp.join("fuzz.dict");
        let result = write_dict(&dict_path, "unterminated \"");
        assert!(result.is_err());
        assert!(!dict_path.exists());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn test_minimize_sha256_dedup() {
        let tmp = std::env::temp_dir().join(format!("arena_minimize_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);

        let target = TargetSpec {
            id: "t".to_string(),
            name: "T".to_string(),
            language: arena_core::manifest::Language::Python,
            harness_path: PathBuf::from("harness.py"),
            binary_path: None,
            corpus_dir: tmp.clone(),
            dict_path: None,
            source_files: vec![],
            lanes: vec![],
            static_reachability: None,
            static_blockers: vec![],
        };

        let lane = LaneSpec {
            id: "default".to_string(),
            engine: EngineKind::Atheris,
            sanitizer: "none".to_string(),
            binary_path: None,
            extra_args: vec![],
        };

        inject_seed(std::slice::from_ref(&tmp), Some("a.bin"), b"identical").unwrap();
        inject_seed(std::slice::from_ref(&tmp), Some("b.bin"), b"identical").unwrap();
        inject_seed(std::slice::from_ref(&tmp), Some("c.bin"), b"different").unwrap();

        let result = minimize_corpus_in_bwrap(&target, &lane, &tmp, &tmp, &SandboxLimits::default())
            .await
            .unwrap();

        assert_eq!(result.method, "sha256_dedup");
        assert_eq!(result.before_count, 3);
        assert_eq!(result.after_count, 2);
        assert!(result.after_bytes < result.before_bytes);

        let (total, _) = list_seeds(&tmp, "default", 0, 16).unwrap();
        assert_eq!(total, 2);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn test_minimize_no_duplicates() {
        let tmp = std::env::temp_dir().join(format!("arena_minimize_nodup_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);

        let target = TargetSpec {
            id: "t".to_string(),
            name: "T".to_string(),
            language: arena_core::manifest::Language::Python,
            harness_path: PathBuf::from("harness.py"),
            binary_path: None,
            corpus_dir: tmp.clone(),
            dict_path: None,
            source_files: vec![],
            lanes: vec![],
            static_reachability: None,
            static_blockers: vec![],
        };

        let lane = LaneSpec {
            id: "default".to_string(),
            engine: EngineKind::Atheris,
            sanitizer: "none".to_string(),
            binary_path: None,
            extra_args: vec![],
        };

        inject_seed(std::slice::from_ref(&tmp), Some("a.bin"), b"aaa").unwrap();
        inject_seed(std::slice::from_ref(&tmp), Some("b.bin"), b"bbb").unwrap();

        let result = minimize_corpus_in_bwrap(&target, &lane, &tmp, &tmp, &SandboxLimits::default())
            .await
            .unwrap();

        assert_eq!(result.before_count, 2);
        assert_eq!(result.after_count, 2);
        assert_eq!(result.method, "sha256_dedup");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_ascii_preview_replaces_nonprintable() {
        let preview = ascii_preview(&[0x41, 0x42, 0x00, 0x7F, 0x80]);
        assert_eq!(preview, "AB...");
    }

    #[test]
    fn test_ascii_preview_truncates() {
        let bytes = vec![0x41u8; 200];
        let preview = ascii_preview(&bytes);
        assert_eq!(preview.len(), 96);
    }
}
