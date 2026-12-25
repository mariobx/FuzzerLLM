#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;

use arena_core::queue::{QueueItem, QueueItemStatus, QueuePolicyMode, QueueSchedulePolicy};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::process::Command;
use tokio::sync::Semaphore;

const MAX_BROWSE_ENTRIES: usize = 512;
const MAX_DISCOVERY_DEPTH: usize = 4;
const MAX_DISCOVERY_ITEMS: usize = 256;
const MAX_BUILD_LOG_BYTES: usize = 16 * 1024;

const BROWSE_SKIP_DIRS: &[&str] = &[".git", "node_modules", "target", ".venv", "__pycache__"];
const DISCOVERY_SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    ".venv",
    "__pycache__",
    "build",
    "dist",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FsBrowseEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub harness_count: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FsBrowseResponse {
    pub current_path: String,
    pub parent_path: Option<String>,
    pub entries: Vec<FsBrowseEntry>,
}

fn canonicalize_allowed_roots(allowed_roots: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let mut roots = Vec::new();
    for root in allowed_roots {
        match fs::canonicalize(root) {
            Ok(canon) => roots.push(canon),
            Err(_) => {
                // Skip roots that do not exist yet; they cannot contain a valid target.
            }
        }
    }
    Ok(roots)
}

fn is_within_roots(path: &Path, roots: &[PathBuf]) -> bool {
    roots.iter().any(|root| path == root || path.starts_with(root))
}

fn has_parent_traversal(raw: &str) -> bool {
    Path::new(raw)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
}

fn resolve_browse_target(
    requested: Option<&str>,
    allowed_roots: &[PathBuf],
) -> Result<(PathBuf, Vec<PathBuf>), String> {
    let roots = canonicalize_allowed_roots(allowed_roots)?;

    let candidate: PathBuf = match requested {
        Some(raw) if !raw.trim().is_empty() => {
            if has_parent_traversal(raw) {
                return Err(format!(
                    "path traversal rejected: '{}' contains '..' components",
                    raw
                ));
            }
            let p = PathBuf::from(raw);
            if p.is_absolute() {
                p
            } else if let Some(first_root) = roots.first() {
                first_root.join(p)
            } else {
                std::env::current_dir()
                    .map_err(|e| format!("failed to resolve current directory: {}", e))?
                    .join(p)
            }
        }
        _ => {
            if let Some(first_root) = roots.first() {
                first_root.clone()
            } else {
                std::env::current_dir()
                    .map_err(|e| format!("failed to resolve current directory: {}", e))?
            }
        }
    };

    let canonical = fs::canonicalize(&candidate).map_err(|e| {
        format!(
            "requested path '{}' does not exist or is not accessible: {}",
            candidate.display(),
            e
        )
    })?;

    if !canonical.is_dir() {
        return Err(format!(
            "requested path '{}' is not a directory",
            canonical.display()
        ));
    }

    if !roots.is_empty() && !is_within_roots(&canonical, &roots) {
        return Err(format!(
            "path '{}' is outside the allowed roots",
            canonical.display()
        ));
    }

    Ok((canonical, roots))
}

fn is_harness_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower == "manifest.json" {
        return true;
    }
    let patterns: &[&str] = &[
        "fuzz",
        "_fuzz",
        "fuzzer",
        "fuzz_test",
        "fuzz_target",
    ];
    if !patterns.iter().any(|p| lower.contains(p)) {
        return false;
    }
    let exts = [
        ".c", ".cc", ".cpp", ".py", ".go", ".rs", ".js", ".ts", ".kt", ".swift",
    ];
    exts.iter().any(|ext| lower.ends_with(ext))
}

fn count_shallow_harnesses(dir: &Path) -> u32 {
    let mut count = 0u32;
    let read = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(_) => return 0,
    };
    for entry in read.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            if is_harness_filename(name) {
                count = count.saturating_add(1);
            }
        }
    }
    count
}

pub fn browse_directory(
    requested: Option<&str>,
    allowed_roots: &[PathBuf],
) -> Result<FsBrowseResponse, String> {
    let (current, roots) = resolve_browse_target(requested, allowed_roots)?;

    let parent_path = current
        .parent()
        .filter(|p| roots.is_empty() || is_within_roots(p, &roots))
        .map(|p| p.to_string_lossy().to_string());

    let mut entries: Vec<FsBrowseEntry> = Vec::new();
    let read = fs::read_dir(&current)
        .map_err(|e| format!("failed to read directory '{}': {}", current.display(), e))?;

    for entry in read.flatten() {
        let path = entry.path();
        let name = match path.file_name().and_then(|n| n.to_str()) {
            Some(n) => n.to_string(),
            None => continue,
        };
        if BROWSE_SKIP_DIRS.contains(&name.as_str()) {
            continue;
        }
        let is_dir = path.is_dir();
        if !is_dir {
            continue;
        }
        let harness_count = Some(count_shallow_harnesses(&path));
        entries.push(FsBrowseEntry {
            name,
            path: path.to_string_lossy().to_string(),
            is_dir,
            harness_count,
        });
        if entries.len() >= MAX_BROWSE_ENTRIES {
            break;
        }
    }

    entries.sort_by_key(|a| a.name.to_ascii_lowercase());

    Ok(FsBrowseResponse {
        current_path: current.to_string_lossy().to_string(),
        parent_path,
        entries,
    })
}

fn detect_language(path: &Path) -> Option<&'static str> {
    let name = path.file_name().and_then(|n| n.to_str())?;
    let lower = name.to_ascii_lowercase();

    if lower.ends_with(".c") && (lower.starts_with("fuzz_") || lower.ends_with("_fuzz.c")) {
        return Some("c");
    }
    if (lower.ends_with(".cpp") || lower.ends_with(".cc"))
        && (lower.starts_with("fuzz_") || lower.contains("_fuzz."))
    {
        return Some("cpp");
    }
    if lower.ends_with(".py") && (lower.starts_with("fuzz_") || lower.ends_with("_fuzzer.py")) {
        return Some("python");
    }
    if lower.ends_with("_fuzz_test.go") {
        return Some("go");
    }
    if lower.ends_with(".rs") {
        let parent = path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .unwrap_or("");
        if parent == "fuzz_targets" {
            return Some("rust");
        }
    }
    if lower.ends_with(".fuzz.js") {
        return Some("javascript");
    }
    if lower.ends_with(".fuzz.ts") {
        return Some("typescript");
    }
    if lower.ends_with(".kt") && lower.contains("fuzz") {
        return Some("kotlin");
    }
    if lower.ends_with(".swift") && lower.contains("fuzz") {
        return Some("swift");
    }
    None
}

fn sha256_prefix(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(16);
    for b in digest.iter().take(8) {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

fn sanitize_target_id(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        out.push_str("target");
    }
    out
}

fn make_queue_item(
    harness_path: &Path,
    language: &str,
    source_id: &str,
    batch_label: &str,
    corpus_root: &Path,
    used_target_ids: &mut HashSet<String>,
) -> QueueItem {
    let canonical = fs::canonicalize(harness_path).unwrap_or_else(|_| harness_path.to_path_buf());
    let canonical_str = canonical.to_string_lossy().to_string();
    let id = sha256_prefix(&canonical_str);

    let stem = canonical
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("harness");
    let base_target = sanitize_target_id(stem);
    let mut target_id = base_target.clone();
    let mut suffix = 1u32;
    while used_target_ids.contains(&target_id) {
        target_id = format!("{}_{}", base_target, suffix);
        suffix = suffix.saturating_add(1);
    }
    used_target_ids.insert(target_id.clone());

    let corpus_dir = corpus_root.join(&target_id).to_string_lossy().to_string();

    QueueItem {
        id,
        source_id: source_id.to_string(),
        batch_label: batch_label.to_string(),
        target_id,
        name: stem.to_string(),
        language: language.to_string(),
        harness_path: canonical_str,
        binary_path: None,
        corpus_dir,
        source_files: Vec::new(),
        status: QueueItemStatus::Pending,
        priority: 0,
        enabled: true,
        pinned_workers: None,
        build_log: String::new(),
        last_error: None,
        execs_total: 0,
        cov_edges: 0,
        crashes_found: 0,
        updated_at_ms: 0,
    }
}

fn walk_discover(
    dir: &Path,
    depth: usize,
    source_id: &str,
    batch_label: &str,
    corpus_root: &Path,
    used_target_ids: &mut HashSet<String>,
    out: &mut Vec<QueueItem>,
) {
    if depth > MAX_DISCOVERY_DEPTH || out.len() >= MAX_DISCOVERY_ITEMS {
        return;
    }

    let read = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(_) => return,
    };

    let mut entries: Vec<PathBuf> = read.flatten().map(|e| e.path()).collect();
    entries.sort();

    for path in entries {
        if out.len() >= MAX_DISCOVERY_ITEMS {
            return;
        }
        let name = match path.file_name().and_then(|n| n.to_str()) {
            Some(n) => n.to_string(),
            None => continue,
        };

        if path.is_dir() {
            if DISCOVERY_SKIP_DIRS.contains(&name.as_str()) {
                continue;
            }
            walk_discover(
                &path,
                depth + 1,
                source_id,
                batch_label,
                corpus_root,
                used_target_ids,
                out,
            );
            continue;
        }

        if name == "manifest.json" {
            if let Ok(contents) = fs::read_to_string(&path) {
                if let Ok(manifest) = serde_json::from_str::<serde_json::Value>(&contents) {
                    if let Some(targets) = manifest.get("targets").and_then(|t| t.as_array()) {
                        for target in targets {
                            if out.len() >= MAX_DISCOVERY_ITEMS {
                                return;
                            }
                            let harness_rel = target
                                .get("harness")
                                .or_else(|| target.get("path"))
                                .and_then(|v| v.as_str());
                            let lang = target
                                .get("language")
                                .and_then(|v| v.as_str())
                                .unwrap_or("unknown");
                            if let Some(rel) = harness_rel {
                                let harness_path = path
                                    .parent()
                                    .map(|p| p.join(rel))
                                    .unwrap_or_else(|| PathBuf::from(rel));
                                if harness_path.is_file() {
                                    out.push(make_queue_item(
                                        &harness_path,
                                        lang,
                                        source_id,
                                        batch_label,
                                        corpus_root,
                                        used_target_ids,
                                    ));
                                }
                            }
                        }
                    }
                }
            }
            continue;
        }

        if let Some(lang) = detect_language(&path) {
            out.push(make_queue_item(
                &path,
                lang,
                source_id,
                batch_label,
                corpus_root,
                used_target_ids,
            ));
        }
    }
}

pub fn discover_harnesses_in_dir(
    root: &Path,
    source_id: &str,
    batch_label: &str,
    corpus_root: &Path,
) -> Vec<QueueItem> {
    let mut out = Vec::new();
    let mut used_target_ids = HashSet::new();
    walk_discover(
        root,
        0,
        source_id,
        batch_label,
        corpus_root,
        &mut used_target_ids,
        &mut out,
    );
    out
}

pub struct BuildPool {
    semaphore: Arc<Semaphore>,
    max_concurrency: usize,
}

impl BuildPool {
    pub fn new(max_concurrency: usize) -> Self {
        let clamped = max_concurrency.clamp(1, 16);
        Self {
            semaphore: Arc::new(Semaphore::new(clamped)),
            max_concurrency: clamped,
        }
    }

    pub fn max_concurrency(&self) -> usize {
        self.max_concurrency
    }

    pub async fn build_item(
        &self,
        item: &QueueItem,
        output_dir: &Path,
        use_bwrap: bool,
    ) -> Result<(Option<String>, String), (String, String)> {
        let _permit = self
            .semaphore
            .acquire()
            .await
            .map_err(|e| (format!("failed to acquire build permit: {}", e), String::new()))?;

        let harness_path = Path::new(&item.harness_path);
        if !harness_path.is_file() {
            return Err((
                format!("harness file not found: {}", item.harness_path),
                String::new(),
            ));
        }

        if let Err(e) = fs::create_dir_all(output_dir) {
            return Err((
                format!("failed to create output dir '{}': {}", output_dir.display(), e),
                String::new(),
            ));
        }

        let lang = item.language.to_ascii_lowercase();
        match lang.as_str() {
            "python" => self.build_python(item, harness_path).await,
            "javascript" | "typescript" => self.build_node(item, harness_path).await,
            "c" | "cpp" => self.build_clang(item, harness_path, output_dir, use_bwrap).await,
            "go" | "rust" | "kotlin" | "swift" => self.build_other(item, harness_path).await,
            _ => Err((
                format!("unsupported language '{}' for target '{}'", item.language, item.target_id),
                String::new(),
            )),
        }
    }

    async fn build_python(
        &self,
        item: &QueueItem,
        harness_path: &Path,
    ) -> Result<(Option<String>, String), (String, String)> {
        let output = Command::new("python3")
            .arg("-m")
            .arg("py_compile")
            .arg(harness_path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await
            .map_err(|e| (format!("failed to invoke python3: {}", e), String::new()))?;

        let log = bounded_log(&output.stdout, &output.stderr);
        if output.status.success() {
            Ok((Some(item.harness_path.clone()), log))
        } else {
            Err((format!("python syntax check failed for '{}'", item.target_id), log))
        }
    }

    async fn build_node(
        &self,
        item: &QueueItem,
        harness_path: &Path,
    ) -> Result<(Option<String>, String), (String, String)> {
        let output = Command::new("node")
            .arg("--check")
            .arg(harness_path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await
            .map_err(|e| (format!("failed to invoke node: {}", e), String::new()))?;

        let log = bounded_log(&output.stdout, &output.stderr);
        if output.status.success() {
            Ok((Some(item.harness_path.clone()), log))
        } else {
            Err((format!("node syntax check failed for '{}'", item.target_id), log))
        }
    }

    async fn build_clang(
        &self,
        item: &QueueItem,
        harness_path: &Path,
        output_dir: &Path,
        use_bwrap: bool,
    ) -> Result<(Option<String>, String), (String, String)> {
        let binary_path = output_dir.join(format!("{}.bin", item.target_id));
        let binary_str = binary_path.to_string_lossy().to_string();

        let bwrap_available = use_bwrap && which_on_path("bwrap").await;

        let mut cmd = if bwrap_available {
            let mut c = Command::new("bwrap");
            c.arg("--ro-bind").arg("/").arg("/");
            c.arg("--dev").arg("/dev");
            c.arg("--proc").arg("/proc");
            c.arg("--bind").arg(output_dir).arg(output_dir);
            c.arg("--unshare-net");
            c.arg("--die-with-parent");
            c.arg("clang");
            c
        } else {
            Command::new("clang")
        };

        cmd.arg("-g")
            .arg("-O1")
            .arg("-fsanitize=fuzzer,address,undefined")
            .arg(harness_path)
            .arg("-o")
            .arg(&binary_path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let output = match cmd.output().await {
            Ok(o) => o,
            Err(e) => {
                return Err((
                    format!("failed to invoke clang for '{}': {}", item.target_id, e),
                    String::new(),
                ));
            }
        };

        let log = bounded_log(&output.stdout, &output.stderr);
        if output.status.success() && binary_path.is_file() {
            Ok((Some(binary_str), log))
        } else {
            Err((
                format!("clang build failed for '{}'", item.target_id),
                log,
            ))
        }
    }

    async fn build_other(
        &self,
        item: &QueueItem,
        harness_path: &Path,
    ) -> Result<(Option<String>, String), (String, String)> {
        let tool = match item.language.to_ascii_lowercase().as_str() {
            "go" => "go",
            "rust" => "cargo",
            "kotlin" => "kotlinc",
            "swift" => "swiftc",
            _ => "unknown",
        };

        let available = which_on_path(tool).await;
        let log = format!(
            "language={} toolchain={} available={} harness={}",
            item.language,
            tool,
            available,
            harness_path.display()
        );
        if available {
            Ok((Some(item.harness_path.clone()), log))
        } else {
            Err((
                format!(
                    "toolchain '{}' not found for language '{}'",
                    tool, item.language
                ),
                log,
            ))
        }
    }
}

async fn which_on_path(binary: &str) -> bool {
    let output = Command::new("sh")
        .arg("-c")
        .arg(format!("command -v {} >/dev/null 2>&1", binary))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await;
    matches!(output, Ok(status) if status.success())
}

fn bounded_log(stdout: &[u8], stderr: &[u8]) -> String {
    let mut combined = Vec::with_capacity(stdout.len() + stderr.len());
    combined.extend_from_slice(stdout);
    if !stdout.is_empty() && !stderr.is_empty() {
        combined.push(b'\n');
    }
    combined.extend_from_slice(stderr);
    if combined.len() > MAX_BUILD_LOG_BYTES {
        combined.truncate(MAX_BUILD_LOG_BYTES);
    }
    String::from_utf8_lossy(&combined).to_string()
}

pub fn select_next_items(
    items: &[QueueItem],
    policy: &QueueSchedulePolicy,
    max_slots: usize,
    tick_index: u64,
) -> Vec<String> {
    if max_slots == 0 {
        return Vec::new();
    }

    let mut candidates: Vec<&QueueItem> = items
        .iter()
        .filter(|i| {
            i.enabled
                && matches!(i.status, QueueItemStatus::Ready | QueueItemStatus::Running)
        })
        .collect();

    if candidates.is_empty() {
        return Vec::new();
    }

    match policy.mode {
        QueuePolicyMode::FairTimeSlice => {
            candidates.sort_by(|a, b| {
                b.priority
                    .cmp(&a.priority)
                    .then_with(|| a.id.cmp(&b.id))
            });
            let len = candidates.len();
            let offset = (tick_index as usize) % len;
            let mut ordered: Vec<&QueueItem> = Vec::with_capacity(len);
            for i in 0..len {
                ordered.push(candidates[(offset + i) % len]);
            }
            ordered
                .into_iter()
                .take(max_slots)
                .map(|i| i.id.clone())
                .collect()
        }
        QueuePolicyMode::Ucb1Adaptive => {
            let total_execs: u64 = candidates.iter().map(|i| i.execs_total).sum();
            let ln_total = ((total_execs as f64) + 1.0).ln();
            let mut scored: Vec<(f64, &QueueItem)> = candidates
                .iter()
                .map(|item| {
                    let exploit = (item.cov_edges as f64 + 1.0) / (item.execs_total as f64 + 100.0);
                    let priority_boost = (item.priority as f64) * 0.01;
                    let explore = if item.execs_total == 0 {
                        1.0
                    } else {
                        (ln_total / (item.execs_total as f64)).sqrt()
                    };
                    (exploit + priority_boost + explore, *item)
                })
                .collect();
            scored.sort_by(|a, b| {
                b.0.partial_cmp(&a.0)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| a.1.id.cmp(&b.1.id))
            });
            scored
                .into_iter()
                .take(max_slots)
                .map(|(_, i)| i.id.clone())
                .collect()
        }
        QueuePolicyMode::ManualPin => {
            candidates.sort_by(|a, b| {
                let a_pin = a.pinned_workers.unwrap_or(0);
                let b_pin = b.pinned_workers.unwrap_or(0);
                b_pin
                    .cmp(&a_pin)
                    .then_with(|| b.priority.cmp(&a.priority))
                    .then_with(|| a.id.cmp(&b.id))
            });
            candidates
                .into_iter()
                .take(max_slots)
                .map(|i| i.id.clone())
                .collect()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn make_item(id: &str, status: QueueItemStatus) -> QueueItem {
        QueueItem {
            id: id.to_string(),
            source_id: "s1".to_string(),
            batch_label: "b1".to_string(),
            target_id: id.to_string(),
            name: id.to_string(),
            language: "c".to_string(),
            harness_path: format!("/tmp/{}.c", id),
            binary_path: None,
            corpus_dir: format!("/tmp/corpus/{}", id),
            source_files: Vec::new(),
            status,
            priority: 0,
            enabled: true,
            pinned_workers: None,
            build_log: String::new(),
            last_error: None,
            execs_total: 0,
            cov_edges: 0,
            crashes_found: 0,
            updated_at_ms: 0,
        }
    }

    #[test]
    fn browse_rejects_traversal_and_lists_harness_counts() {
        let dir = tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let sub = root.join("alpha");
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("fuzz_alpha.c"), "int main(){}").unwrap();
        fs::write(sub.join("manifest.json"), "{}").unwrap();
        let beta = root.join("beta");
        fs::create_dir_all(&beta).unwrap();

        let resp = browse_directory(Some(root.to_str().unwrap()), std::slice::from_ref(&root)).unwrap();
        assert_eq!(resp.entries.len(), 2);
        assert_eq!(resp.entries[0].name, "alpha");
        assert_eq!(resp.entries[0].harness_count, Some(2));
        assert_eq!(resp.entries[1].name, "beta");
        assert_eq!(resp.entries[1].harness_count, Some(0));

        let outside = tempdir().unwrap();
        let err = browse_directory(Some(outside.path().to_str().unwrap()), std::slice::from_ref(&root));
        assert!(err.is_err());

        let traversal = format!("{}/../..", root.display());
        let err2 = browse_directory(Some(&traversal), &[root]);
        assert!(err2.is_err());
    }

    #[test]
    fn discover_finds_harnesses_and_skips_ignored_dirs() {
        let dir = tempdir().unwrap();
        let root = dir.path().to_path_buf();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::create_dir_all(root.join("target")).unwrap();
        fs::create_dir_all(root.join("fuzz_targets")).unwrap();

        fs::write(root.join("src/fuzz_a.c"), "int main(){}").unwrap();
        fs::write(root.join("src/fuzz_b.py"), "print(1)").unwrap();
        fs::write(root.join("src/foo_fuzz_test.go"), "package main").unwrap();
        fs::write(root.join("fuzz_targets/target.rs"), "fn main(){}").unwrap();
        fs::write(root.join(".git/fuzz_ignored.c"), "int main(){}").unwrap();
        fs::write(root.join("target/fuzz_ignored.c"), "int main(){}").unwrap();

        let corpus = root.join("corpus");
        let items = discover_harnesses_in_dir(&root, "src1", "batch1", &corpus);
        let langs: HashSet<String> = items.iter().map(|i| i.language.clone()).collect();
        assert!(langs.contains("c"));
        assert!(langs.contains("python"));
        assert!(langs.contains("go"));
        assert!(langs.contains("rust"));
        assert_eq!(items.len(), 4);
        for item in &items {
            assert_eq!(item.status, QueueItemStatus::Pending);
            assert!(item.enabled);
            assert!(item.corpus_dir.starts_with(corpus.to_string_lossy().as_ref()));
        }
        let ids: HashSet<String> = items.iter().map(|i| i.id.clone()).collect();
        assert_eq!(ids.len(), items.len());
    }

    #[test]
    fn select_next_items_modes_differ() {
        let mut a = make_item("a", QueueItemStatus::Ready);
        let mut b = make_item("b", QueueItemStatus::Ready);
        let mut c = make_item("c", QueueItemStatus::Ready);
        a.priority = 1;
        b.priority = 5;
        c.priority = 2;
        c.pinned_workers = Some(2);
        a.execs_total = 0;
        b.execs_total = 1000;
        b.cov_edges = 500;
        c.execs_total = 1000;
        c.cov_edges = 1;

        let items = vec![a, b, c];

        let fair = QueueSchedulePolicy {
            mode: QueuePolicyMode::FairTimeSlice,
            ..Default::default()
        };
        let fair_sel = select_next_items(&items, &fair, 2, 0);
        assert_eq!(fair_sel.len(), 2);

        let ucb = QueueSchedulePolicy {
            mode: QueuePolicyMode::Ucb1Adaptive,
            ..Default::default()
        };
        let ucb_sel = select_next_items(&items, &ucb, 1, 0);
        assert_eq!(ucb_sel.len(), 1);

        let pin = QueueSchedulePolicy {
            mode: QueuePolicyMode::ManualPin,
            ..Default::default()
        };
        let pin_sel = select_next_items(&items, &pin, 1, 0);
        assert_eq!(pin_sel, vec!["c".to_string()]);
    }

    #[test]
    fn build_pool_clamps_concurrency() {
        assert_eq!(BuildPool::new(0).max_concurrency(), 1);
        assert_eq!(BuildPool::new(1).max_concurrency(), 1);
        assert_eq!(BuildPool::new(8).max_concurrency(), 8);
        assert_eq!(BuildPool::new(100).max_concurrency(), 16);
    }
}
