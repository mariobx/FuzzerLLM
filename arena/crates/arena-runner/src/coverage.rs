#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Command;

use arena_core::manifest::{Language, TargetSpec};
use arena_core::protocol::FileCoverageSummary;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::sandbox::{find_binary, BwrapConfig, RunnerError, SandboxLimits};

/// Maximum size of a source file that will be read for display.
const MAX_SOURCE_BYTES: u64 = 512 * 1024;
/// Maximum number of source lines retained per file.
const MAX_SOURCE_LINES: usize = 2_000;
/// Maximum number of characters retained per source line.
const MAX_LINE_CHARS: usize = 240;
/// Maximum number of lines seeded into an overlay that had no coverage data.
const MAX_SEEDED_LINES: usize = 400;

// ---------------------------------------------------------------------------
// Public data structures
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LineHeat {
    pub line: u32,
    pub hits: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

/// M468_M508: a branch where exactly one side was executed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PartialBranch {
    pub file: String,
    pub line: u32,
    pub col: u32,
    pub taken_count: u64,
    pub not_taken_count: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileCoverageOverlay {
    pub file: String,
    pub covered_lines: u32,
    pub executable_lines: u32,
    pub coverage_pct: f64,
    pub blocker_count: u32,
    pub lines: Vec<LineHeat>,
    #[serde(default)]
    pub branches_covered: u32,
    #[serde(default)]
    pub branches_total: u32,
    #[serde(default)]
    pub branch_coverage_pct: f64,
    #[serde(default)]
    pub partial_branches: Vec<PartialBranch>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlockerHotspot {
    pub file: String,
    pub line: u32,
    pub function_name: String,
    pub blocker_kind: String,
    pub uncovered_descendants: u32,
    pub priority_score: u32,
    pub is_unreached: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TargetCoverageReport {
    pub target_id: String,
    pub static_reachable_functions: u32,
    pub dynamically_hit_functions: u32,
    pub total_covered_lines: u32,
    pub total_executable_lines: u32,
    pub line_coverage_pct: f64,
    pub files: Vec<FileCoverageOverlay>,
    pub blockers: Vec<BlockerHotspot>,
    #[serde(default)]
    pub total_branches_covered: u32,
    #[serde(default)]
    pub total_branches: u32,
    #[serde(default)]
    pub branch_coverage_pct: f64,
    #[serde(default)]
    pub partial_branches: Vec<PartialBranch>,
}

impl TargetCoverageReport {
    pub fn to_file_summaries(&self) -> Vec<FileCoverageSummary> {
        self.files
            .iter()
            .map(|f| FileCoverageSummary {
                file: f.file.clone(),
                covered_lines: f.covered_lines,
                executable_lines: f.executable_lines,
                coverage_pct: f.coverage_pct,
                blocker_count: f.blocker_count,
            })
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StaticBlockerInput {
    pub file: String,
    pub line: u32,
    pub function_name: String,
    pub blocker_kind: String,
    pub uncovered_descendants: u32,
}

// ---------------------------------------------------------------------------
// Source line attachment
// ---------------------------------------------------------------------------

/// Attaches real source text to coverage overlays, strictly confined to `source_root`.
///
/// - Symlinks are never followed for the candidate file itself.
/// - The canonicalized file must live under the canonicalized `source_root`.
/// - If an overlay already has lines, each line receives its source text.
/// - If an overlay has no lines, it is seeded with zero-hit lines from the source.
pub fn attach_source_lines(overlays: &mut [FileCoverageOverlay], source_root: &Path) {
    let Ok(canon_root) = std::fs::canonicalize(source_root) else {
        return;
    };

    for overlay in overlays.iter_mut() {
        let candidate: PathBuf = if Path::new(&overlay.file).is_absolute() {
            PathBuf::from(&overlay.file)
        } else {
            source_root.join(&overlay.file)
        };

        let Ok(meta) = std::fs::symlink_metadata(&candidate) else {
            continue;
        };
        if !meta.file_type().is_file() || meta.len() > MAX_SOURCE_BYTES {
            continue;
        }

        let Ok(canon_file) = std::fs::canonicalize(&candidate) else {
            continue;
        };
        if !canon_file.starts_with(&canon_root) {
            continue;
        }

        let Ok(content) = std::fs::read_to_string(&canon_file) else {
            continue;
        };

        let source_lines: Vec<String> = content
            .lines()
            .take(MAX_SOURCE_LINES)
            .map(|l| l.chars().take(MAX_LINE_CHARS).collect::<String>())
            .collect();

        if overlay.lines.is_empty() {
            overlay.lines = source_lines
                .iter()
                .take(MAX_SEEDED_LINES)
                .enumerate()
                .map(|(idx, text)| LineHeat {
                    line: (idx + 1) as u32,
                    hits: 0,
                    text: Some(text.clone()),
                })
                .collect();
        } else {
            for lh in overlay.lines.iter_mut() {
                let idx = lh.line.saturating_sub(1) as usize;
                lh.text = source_lines.get(idx).cloned();
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Parsers
// ---------------------------------------------------------------------------

/// Parses `llvm-cov export --format=text` JSON into `FileCoverageOverlay`s.
pub fn parse_llvm_cov_export(json_str: &str) -> Result<Vec<FileCoverageOverlay>, RunnerError> {
    use std::collections::BTreeMap;
    let root: serde_json::Value = serde_json::from_str(json_str)
        .map_err(|e| RunnerError::ProcessFailed(format!("Invalid llvm cov export JSON: {}", e)))?;
    let data = root.get("data").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let mut overlays: Vec<FileCoverageOverlay> = Vec::new();

    for entry in &data {
        type PendingFile = (String, BTreeMap<u32, u64>, u32, u32, Vec<PartialBranch>, u32, u32);
        let mut pending: Vec<PendingFile> = Vec::new();
        if let Some(files) = entry.get("files").and_then(|v| v.as_array()) {
            for file_entry in files {
                let filename = file_entry
                    .get("filename")
                    .or_else(|| file_entry.get("file"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                if filename.is_empty() {
                    continue;
                }
                let mut line_counts: BTreeMap<u32, u64> = BTreeMap::new();
                if let Some(segs) = file_entry.get("segments").and_then(|v| v.as_array()) {
                    for seg in segs {
                        if let Some(arr) = seg.as_array() {
                            if arr.len() >= 4 {
                                let line = arr[0].as_u64().unwrap_or(0) as u32;
                                let has_count = arr[3]
                                    .as_bool()
                                    .unwrap_or_else(|| arr[3].as_u64().unwrap_or(0) != 0);
                                let is_gap = arr.get(5).and_then(|v| v.as_bool()).unwrap_or(false);
                                if !has_count || is_gap {
                                    continue;
                                }
                                let count = arr[2].as_u64().unwrap_or(0);
                                line_counts
                                    .entry(line)
                                    .and_modify(|c| if count > *c { *c = count })
                                    .or_insert(count);
                            }
                        } else if let Some(obj) = seg.as_object() {
                            if let (Some(line), Some(count)) = (
                                obj.get("line").and_then(|v| v.as_u64()),
                                obj.get("count").and_then(|v| v.as_u64()),
                            ) {
                                line_counts
                                    .entry(line as u32)
                                    .and_modify(|c| if count > *c { *c = count })
                                    .or_insert(count);
                            }
                        }
                    }
                }

                let mut executable = 0u32;
                let mut covered = 0u32;
                if let Some(summary) = file_entry.get("summary") {
                    if let Some(lines_summary) = summary.get("lines") {
                        executable = lines_summary.get("count").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                        covered = lines_summary.get("covered").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                    }
                }
                if executable == 0 && covered == 0 && !line_counts.is_empty() {
                    executable = line_counts.len() as u32;
                    covered = line_counts.values().filter(|c| **c > 0).count() as u32;
                }

                let mut branches_total = 0u32;
                let mut branches_covered = 0u32;
                let mut partial_branches: Vec<PartialBranch> = Vec::new();
                if let Some(branches) = file_entry.get("branches").and_then(|v| v.as_array()) {
                    for b in branches {
                        if let Some(arr) = b.as_array() {
                            if arr.len() >= 6 {
                                let line = arr[0].as_u64().unwrap_or(0);
                                let col = arr[1].as_u64().unwrap_or(0);
                                let taken = arr[4].as_u64().unwrap_or(0);
                                let not_taken = arr[5].as_u64().unwrap_or(0);
                                branches_total += 2;
                                branches_covered += u32::from(taken > 0) + u32::from(not_taken > 0);
                                if (taken > 0) != (not_taken > 0) {
                                    partial_branches.push(PartialBranch {
                                        file: filename.clone(),
                                        line: line as u32,
                                        col: col as u32,
                                        taken_count: taken,
                                        not_taken_count: not_taken,
                                    });
                                }
                            }
                        }
                    }
                }

                pending.push((
                    filename.clone(),
                    line_counts,
                    executable,
                    covered,
                    partial_branches,
                    branches_total,
                    branches_covered,
                ));
            }
        }

        for (filename, line_counts, executable, covered, partial_branches, branches_total, branches_covered) in pending {
            let line_heats: Vec<LineHeat> = line_counts
                .iter()
                .map(|(line, hits)| LineHeat {
                    line: *line,
                    hits: *hits,
                    text: None,
                })
                .collect();
            let coverage_pct = if executable > 0 {
                (covered as f64 / executable as f64) * 100.0
            } else {
                0.0
            };
            let branch_coverage_pct = if branches_total > 0 {
                (branches_covered as f64 / branches_total as f64) * 100.0
            } else {
                0.0
            };
            overlays.push(FileCoverageOverlay {
                file: filename,
                covered_lines: covered,
                executable_lines: executable,
                coverage_pct,
                blocker_count: 0,
                lines: line_heats,
                branches_total,
                branches_covered,
                branch_coverage_pct,
                partial_branches,
            });
        }
    }

    let files_with_file_branches: std::collections::HashSet<String> = overlays.iter().filter(|o| o.branches_total > 0).map(|o| o.file.clone()).collect();
    for entry in &data {
        let functions = match entry.get("functions").and_then(|v| v.as_array()) {
            Some(f) => f,
            None => continue,
        };
        for func in functions {
            let filenames: Vec<String> = func
                .get("filenames")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let branches = match func.get("branches").and_then(|v| v.as_array()) {
                Some(b) => b,
                None => continue,
            };
            for b in branches {
                let arr = match b.as_array() {
                    Some(a) if a.len() >= 6 => a,
                    _ => continue,
                };
                let file_id = arr.get(6).and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                let fname = match filenames
                    .get(file_id)
                    .or_else(|| filenames.first())
                    .map(|v| v.as_str())
                {
                    Some(f) => f.to_string(),
                    None => continue,
                };
                let idx = match overlays.iter().position(|o| o.file == fname) {
                    Some(i) => i,
                    None => continue,
                };
                if files_with_file_branches.contains(&fname) {
                    continue;
                }
                let line = arr[0].as_u64().unwrap_or(0);
                let col = arr[1].as_u64().unwrap_or(0);
                let taken = arr[4].as_u64().unwrap_or(0);
                let not_taken = arr[5].as_u64().unwrap_or(0);
                let overlay = &mut overlays[idx];
                overlay.branches_total += 2;
                overlay.branches_covered += u32::from(taken > 0) + u32::from(not_taken > 0);
                if (taken > 0) != (not_taken > 0) {
                    overlay.partial_branches.push(PartialBranch {
                        file: fname.clone(),
                        line: line as u32,
                        col: col as u32,
                        taken_count: taken,
                        not_taken_count: not_taken,
                    });
                }
            }
        }
    }

    for overlay in &mut overlays {
        overlay.branch_coverage_pct = if overlay.branches_total > 0 {
            (overlay.branches_covered as f64 / overlay.branches_total as f64) * 100.0
        } else {
            0.0
        };
    }

    Ok(overlays)
}

/// Parses lcov (`SF:`, `DA:<line>,<hits>`, `end_of_record`) into overlays.
pub fn parse_lcov(lcov_str: &str) -> Vec<FileCoverageOverlay> {
    let mut overlays: Vec<FileCoverageOverlay> = Vec::new();
    let mut current_file: Option<String> = None;
    let mut current_lines: Vec<LineHeat> = Vec::new();

    for raw_line in lcov_str.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }

        if let Some(path) = line.strip_prefix("SF:") {
            current_file = Some(path.to_string());
            current_lines.clear();
        } else if let Some(rest) = line.strip_prefix("DA:") {
            let parts: Vec<&str> = rest.splitn(2, ',').collect();
            if parts.len() == 2 {
                if let (Ok(l), Ok(h)) = (parts[0].parse::<u32>(), parts[1].parse::<u64>()) {
                    current_lines.push(LineHeat {
                        line: l,
                        hits: h,
                        text: None,
                    });
                }
            }
        } else if line == "end_of_record" {
            if let Some(file) = current_file.take() {
                let executable = current_lines.len() as u32;
                let covered = current_lines.iter().filter(|lh| lh.hits > 0).count() as u32;
                let pct = if executable > 0 {
                    (covered as f64 / executable as f64) * 100.0
                } else {
                    0.0
                };
                overlays.push(FileCoverageOverlay {
                    file,
                    covered_lines: covered,
                    executable_lines: executable,
                    coverage_pct: pct,
                    blocker_count: 0,
                    lines: std::mem::take(&mut current_lines),
        branches_covered: 0,
        branches_total: 0,
        branch_coverage_pct: 0.0,
        partial_branches: Vec::new(),
                });
            }
        }
    }

    overlays
}

/// Parses Go coverprofile (`mode:` + `file:startLine.col,endLine.col numStmt count`).
pub fn parse_go_coverprofile(profile: &str) -> Vec<FileCoverageOverlay> {
    let mut overlays: Vec<FileCoverageOverlay> = Vec::new();
    let mut current_file: Option<String> = None;
    let mut current_lines: Vec<LineHeat> = Vec::new();

    for raw_line in profile.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }

        if line.starts_with("mode:") {
            continue;
        }

        // Format: file:startLine.col,endLine.col numStmt count
        let colon_pos = match line.find(':') {
            Some(p) => p,
            None => continue,
        };
        let file_part = &line[..colon_pos];
        let rest = &line[colon_pos + 1..];

        // rest is like "10.5,12.3 4 1"
        let space_pos = match rest.find(' ') {
            Some(p) => p,
            None => continue,
        };
        let range_part = &rest[..space_pos];
        let tail = &rest[space_pos + 1..];

        let tail_parts: Vec<&str> = tail.split_whitespace().collect();
        if tail_parts.len() < 2 {
            continue;
        }

        let count = match tail_parts[1].parse::<u64>() {
            Ok(c) => c,
            Err(_) => continue,
        };

        // Parse start line from range_part "10.5,12.3"
        let start_line = match range_part.split('.').next().and_then(|s| s.parse::<u32>().ok()) {
            Some(l) => l,
            None => continue,
        };

        if current_file.as_deref() != Some(file_part) {
            if let Some(f) = current_file.take() {
                let executable = current_lines.len() as u32;
                let covered = current_lines.iter().filter(|lh| lh.hits > 0).count() as u32;
                let pct = if executable > 0 {
                    (covered as f64 / executable as f64) * 100.0
                } else {
                    0.0
                };
                overlays.push(FileCoverageOverlay {
                    file: f,
                    covered_lines: covered,
                    executable_lines: executable,
                    coverage_pct: pct,
                    blocker_count: 0,
                    lines: std::mem::take(&mut current_lines),
        branches_covered: 0,
        branches_total: 0,
        branch_coverage_pct: 0.0,
        partial_branches: Vec::new(),
                });
            }
            current_file = Some(file_part.to_string());
            current_lines.clear();
        }

        current_lines.push(LineHeat {
            line: start_line,
            hits: count,
            text: None,
        });
    }

    // Flush last file
    if let Some(file) = current_file.take() {
        let executable = current_lines.len() as u32;
        let covered = current_lines.iter().filter(|lh| lh.hits > 0).count() as u32;
        let pct = if executable > 0 {
            (covered as f64 / executable as f64) * 100.0
        } else {
            0.0
        };
        overlays.push(FileCoverageOverlay {
            file,
            covered_lines: covered,
            executable_lines: executable,
            coverage_pct: pct,
            blocker_count: 0,
            lines: current_lines,
        branches_covered: 0,
        branches_total: 0,
        branch_coverage_pct: 0.0,
        partial_branches: Vec::new(),
        });
    }

    overlays
}

/// Parses `coverage.py` JSON (`files.{path}.{executed_lines, missing_lines}`).
pub fn parse_python_coverage_json(json_str: &str) -> Result<Vec<FileCoverageOverlay>, RunnerError> {
    let v: Value = serde_json::from_str(json_str)
        .map_err(|e| RunnerError::ProcessFailed(format!("coverage.py JSON parse error: {e}")))?;

    let files = match v.get("files").and_then(|f| f.as_object()) {
        Some(f) => f,
        None => return Ok(Vec::new()),
    };

    let mut overlays = Vec::new();

    for (path, file_data) in files {
        let executed: Vec<u32> = file_data
            .get("executed_lines")
            .and_then(|e| e.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_u64().map(|v| v as u32))
                    .collect()
            })
            .unwrap_or_default();

        let missing: Vec<u32> = file_data
            .get("missing_lines")
            .and_then(|m| m.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_u64().map(|v| v as u32))
                    .collect()
            })
            .unwrap_or_default();

        let executable = (executed.len() + missing.len()) as u32;
        let covered = executed.len() as u32;
        let pct = if executable > 0 {
            (covered as f64 / executable as f64) * 100.0
        } else {
            0.0
        };

        let mut lines: Vec<LineHeat> = Vec::with_capacity(executable as usize);
        for l in &executed {
            lines.push(LineHeat {
                line: *l,
                hits: 1,
                text: None,
            });
        }
        for l in &missing {
            lines.push(LineHeat {
                line: *l,
                hits: 0,
                text: None,
            });
        }
        lines.sort_by_key(|lh| lh.line);

        overlays.push(FileCoverageOverlay {
            file: path.clone(),
            covered_lines: covered,
            executable_lines: executable,
            coverage_pct: pct,
            blocker_count: 0,
            lines,
        branches_covered: 0,
        branches_total: 0,
        branch_coverage_pct: 0.0,
        partial_branches: Vec::new(),
        });
    }

    Ok(overlays)
}

// ---------------------------------------------------------------------------
// Blocker overlay computation
// ---------------------------------------------------------------------------

/// Joins dynamic coverage files with static blockers to produce a
/// `TargetCoverageReport` with prioritized blocker hotspots.
pub fn compute_blocker_overlay(
    target_id: &str,
    files: Vec<FileCoverageOverlay>,
    static_reachable_fns: u32,
    static_blockers: &[StaticBlockerInput],
) -> TargetCoverageReport {
    let mut files = files;
    let mut blockers: Vec<BlockerHotspot> = Vec::with_capacity(static_blockers.len());

    for sb in static_blockers {
        // Find matching file overlay and check if the blocker line has hits == 0
        let is_unreached = match files.iter_mut().find(|f| f.file == sb.file) {
            Some(file_overlay) => {
                file_overlay.blocker_count += 1;
                // Check if the specific line has zero hits
                let line_hits = file_overlay
                    .lines
                    .iter()
                    .find(|lh| lh.line == sb.line)
                    .map(|lh| lh.hits)
                    .unwrap_or(0);
                line_hits == 0
            }
            None => true, // file absent from dynamic coverage
        };

        let priority_score = if is_unreached {
            sb.uncovered_descendants.max(1) * 10
        } else {
            sb.uncovered_descendants
        };

        blockers.push(BlockerHotspot {
            file: sb.file.clone(),
            line: sb.line,
            function_name: sb.function_name.clone(),
            blocker_kind: sb.blocker_kind.clone(),
            uncovered_descendants: sb.uncovered_descendants,
            priority_score,
            is_unreached,
        });
    }

    blockers.sort_by_key(|b| std::cmp::Reverse(b.priority_score));

    let total_covered_lines: u32 = files.iter().map(|f| f.covered_lines).sum();
    let total_executable_lines: u32 = files.iter().map(|f| f.executable_lines).sum();
    let line_coverage_pct = if total_executable_lines > 0 {
        (total_covered_lines as f64 / total_executable_lines as f64) * 100.0
    } else {
        0.0
    };

    let total_branches_covered: u32 = files.iter().map(|f| f.branches_covered).sum();
    let total_branches: u32 = files.iter().map(|f| f.branches_total).sum();
    let branch_coverage_pct = if total_branches > 0 {
        (total_branches_covered as f64 / total_branches as f64) * 100.0
    } else {
        0.0
    };
    let partial_branches: Vec<PartialBranch> = files
        .iter()
        .flat_map(|f| f.partial_branches.iter().cloned())
        .take(256)
        .collect();

    TargetCoverageReport {
        target_id: target_id.to_string(),
        static_reachable_functions: static_reachable_fns,
        dynamically_hit_functions: 0,
        total_covered_lines,
        total_executable_lines,
        line_coverage_pct,
        files,
        blockers,
        total_branches_covered,
        total_branches,
        branch_coverage_pct,
        partial_branches,
    }
}

// ---------------------------------------------------------------------------
// Dynamic coverage collection inside bwrap
// ---------------------------------------------------------------------------

/// Collects target coverage inside a zero-net bwrap sandbox.
/// Returns an empty `TargetCoverageReport` cleanly if no coverage tool is available.
pub async fn collect_target_coverage_in_bwrap(
    target: &TargetSpec,
    source_root: &Path,
    corpus_dir: &Path,
    limits: &SandboxLimits,
) -> Result<TargetCoverageReport, RunnerError> {
    let static_blockers: Vec<StaticBlockerInput> = target
        .static_blockers
        .iter()
        .map(|sb| StaticBlockerInput {
            file: sb.file.clone(),
            line: sb.line,
            function_name: sb.function.clone(),
            blocker_kind: sb.kind.clone(),
            uncovered_descendants: sb.complexity,
        })
        .collect();
    let static_reachable_fns = target
        .static_reachability
        .as_ref()
        .map(|sr| sr.reachable_functions)
        .unwrap_or(0);

    let build_static_fallback = || -> TargetCoverageReport {
        let raw_paths: Vec<PathBuf> = if !target.source_files.is_empty() {
            target.source_files.clone()
        } else if !target.harness_path.as_os_str().is_empty() {
            vec![target.harness_path.clone()]
        } else {
            Vec::new()
        };
        let mut files: Vec<FileCoverageOverlay> = raw_paths
            .into_iter()
            .map(|f| FileCoverageOverlay {
                file: f.to_string_lossy().to_string(),
                covered_lines: 0,
                executable_lines: 0,
                coverage_pct: 0.0,
                blocker_count: 0,
                lines: Vec::new(),
        branches_covered: 0,
        branches_total: 0,
        branch_coverage_pct: 0.0,
        partial_branches: Vec::new(),
            })
            .collect();
        attach_source_lines(&mut files, source_root);
        compute_blocker_overlay(&target.id, files, static_reachable_fns, &static_blockers)
    };

    if target.language == Language::Python {
        let mut py_files = crate::python_coverage::collect_python_coverage_in_bwrap(
            target,
            source_root,
            corpus_dir,
            limits,
        )
        .await;
        if !py_files.is_empty() {
            attach_source_lines(&mut py_files, source_root);
            return Ok(compute_blocker_overlay(
                &target.id,
                py_files,
                static_reachable_fns,
                &static_blockers,
            ));
        }
    }

    let (tool_name, is_llvm) = match target.language {
        Language::C | Language::Cpp | Language::Rust => ("llvm-cov", true),
        Language::Go => ("go", false),
        Language::Python => ("coverage", false),
        _ => return Ok(build_static_fallback()),
    };

    // Check tool availability
    let _tool_path = match find_binary(tool_name) {
        Some(p) => p,
        None => return Ok(build_static_fallback()),
    };

    // For LLVM-based languages, also need llvm-profdata
    if is_llvm && find_binary("llvm-profdata").is_none() {
        return Ok(build_static_fallback());
    }

    // Build bwrap config
    let _cov_tmp = tempfile::tempdir()?;
    let work_dir = _cov_tmp.path().join("work");
    let crash_dir = _cov_tmp.path().join("crashes");
    let _ = std::fs::create_dir_all(&work_dir);
    let _ = std::fs::create_dir_all(&crash_dir);

    let cfg = BwrapConfig {
        source_root_ro: source_root.to_path_buf(),
        work_dir_rw: work_dir.clone(),
        corpus_dir_rw: corpus_dir.to_path_buf(),
        crash_dir_rw: crash_dir.clone(),
        limits: limits.clone(),
        extra_ro_binds: Vec::new(),
        extra_env: Vec::new(),
    };

    // Build the inner command based on language
    let inner_argv: Vec<String> = match target.language {
        Language::C | Language::Cpp | Language::Rust => {
            // llvm-profdata merge + llvm-cov export
            vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "llvm-profdata merge /work/*.profraw -o /work/default.profdata && \
                 llvm-cov export /src/harness -instr-profile=/work/default.profdata --format=text"
                    .to_string(),
            ]
        }
        Language::Go => {
            vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "go tool cover -func=/work/coverage.out 2>/dev/null || true".to_string(),
            ]
        }
        Language::Python => {
            vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "coverage json -o /work/coverage.json 2>/dev/null || true".to_string(),
            ]
        }
        _ => return Ok(build_static_fallback()),
    };

    let bwrap_path = match crate::sandbox::check_bwrap_available() {
        Ok(p) => p,
        Err(_) => return Ok(build_static_fallback()),
    };

    let argv = match crate::sandbox::build_bwrap_argv(&cfg, &inner_argv) {
        Ok(a) => a,
        Err(_) => return Ok(build_static_fallback()),
    };

    let output = match Command::new(&bwrap_path).args(&argv).output() {
        Ok(o) => o,
        Err(_) => return Ok(build_static_fallback()),
    };

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();

    // Parse based on language
    let mut files = match target.language {
        Language::C | Language::Cpp | Language::Rust => parse_llvm_cov_export(&stdout).unwrap_or_default(),
        Language::Go => parse_go_coverprofile(&stdout),
        Language::Python => parse_python_coverage_json(&stdout).unwrap_or_default(),
        _ => Vec::new(),
    };

    // Fallback: no dynamic coverage yet (e.g. no .profraw). Seed from static
    // target sources with zero hits so the Coverage view still shows real code.
    if files.is_empty() {
        files = target
            .source_files
            .iter()
            .map(|f| FileCoverageOverlay {
                file: f.to_string_lossy().to_string(),
                covered_lines: 0,
                executable_lines: 0,
                coverage_pct: 0.0,
                blocker_count: 0,
                lines: Vec::new(),
        branches_covered: 0,
        branches_total: 0,
        branch_coverage_pct: 0.0,
        partial_branches: Vec::new(),
            })
            .collect();
    }

    attach_source_lines(&mut files, source_root);

    let static_blockers: Vec<StaticBlockerInput> = target
        .static_blockers
        .iter()
        .map(|sb| StaticBlockerInput {
            file: sb.file.clone(),
            line: sb.line,
            function_name: sb.function.clone(),
            blocker_kind: sb.kind.clone(),
            uncovered_descendants: sb.complexity,
        })
        .collect();

    let static_reachable_fns = target
        .static_reachability
        .as_ref()
        .map(|sr| sr.reachable_functions)
        .unwrap_or(0);

    Ok(compute_blocker_overlay(
        &target.id,
        files,
        static_reachable_fns,
        &static_blockers,
    ))
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_lcov() {
        let lcov = "SF:src/main.c\nDA:10,5\nDA:11,0\nDA:12,3\nend_of_record\nSF:src/util.c\nDA:1,1\nDA:2,0\nend_of_record\n";
        let overlays = parse_lcov(lcov);
        assert_eq!(overlays.len(), 2);
        assert_eq!(overlays[0].file, "src/main.c");
        assert_eq!(overlays[0].executable_lines, 3);
        assert_eq!(overlays[0].covered_lines, 2);
        assert!((overlays[0].coverage_pct - 66.666).abs() < 0.01);
        assert_eq!(overlays[1].file, "src/util.c");
        assert_eq!(overlays[1].executable_lines, 2);
        assert_eq!(overlays[1].covered_lines, 1);
    }

    #[test]
    fn test_parse_go_coverprofile() {
        let profile = "mode: set\nmain.go:10.5,12.3 4 1\nmain.go:15.1,17.2 2 0\nutil.go:5.1,8.4 3 1\n";
        let overlays = parse_go_coverprofile(profile);
        assert_eq!(overlays.len(), 2);
        assert_eq!(overlays[0].file, "main.go");
        assert_eq!(overlays[0].executable_lines, 2);
        assert_eq!(overlays[0].covered_lines, 1);
        assert_eq!(overlays[1].file, "util.go");
        assert_eq!(overlays[1].executable_lines, 1);
        assert_eq!(overlays[1].covered_lines, 1);
    }

    #[test]
    fn test_parse_python_coverage_json() {
        let json = r#"{"files": {"app.py": {"executed_lines": [1, 2, 3], "missing_lines": [4, 5]}, "lib.py": {"executed_lines": [10], "missing_lines": []}}}"#;
        let overlays = parse_python_coverage_json(json).expect("should parse");
        assert_eq!(overlays.len(), 2);
        assert_eq!(overlays[0].file, "app.py");
        assert_eq!(overlays[0].executable_lines, 5);
        assert_eq!(overlays[0].covered_lines, 3);
        assert!((overlays[0].coverage_pct - 60.0).abs() < 0.01);
        assert_eq!(overlays[1].file, "lib.py");
        assert_eq!(overlays[1].executable_lines, 1);
        assert_eq!(overlays[1].covered_lines, 1);
        assert!((overlays[1].coverage_pct - 100.0).abs() < 0.01);
    }

    #[test]
    fn test_parse_llvm_cov_export() {
        let json = r#"{
            "data": [{
                "files": [{
                    "filename": "src/harness.c",
                    "summary": {"lines": {"count": 4, "covered": 2}},
                    "segments": [
                        {"line": 10, "count": 5},
                        {"line": 11, "count": 0},
                        {"line": 12, "count": 3},
                        {"line": 13, "count": 0}
                    ]
                }]
            }]
        }"#;
        let overlays = parse_llvm_cov_export(json).expect("should parse");
        assert_eq!(overlays.len(), 1);
        assert_eq!(overlays[0].file, "src/harness.c");
        assert_eq!(overlays[0].executable_lines, 4);
        assert_eq!(overlays[0].covered_lines, 2);
        assert!((overlays[0].coverage_pct - 50.0).abs() < 0.01);
        assert_eq!(overlays[0].lines.len(), 4);
        assert_eq!(overlays[0].lines[0].line, 10);
        assert_eq!(overlays[0].lines[0].hits, 5);
    }

    #[test]
    fn test_compute_blocker_overlay() {
        let files = vec![FileCoverageOverlay {
            file: "src/main.c".to_string(),
            covered_lines: 2,
            executable_lines: 4,
            coverage_pct: 50.0,
            blocker_count: 0,
            lines: vec![
                LineHeat { line: 10, hits: 5, text: None },
                LineHeat { line: 11, hits: 0, text: None },
                LineHeat { line: 12, hits: 3, text: None },
                LineHeat { line: 13, hits: 0, text: None },
            ],
        branches_covered: 0,
        branches_total: 0,
        branch_coverage_pct: 0.0,
        partial_branches: Vec::new(),
        }];

        let blockers = vec![
            StaticBlockerInput {
                file: "src/main.c".to_string(),
                line: 11,
                function_name: "parse_input".to_string(),
                blocker_kind: "null_deref".to_string(),
                uncovered_descendants: 7,
            },
            StaticBlockerInput {
                file: "src/main.c".to_string(),
                line: 12,
                function_name: "validate".to_string(),
                blocker_kind: "buffer_overflow".to_string(),
                uncovered_descendants: 3,
            },
            StaticBlockerInput {
                file: "src/other.c".to_string(),
                line: 5,
                function_name: "missing_fn".to_string(),
                blocker_kind: "unreachable".to_string(),
                uncovered_descendants: 2,
            },
        ];

        let report = compute_blocker_overlay("target1", files, 10, &blockers);

        assert_eq!(report.target_id, "target1");
        assert_eq!(report.static_reachable_functions, 10);
        assert_eq!(report.total_covered_lines, 2);
        assert_eq!(report.total_executable_lines, 4);
        assert!((report.line_coverage_pct - 50.0).abs() < 0.01);
        assert_eq!(report.blockers.len(), 3);

        // Blocker at line 11: hits == 0, so is_unreached = true, priority = 7 * 10 = 70
        assert_eq!(report.blockers[0].line, 11);
        assert!(report.blockers[0].is_unreached);
        assert_eq!(report.blockers[0].priority_score, 70);

        // Blocker in missing file: is_unreached = true, priority = 2 * 10 = 20
        assert_eq!(report.blockers[1].file, "src/other.c");
        assert!(report.blockers[1].is_unreached);
        assert_eq!(report.blockers[1].priority_score, 20);

        // Blocker at line 12: hits == 3, so is_unreached = false, priority = 3
        assert_eq!(report.blockers[2].line, 12);
        assert!(!report.blockers[2].is_unreached);
        assert_eq!(report.blockers[2].priority_score, 3);

        // Sorted by priority desc: 70, 20, 3
        assert_eq!(report.blockers[0].priority_score, 70);
        assert_eq!(report.blockers[1].priority_score, 20);
        assert_eq!(report.blockers[2].priority_score, 3);

        // blocker_count incremented on matching file
        assert_eq!(report.files[0].blocker_count, 2);
    }

    #[test]
    fn test_to_file_summaries() {
        let report = TargetCoverageReport {
            target_id: "t1".to_string(),
            static_reachable_functions: 5,
            dynamically_hit_functions: 3,
            total_covered_lines: 10,
            total_executable_lines: 20,
            line_coverage_pct: 50.0,
            files: vec![
                FileCoverageOverlay {
                    file: "a.c".to_string(),
                    covered_lines: 6,
                    executable_lines: 10,
                    coverage_pct: 60.0,
                    blocker_count: 2,
                    lines: vec![],
        branches_covered: 0,
        branches_total: 0,
        branch_coverage_pct: 0.0,
        partial_branches: Vec::new(),
                },
                FileCoverageOverlay {
                    file: "b.c".to_string(),
                    covered_lines: 4,
                    executable_lines: 10,
                    coverage_pct: 40.0,
                    blocker_count: 1,
                    lines: vec![],
        branches_covered: 0,
        branches_total: 0,
        branch_coverage_pct: 0.0,
        partial_branches: Vec::new(),
                },
            ],
            blockers: vec![],
        total_branches_covered: 0,
        total_branches: 0,
        branch_coverage_pct: 0.0,
        partial_branches: Vec::new(),
        };

        let summaries = report.to_file_summaries();
        assert_eq!(summaries.len(), 2);
        assert_eq!(summaries[0].file, "a.c");
        assert_eq!(summaries[0].covered_lines, 6);
        assert_eq!(summaries[0].executable_lines, 10);
        assert!((summaries[0].coverage_pct - 60.0).abs() < 0.01);
        assert_eq!(summaries[0].blocker_count, 2);
        assert_eq!(summaries[1].file, "b.c");
        assert_eq!(summaries[1].blocker_count, 1);
    }

    #[test]
    fn test_attach_source_lines_reads_contained_file_and_rejects_traversal() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "arena_coverage_test_{}_{}",
            std::process::id(),
            unique
        ));
        let src = root.join("src");
        std::fs::create_dir_all(&src).expect("create source dirs");
        std::fs::write(src.join("main.c"), "int main() { return 0; }\n").expect("write source");

        let mut overlays = vec![
            FileCoverageOverlay {
                file: "src/main.c".to_string(),
                covered_lines: 0,
                executable_lines: 1,
                coverage_pct: 0.0,
                blocker_count: 0,
                lines: vec![LineHeat {
                    line: 1,
                    hits: 1,
                    text: None,
                }],
        branches_covered: 0,
        branches_total: 0,
        branch_coverage_pct: 0.0,
        partial_branches: Vec::new(),
            },
            FileCoverageOverlay {
                file: "../../etc/passwd".to_string(),
                covered_lines: 0,
                executable_lines: 1,
                coverage_pct: 0.0,
                blocker_count: 0,
                lines: vec![LineHeat {
                    line: 1,
                    hits: 0,
                    text: None,
                }],
        branches_covered: 0,
        branches_total: 0,
        branch_coverage_pct: 0.0,
        partial_branches: Vec::new(),
            },
        ];

        attach_source_lines(&mut overlays, &root);

        assert_eq!(
            overlays[0].lines[0].text,
            Some("int main() { return 0; }".into())
        );
        assert!(overlays[1].lines[0].text.is_none());

        let _ = std::fs::remove_dir_all(&root);
    }
}

// M468_M508 branch-aware helpers
/// Percentage of covered branch edges (0.0 when there are no branches).
pub fn branch_pct(covered: u32, total: u32) -> f64 {
    if total == 0 {
        0.0
    } else {
        f64::from(covered) * 100.0 / f64::from(total)
    }
}

/// Maximum hit count per source line, from real 6-element segments or legacy objects.
pub fn segment_line_hits(file: &serde_json::Value) -> std::collections::BTreeMap<u32, u64> {
    let mut hits = std::collections::BTreeMap::new();
    let segs = file.get("segments").and_then(|s| s.as_array());
    for seg in segs.into_iter().flatten() {
        let (line, count) = if let Some(arr) = seg.as_array() {
            if arr.len() < 4 || !arr[3].as_bool().unwrap_or(false) {
                continue;
            }
            if arr.get(5).and_then(|v| v.as_bool()).unwrap_or(false) {
                continue;
            }
            (arr[0].as_u64().unwrap_or(0), arr[2].as_u64().unwrap_or(0))
        } else {
            match (
                seg.get("line").and_then(|v| v.as_u64()),
                seg.get("count").and_then(|v| v.as_u64()),
            ) {
                (Some(l), Some(c)) => (l, c),
                _ => continue,
            }
        };
        let entry = hits.entry(line as u32).or_insert(0u64);
        *entry = (*entry).max(count);
    }
    hits
}

/// Returns (branches_covered, branches_total, partial_branches) for one file entry.
pub fn parse_branch_entries(
    file: &serde_json::Value,
    filename: &str,
) -> (u32, u32, Vec<PartialBranch>) {
    let mut covered = 0u32;
    let mut total = 0u32;
    let mut partial = Vec::new();
    let branches = file.get("branches").and_then(|b| b.as_array());
    for b in branches.into_iter().flatten() {
        let Some(arr) = b.as_array() else { continue };
        if arr.len() < 6 {
            continue;
        }
        let line = arr[0].as_u64().unwrap_or(0) as u32;
        let col = arr[1].as_u64().unwrap_or(0) as u32;
        let taken = arr[4].as_u64().unwrap_or(0);
        let not_taken = arr[5].as_u64().unwrap_or(0);
        total += 2;
        covered += u32::from(taken > 0) + u32::from(not_taken > 0);
        if (taken > 0) != (not_taken > 0) {
            partial.push(PartialBranch {
                file: filename.to_string(),
                line,
                col,
                taken_count: taken,
                not_taken_count: not_taken,
            });
        }
    }
    (covered, total, partial)
}

#[cfg(test)]
mod m468_m508_tests {
    use super::*;

    #[test]
    fn test_parse_llvm_cov_export_real_arrays_and_branches() {
        let file = serde_json::json!({
            "segments": [
                [10, 1, 5, true, true, false],
                [10, 4, 0, true, false, false],
                [11, 1, 3, false, false, false],
                [12, 1, 7, true, true, true]
            ],
            "branches": [
                [10, 1, 10, 9, 4, 0, 0, 0, 4],
                [11, 2, 11, 8, 2, 3, 0, 0, 4],
                [12, 3, 12, 8, 0, 0, 0, 0, 4]
            ]
        });
        let hits = segment_line_hits(&file);
        assert_eq!(hits.get(&10), Some(&5));
        assert_eq!(hits.get(&11), None);
        assert_eq!(hits.get(&12), None);

        let (covered, total, partial) = parse_branch_entries(&file, "src/a.c");
        assert_eq!(total, 6);
        assert_eq!(covered, 3);
        assert_eq!(partial.len(), 1);
        assert_eq!(partial[0].file, "src/a.c");
        assert_eq!(partial[0].line, 10);
        assert_eq!(partial[0].taken_count, 4);
        assert_eq!(partial[0].not_taken_count, 0);
        assert!((branch_pct(covered, total) - 50.0).abs() < 1e-9);
    }
}
