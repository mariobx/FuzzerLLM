#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors that can occur while loading, parsing, or validating a manifest.
#[derive(Debug, Error)]
pub enum ManifestError {
    /// An I/O error occurred while reading a manifest file.
    #[error("failed to read manifest: {0}")]
    Io(#[from] std::io::Error),
    /// A JSON parsing error occurred.
    #[error("failed to parse manifest JSON: {0}")]
    Json(#[from] serde_json::Error),
    /// The manifest declares a schema version that is not supported.
    #[error("unsupported schema version: {0}")]
    UnsupportedSchemaVersion(u32),
    /// The manifest declares zero targets.
    #[error("manifest must declare at least one target")]
    EmptyTargets,
    /// The manifest declares two targets with the same id.
    #[error("duplicate target id: {0}")]
    DuplicateTargetId(String),
    /// An id (target or lane) is invalid.
    #[error("invalid {kind} id: {id}")]
    InvalidId { kind: String, id: String },
    /// The campaign name is empty or whitespace-only.
    #[error("campaign name must be non-empty")]
    EmptyCampaignName,
}

/// The programming language a target is written in.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    C,
    Cpp,
    Python,
    Go,
    Rust,
    Js,
    Ts,
    Kotlin,
    Swift,
}

impl Language {
    /// The canonical lowercase string representation of this language.
    pub fn as_str(&self) -> &'static str {
        match self {
            Language::C => "c",
            Language::Cpp => "cpp",
            Language::Python => "python",
            Language::Go => "go",
            Language::Rust => "rust",
            Language::Js => "js",
            Language::Ts => "ts",
            Language::Kotlin => "kotlin",
            Language::Swift => "swift",
        }
    }
}

impl std::fmt::Display for Language {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The fuzzing engine used to execute a lane.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum EngineKind {
    #[serde(alias = "libfuzzer")]
    LibFuzzer,
    #[serde(alias = "aflpp")]
    AflPp,
    Atheris,
    #[serde(alias = "gofuzz")]
    GoFuzz,
    #[serde(alias = "cargofuzz")]
    CargoFuzz,
    #[serde(alias = "jazzerjs")]
    JazzerJs,
    KotlinJazzer,
    #[serde(alias = "swift_libfuzzer")]
    SwiftLibFuzzer,
}

impl EngineKind {
    /// The canonical snake_case string representation of this engine.
    pub fn as_str(&self) -> &'static str {
        match self {
            EngineKind::LibFuzzer => "libfuzzer",
            EngineKind::AflPp => "afl_pp",
            EngineKind::Atheris => "atheris",
            EngineKind::GoFuzz => "go_fuzz",
            EngineKind::CargoFuzz => "cargo_fuzz",
            EngineKind::JazzerJs => "jazzer_js",
            EngineKind::KotlinJazzer => "kotlin_jazzer",
            EngineKind::SwiftLibFuzzer => "swift_lib_fuzzer",
        }
    }
}

impl std::fmt::Display for EngineKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

fn default_sanitizer() -> String {
    "none".to_string()
}

/// A static analysis blocker describing a location that should be unreachable.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StaticBlockerInput {
    /// The source file the blocker lives in.
    pub file: String,
    /// The 1-based line number of the blocker.
    pub line: u32,
    /// The enclosing function name.
    pub function: String,
    /// A human-readable description of the blocker kind.
    pub kind: String,
    /// A human-readable explanation of why this location is unreachable.
    pub reason: String,
    /// The measured cyclomatic complexity at this location, if known.
    #[serde(default)]
    pub complexity: u32,
}

/// Results of static reachability analysis for a target.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StaticReachability {
    /// The number of reachable functions reported by static analysis.
    #[serde(default)]
    pub reachable_functions: u32,
    /// The summed cyclomatic complexity over all reachable functions.
    #[serde(default)]
    pub cyclomatic_sum: u32,
    /// The set of sink functions that were identified.
    #[serde(default)]
    pub sink_functions: Vec<String>,
}

/// A single execution lane for a target.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LaneSpec {
    /// The unique lane id within its target.
    pub id: String,
    /// The fuzzing engine used for this lane.
    pub engine: EngineKind,
    /// The sanitizer used for this lane.
    #[serde(default = "default_sanitizer")]
    pub sanitizer: String,
    /// An explicit binary path override, if any.
    #[serde(default)]
    pub binary_path: Option<PathBuf>,
    /// Extra arguments passed to the fuzzer.
    #[serde(default)]
    pub extra_args: Vec<String>,
}

/// A single fuzzing target within a manifest.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TargetSpec {
    /// The unique target id.
    pub id: String,
    /// The human-readable target name.
    pub name: String,
    /// The language the target is written in.
    pub language: Language,
    /// The path to the harness source file.
    pub harness_path: PathBuf,
    /// An explicit binary path override, if any.
    #[serde(default)]
    pub binary_path: Option<PathBuf>,
    /// The corpus directory for this target.
    pub corpus_dir: PathBuf,
    /// A dictionary file path, if any.
    #[serde(default)]
    pub dict_path: Option<PathBuf>,
    /// The source files that make up this target.
    #[serde(default)]
    pub source_files: Vec<PathBuf>,
    /// The explicit lanes for this target.
    #[serde(default)]
    pub lanes: Vec<LaneSpec>,
    /// Static reachability analysis results, if available.
    #[serde(default)]
    pub static_reachability: Option<StaticReachability>,
    /// Static blockers for this target.
    #[serde(default)]
    pub static_blockers: Vec<StaticBlockerInput>,
}

impl TargetSpec {
    /// Returns the explicit lanes if any are declared, otherwise synthesizes a
    /// single default lane based on the target's language.
    pub fn effective_lanes(&self) -> Vec<LaneSpec> {
        if !self.lanes.is_empty() {
            return self.lanes.clone();
        }

        let engine = match self.language {
            Language::C | Language::Cpp => EngineKind::LibFuzzer,
            Language::Python => EngineKind::Atheris,
            Language::Go => EngineKind::GoFuzz,
            Language::Rust => EngineKind::CargoFuzz,
            Language::Js | Language::Ts => EngineKind::JazzerJs,
            Language::Kotlin => EngineKind::KotlinJazzer,
            Language::Swift => EngineKind::SwiftLibFuzzer,
        };

        let sanitizer = match self.language {
            Language::C | Language::Cpp | Language::Rust | Language::Swift => "asan",
            _ => "none",
        };

        vec![LaneSpec {
            id: "default".to_string(),
            engine,
            sanitizer: sanitizer.to_string(),
            binary_path: self.binary_path.clone(),
            extra_args: vec![],
        }]
    }
}

/// The top-level arena manifest describing a fuzzing campaign.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ArenaManifest {
    /// The manifest schema version.
    pub schema_version: u32,
    /// The name of the campaign.
    pub campaign_name: String,
    /// The directory where run artifacts are stored.
    pub run_dir: PathBuf,
    /// The root of the source tree being fuzzed.
    pub source_root: PathBuf,
    /// The git commit the manifest was generated from, if known.
    #[serde(default)]
    pub git_commit: Option<String>,
    /// The targets that make up this campaign.
    pub targets: Vec<TargetSpec>,
}

impl ArenaManifest {
    /// Loads a manifest from a JSON file at the given path.
    pub fn load_from_path(path: &Path) -> Result<Self, ManifestError> {
        let contents = std::fs::read_to_string(path)?;
        Self::parse_json(&contents)
    }

    /// Parses a manifest from a raw JSON string.
    pub fn parse_json(raw: &str) -> Result<Self, ManifestError> {
        let manifest: ArenaManifest = serde_json::from_str(raw)?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Validates the structural invariants of the manifest.
    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.schema_version != 1 {
            return Err(ManifestError::UnsupportedSchemaVersion(self.schema_version));
        }

        if self.campaign_name.trim().is_empty() {
            return Err(ManifestError::EmptyCampaignName);
        }

        if self.targets.is_empty() {
            return Err(ManifestError::EmptyTargets);
        }

        let mut seen_target_ids: HashSet<String> = HashSet::new();

        for target in &self.targets {
            validate_id("target_id", &target.id)?;

            if !seen_target_ids.insert(target.id.clone()) {
                return Err(ManifestError::DuplicateTargetId(target.id.clone()));
            }

            let mut seen_lane_ids: HashSet<String> = HashSet::new();
            for lane in &target.lanes {
                validate_id("lane_id", &lane.id)?;

                if !seen_lane_ids.insert(lane.id.clone()) {
                    return Err(ManifestError::InvalidId {
                        kind: "duplicate_lane_id".to_string(),
                        id: lane.id.clone(),
                    });
                }
            }
        }

        Ok(())
    }
}

const MAX_ID_LEN: usize = 128;

fn validate_id(kind: &str, id: &str) -> Result<(), ManifestError> {
    if id.is_empty() {
        return Err(ManifestError::InvalidId {
            kind: kind.to_string(),
            id: id.to_string(),
        });
    }

    if id.len() > MAX_ID_LEN {
        return Err(ManifestError::InvalidId {
            kind: kind.to_string(),
            id: id.to_string(),
        });
    }

    if id.contains("..") || id.contains('/') || id.contains('\\') {
        return Err(ManifestError::InvalidId {
            kind: kind.to_string(),
            id: id.to_string(),
        });
    }

    if !id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
    {
        return Err(ManifestError::InvalidId {
            kind: kind.to_string(),
            id: id.to_string(),
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_MANIFEST: &str = r#"{
        "schema_version": 1,
        "campaign_name": "my campaign",
        "run_dir": "runs",
        "source_root": "src",
        "targets": [
            {
                "id": "target_one",
                "name": "Target One",
                "language": "rust",
                "harness_path": "harness.rs",
                "corpus_dir": "corpus",
                "lanes": [
                    {
                        "id": "asan",
                        "engine": "cargo_fuzz",
                        "sanitizer": "asan"
                    }
                ]
            }
        ]
    }"#;

    #[test]
    fn parses_valid_manifest() {
        let manifest = ArenaManifest::parse_json(VALID_MANIFEST).expect("valid manifest should parse");

        assert_eq!(manifest.schema_version, 1);
        assert_eq!(manifest.campaign_name, "my campaign");
        assert_eq!(manifest.targets.len(), 1);
        assert_eq!(manifest.targets[0].id, "target_one");
        assert_eq!(manifest.targets[0].lanes.len(), 1);
    }

    #[test]
    fn synthesizes_default_lane() {
        const MANIFEST: &str = r#"{
            "schema_version": 1,
            "campaign_name": "campaign",
            "run_dir": "runs",
            "source_root": "src",
            "targets": [
                {
                    "id": "py_target",
                    "name": "Python Target",
                    "language": "python",
                    "harness_path": "harness.py",
                    "corpus_dir": "corpus"
                }
            ]
        }"#;

        let manifest = ArenaManifest::parse_json(MANIFEST).expect("manifest should parse");
        let lanes = manifest.targets[0].effective_lanes();

        assert_eq!(lanes.len(), 1);
        assert_eq!(lanes[0].id, "default");
        assert_eq!(lanes[0].engine, EngineKind::Atheris);
        assert_eq!(lanes[0].sanitizer, "none");
        assert!(lanes[0].extra_args.is_empty());
    }

    #[test]
    fn rejects_bad_schema_version() {
        const MANIFEST: &str = r#"{
            "schema_version": 2,
            "campaign_name": "campaign",
            "run_dir": "runs",
            "source_root": "src",
            "targets": [
                {
                    "id": "t",
                    "name": "T",
                    "language": "rust",
                    "harness_path": "h.rs",
                    "corpus_dir": "c"
                }
            ]
        }"#;

        match ArenaManifest::parse_json(MANIFEST) {
            Err(ManifestError::UnsupportedSchemaVersion(2)) => {}
            other => panic!("expected UnsupportedSchemaVersion(2), got {other:?}"),
        }
    }

    #[test]
    fn rejects_duplicate_target_ids() {
        const MANIFEST: &str = r#"{
            "schema_version": 1,
            "campaign_name": "campaign",
            "run_dir": "runs",
            "source_root": "src",
            "targets": [
                {
                    "id": "dup",
                    "name": "T1",
                    "language": "rust",
                    "harness_path": "h1.rs",
                    "corpus_dir": "c1"
                },
                {
                    "id": "dup",
                    "name": "T2",
                    "language": "rust",
                    "harness_path": "h2.rs",
                    "corpus_dir": "c2"
                }
            ]
        }"#;

        match ArenaManifest::parse_json(MANIFEST) {
            Err(ManifestError::DuplicateTargetId(id)) => assert_eq!(id, "dup"),
            other => panic!("expected DuplicateTargetId, got {other:?}"),
        }
    }

    #[test]
    fn rejects_path_traversal_target_id() {
        const MANIFEST: &str = r#"{
            "schema_version": 1,
            "campaign_name": "campaign",
            "run_dir": "runs",
            "source_root": "src",
            "targets": [
                {
                    "id": "../evil",
                    "name": "T",
                    "language": "rust",
                    "harness_path": "h.rs",
                    "corpus_dir": "c"
                }
            ]
        }"#;

        match ArenaManifest::parse_json(MANIFEST) {
            Err(ManifestError::InvalidId { kind, .. }) => assert_eq!(kind, "target_id"),
            other => panic!("expected InvalidId, got {other:?}"),
        }
    }

    #[test]
    fn rejects_empty_campaign_name() {
        const MANIFEST: &str = r#"{
            "schema_version": 1,
            "campaign_name": "   ",
            "run_dir": "runs",
            "source_root": "src",
            "targets": [
                {
                    "id": "t",
                    "name": "T",
                    "language": "rust",
                    "harness_path": "h.rs",
                    "corpus_dir": "c"
                }
            ]
        }"#;

        match ArenaManifest::parse_json(MANIFEST) {
            Err(ManifestError::EmptyCampaignName) => {}
            other => panic!("expected EmptyCampaignName, got {other:?}"),
        }
    }

    #[test]
    fn rejects_empty_targets() {
        const MANIFEST: &str = r#"{
            "schema_version": 1,
            "campaign_name": "campaign",
            "run_dir": "runs",
            "source_root": "src",
            "targets": []
        }"#;

        match ArenaManifest::parse_json(MANIFEST) {
            Err(ManifestError::EmptyTargets) => {}
            other => panic!("expected EmptyTargets, got {other:?}"),
        }
    }

    #[test]
    fn rejects_duplicate_lane_ids() {
        const MANIFEST: &str = r#"{
            "schema_version": 1,
            "campaign_name": "campaign",
            "run_dir": "runs",
            "source_root": "src",
            "targets": [
                {
                    "id": "t",
                    "name": "T",
                    "language": "rust",
                    "harness_path": "h.rs",
                    "corpus_dir": "c",
                    "lanes": [
                        {"id": "same", "engine": "cargo_fuzz"},
                        {"id": "same", "engine": "cargo_fuzz"}
                    ]
                }
            ]
        }"#;

        match ArenaManifest::parse_json(MANIFEST) {
            Err(ManifestError::InvalidId { kind, .. }) => {
                assert_eq!(kind, "duplicate_lane_id")
            }
            other => panic!("expected duplicate_lane_id InvalidId, got {other:?}"),
        }
    }

    #[test]
    fn default_sanitizer_is_none() {
        const MANIFEST: &str = r#"{
            "schema_version": 1,
            "campaign_name": "campaign",
            "run_dir": "runs",
            "source_root": "src",
            "targets": [
                {
                    "id": "t",
                    "name": "T",
                    "language": "go",
                    "harness_path": "h.go",
                    "corpus_dir": "c",
                    "lanes": [
                        {"id": "l", "engine": "go_fuzz"}
                    ]
                }
            ]
        }"#;

        let manifest = ArenaManifest::parse_json(MANIFEST).expect("manifest should parse");
        let lane = &manifest.targets[0].lanes[0];
        assert_eq!(lane.sanitizer, "none");
    }
}
