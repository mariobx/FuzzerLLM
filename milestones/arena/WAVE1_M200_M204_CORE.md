# Wave 1 (`M200`–`M204`): `arena-core` — Domain Schemas, SQLite Store, Telemetry Math & Crash Triage

> Read `milestones/M200_M232_ARENA_PLAN.md` first. Every file in Wave 1 lives under `arena/crates/arena-core/` (plus workspace root `arena/Cargo.toml`). Zero `unsafe`, zero `.unwrap()` on external inputs, zero `todo!()`.

---

## `M200` — Cargo Workspace Scaffold, `ArenaManifest` & Wire Protocol (`arena-core`)

### Files to Create
- `arena/Cargo.toml` (workspace members: `crates/arena-core`, `crates/arena-runner`, `crates/arena-server`; resolver = `"2"`; shared workspace dependencies: `serde`, `serde_json`, `tokio`, `axum`, `clap`, `rusqlite` with `features = ["bundled"]`, `sha2`, `hex`, `thiserror`, `tracing`, `tracing-subscriber`, `chrono`, `uuid`, `rust-embed`, `mime_guess`, `subtle`, `rand`, `flate2`, `tar`, `zstd`)
- `arena/crates/arena-core/Cargo.toml`
- `arena/crates/arena-core/src/lib.rs`
- `arena/crates/arena-core/src/manifest.rs`
- `arena/crates/arena-core/src/protocol.rs`
- Minimal compiling `Cargo.toml` + `src/lib.rs` / `src/main.rs` placeholders for `arena-runner` and `arena-server` so `cargo check --workspace` succeeds immediately.

### Exact Public APIs
- `manifest.rs`:
  - `#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)] pub enum Language { C, Cpp, Python, Go, Rust, Js, Ts, Kotlin, Swift }` (serialized lowercase: `"c"`, `"cpp"`, `"python"`, `"go"`, `"rust"`, `"js"`, `"ts"`, `"kotlin"`, `"swift"`).
  - `pub enum EngineKind { LibFuzzer, AflPp, Atheris, GoFuzz, CargoFuzz, JazzerJs, KotlinJazzer, SwiftLibFuzzer }` (serialized `snake_case`).
  - `pub struct StaticBlockerInput { pub file: String, pub line: u32, pub function: String, pub kind: String, pub reason: String, pub complexity: u32 }`
  - `pub struct StaticReachability { pub reachable_functions: u32, pub cyclomatic_sum: u32, pub sink_functions: Vec<String> }`
  - `pub struct LaneSpec { pub id: String, pub engine: EngineKind, pub sanitizer: String, pub binary_path: Option<PathBuf>, pub extra_args: Vec<String> }`
  - `pub struct TargetSpec { pub id: String, pub name: String, pub language: Language, pub harness_path: PathBuf, pub binary_path: Option<PathBuf>, pub corpus_dir: PathBuf, pub dict_path: Option<PathBuf>, pub source_files: Vec<PathBuf>, pub lanes: Vec<LaneSpec>, pub static_reachability: Option<StaticReachability>, pub static_blockers: Vec<StaticBlockerInput> }`
  - `pub struct ArenaManifest { pub schema_version: u32, pub campaign_name: String, pub run_dir: PathBuf, pub source_root: PathBuf, pub git_commit: Option<String>, pub targets: Vec<TargetSpec> }`
  - `impl ArenaManifest { pub fn load_from_path(path: &Path) -> Result<Self, ManifestError>; pub fn validate(&self) -> Result<(), ManifestError>; }` — validates `schema_version == 1`, non-empty `targets`, unique target IDs, and no path traversal (`..`) in IDs.
- `protocol.rs`:
  - `pub enum CampaignState { Idle, Running, Paused, Stopping, Completed, Replaying }`
  - `pub enum WorkerState { Starting, Running, Paused, Stopped, Crashed, Error }`
  - `pub enum AnomalyKind { Plateau, OomSpike, TimeoutSpike, LeakDetected, LowStability, WorkerCrashLoop }`
  - `pub struct AnomalyFlag { pub kind: AnomalyKind, pub severity: String, pub worker_id: Option<String>, pub message: String, pub ts_ms: i64 }`
  - `pub struct WorkerTelemetry { pub worker_id: String, pub host_id: String, pub target_id: String, pub lane_id: String, pub engine: EngineKind, pub language: Language, pub state: WorkerState, pub execs_per_sec: f64, pub total_execs: u64, pub cov_edges: u64, pub features: u64, pub corpus_count: u64, pub corpus_bytes: u64, pub rss_mb: f64, pub cpu_pct: f64, pub stability_pct: f64, pub oom_count: u64, pub timeout_count: u64, pub leak_count: u64 }`
  - `pub struct AggregateTelemetry { pub execs_per_sec: f64, pub total_execs: u64, pub cov_edges: u64, pub features: u64, pub corpus_count: u64, pub corpus_bytes: u64, pub unique_crashes: u64, pub stability_pct: f64, pub plateau_secs: u64, pub anomalies: Vec<AnomalyFlag> }`
  - `#[serde(tag = "type", rename_all = "snake_case")] pub enum WsServerMsg { TelemetryBatch { ... }, LogBatch { lines: Vec<LogLine> }, CrashDiscovered { crash: CrashSummary }, CoverageUpdated { target_id: String, files: Vec<FileCoverageSummary> }, CorpusSyncEvent { from_lane: String, to_lane: String, seeds_copied: usize, ts_ms: i64 }, BoostProgress { target_id: String, stage: String, message: String, cov_before: u64, cov_after: Option<u64>, done: bool }, BisectProgress { crash_id: String, status: String, current_commit: Option<String>, culprit_commit: Option<String>, summary: Option<String> }, FleetStatus { hosts: Vec<HostNodeStatus> } }`
  - Phase-2-ready remote worker traits/messages in `protocol.rs`: `HostCapabilities`, `HostNodeStatus`, `AgentHello`, `AgentTaskAssign`, `AgentHeartbeat`, `ControlCommand`.

### Gate
- `cd arena && cargo check --workspace` exits 0 with zero warnings.

---

## `M201` — Bundled SQLite Campaign Store & Replay (`arena-core/src/store.rs`)

### File to Create
- `arena/crates/arena-core/src/store.rs`

### Requirements
- Uses `rusqlite` with `bundled` feature and WAL mode (`PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;`).
- Tables:
  1. `campaigns(id TEXT PK, name TEXT, started_at_ms INT, ended_at_ms INT, state TEXT, manifest_json TEXT, duration_limit_secs INT)`
  2. `telemetry_snapshots(id INT PK AUTOINCREMENT, campaign_id TEXT, ts_ms INT, elapsed_secs INT, aggregate_json TEXT, workers_json TEXT)` + index `(campaign_id, ts_ms)`
  3. `crashes(id TEXT PK, campaign_id TEXT, signature TEXT, target_id TEXT, lane_id TEXT, host_id TEXT, severity TEXT, error_kind TEXT, top_frame TEXT, reproducibility_pct REAL, false_crash_risk TEXT, artifact_path TEXT, minimized_path TEXT, culprit_commit TEXT, stack_trace TEXT, payload_hex_preview TEXT, first_seen_ms INT, count INT)`
  4. `coverage_snapshots(id INT PK AUTOINCREMENT, campaign_id TEXT, target_id TEXT, ts_ms INT, coverage_json TEXT)`
  5. `corpus_events(id INT PK AUTOINCREMENT, campaign_id TEXT, ts_ms INT, target_id TEXT, action TEXT, details_json TEXT)`
- Public API:
  - `pub struct CampaignStore { conn: Connection }`
  - `pub fn open(path: &Path) -> Result<Self, StoreError>` and `pub fn open_in_memory() -> Result<Self, StoreError>`
  - `pub fn create_campaign(...) -> Result<String, StoreError>`
  - `pub fn update_campaign_state(&self, campaign_id: &str, state: CampaignState, ended_at_ms: Option<i64>) -> Result<(), StoreError>`
  - `pub fn append_snapshot(&self, campaign_id: &str, ts_ms: i64, elapsed_secs: u64, agg: &AggregateTelemetry, workers: &[WorkerTelemetry]) -> Result<(), StoreError>`
  - `pub fn upsert_crash(&self, campaign_id: &str, crash: &CrashRecord) -> Result<bool, StoreError>` (returns `true` if newly unique signature, increments `count` if duplicate)
  - `pub fn list_campaigns(&self) -> Result<Vec<CampaignHeader>, StoreError>`
  - `pub fn load_replay(&self, campaign_id: &str, limit: Option<usize>) -> Result<CampaignReplay, StoreError>`
  - `pub fn diff_campaigns(&self, base_id: &str, compare_id: &str) -> Result<CampaignDiff, StoreError>` (compares peak cov, peak ft, peak exec/s, unique crashes)
- All SQL MUST use parameterized bindings (`params![]`), never string interpolation.

### Gate
- `cargo test -p arena-core store` passes round-trip persistence, crash deduplication upsert, replay query, and 2-campaign diff tests.

---

## `M202` — Ring-Buffer Aggregator, Plateau & Anomaly Engine (`arena-core/src/metrics.rs`)

### File to Create
- `arena/crates/arena-core/src/metrics.rs`

### Requirements
- `pub struct RingBuffer<T>` fixed-capacity circular buffer (`push`, `len`, `iter`, `last`, `to_vec`, default capacity `1800` = 6 min at 5 Hz or 30 min at 1 Hz).
- `pub struct TelemetryAggregator`:
  - Tracks per-worker latest `WorkerTelemetry`, smoothed EMA `execs_per_sec` (`alpha = 0.25`), global monotonic peak `cov_edges` / `features`, `last_cov_gain_ms`, and `plateau_secs`.
  - Evaluates anomaly rules on every tick:
    - `Plateau`: `plateau_secs >= plateau_threshold_secs` (default `60s`) while `total_execs > 0`.
    - `OomSpike`: any worker increases `oom_count`.
    - `TimeoutSpike`: any worker increases `timeout_count` by `>= 5` within 30s.
    - `LeakDetected`: any worker has `leak_count > 0`.
    - `LowStability`: active worker reports `stability_pct > 0.0 && stability_pct < 85.0`.
    - `WorkerCrashLoop`: worker transitions to `Error` `>= 3` times in 60s.
  - Exposes `pub fn ingest_worker(&mut self, sample: WorkerTelemetry, now_ms: i64)`, `pub fn remove_worker(&mut self, worker_id: &str)`, and `pub fn snapshot(&self, now_ms: i64, elapsed_secs: u64, duration_limit_secs: u64, state: CampaignState) -> (AggregateTelemetry, Vec<WorkerTelemetry>)`.

### Gate
- `cargo test -p arena-core metrics` verifies ring wraparound, EMA convergence, plateau onset & reset on new coverage, and all 6 anomaly triggers.

---

## `M203` — Crash Triage, Stack Parser, Severity & Hex Slicer (`arena-core/src/crash.rs`)

### File to Create
- `arena/crates/arena-core/src/crash.rs`

### Requirements
- Parses crash logs from all supported sanitizers/runtimes:
  - ASan (`ERROR: AddressSanitizer: <kind> on address ...` + `#0 0x... in <func> <file>:<line>`)
  - UBSan (`runtime error: <kind>`)
  - LibFuzzer (`SUMMARY: libFuzzer: <kind>`)
  - Python (`Traceback` + final exception line + `File "...", line N, in <func>`)
  - Go (`panic: ...` + top non-runtime stack frame)
  - Rust (`thread '...' panicked at ...`)
  - JVM/Kotlin (`Exception in thread ...` + `at pkg.Class.method(File.kt:N)`)
  - JS/TS (`TypeError:`/`RangeError:`/`FuzzerSecurityIssue...` + `at fn (file:line:col)`)
- Computes stable 16-hex-char SHA-256 `signature` from normalized `(error_kind, top_3_non_sanitizer_frames)` (skipping `__asan_`, `libFuzzer`, `std::panicking`, `runtime.gopanic`).
- Classifies `CrashSeverity` (`Critical`, `High`, `Medium`, `Low`, `Functional`) and `is_security_impact: bool` (e.g., heap-buffer-overflow / UAF / stack-overflow / SEGV / command-injection -> `Critical`/`High` + `true`; ValueError / assertion -> `Low`/`Functional`).
- `pub struct HexRow { pub offset: usize, pub hex_bytes: Vec<String>, pub ascii: String }`
- `pub fn format_hex_slice(bytes: &[u8], offset: usize, length: usize) -> Vec<HexRow>` (16 bytes per row, non-printable replaced with `.`, safe bounds clamping).

### Gate
- `cargo test -p arena-core crash` tests real sample traces from ASan, UBSan, Python, Go, Rust, JS/TS, Kotlin + dedup stability + hex slice boundary edge cases.

---

## `M204` — `arena-core` Comprehensive Test & Clippy Gate

### Files to Create
- `arena/crates/arena-core/tests/core_integration.rs`

### Requirements
- End-to-end test loading an `ArenaManifest` JSON fixture -> feeding 500 synthetic multi-worker telemetry ticks across 4 lanes -> verifying plateau detection + recovery -> ingesting duplicate and distinct crashes -> persisting to temp SQLite -> replaying and diffing 2 campaigns.
- Verify invalid manifests (bad `schema_version`, duplicate target IDs, `..` traversal in target ID) return typed errors.

### Gate
- `cd arena && cargo test -p arena-core && cargo clippy -p arena-core --all-targets -- -D warnings` — 0 warnings, 100% passing.
