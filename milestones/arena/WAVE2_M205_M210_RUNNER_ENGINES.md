# Wave 2 (`M205`–`M210`): `arena-runner` — Zero-Net `bwrap` Pool, All 9 Languages, AFL++ StatsD & Ensemble Lanes

> Read `milestones/M200_M232_ARENA_PLAN.md` and `arena-core/src/{manifest,protocol}.rs` first. Every fuzz process MUST run inside zero-network `bwrap` with read-only source mounts and explicit memory/CPU caps.

---

## `M205` — Hardened Zero-Net `bwrap` Sandbox Builder & Multi-Core `tokio` Scheduler

### Files to Create
- `arena/crates/arena-runner/Cargo.toml`
- `arena/crates/arena-runner/src/lib.rs`
- `arena/crates/arena-runner/src/sandbox.rs`
- `arena/crates/arena-runner/src/scheduler.rs`

### Requirements
- **`sandbox.rs`:**
  - `pub struct SandboxLimits { pub cpu_threads: u32, pub mem_limit_mb: u64, pub timeout_secs: u64 }` (default: `cpu_threads = 1`, `mem_limit_mb = 2048`, `timeout_secs = 0` meaning infinite/controlled by campaign timer).
  - `pub struct BwrapConfig { pub source_root_ro: PathBuf, pub work_dir_rw: PathBuf, pub corpus_dir_rw: PathBuf, pub crash_dir_rw: PathBuf, pub limits: SandboxLimits, pub extra_ro_binds: Vec<PathBuf>, pub extra_env: Vec<(String, String)> }`
  - `pub fn check_bwrap_available() -> Result<PathBuf, RunnerError>`
  - `pub fn build_bwrap_argv(cfg: &BwrapConfig, inner_argv: &[String]) -> Result<Vec<String>, RunnerError>` — MUST emit:
    - `--unshare-all --unshare-net --die-with-parent --new-session --cap-drop ALL --clearenv`
    - Read-only system binds (`/usr`, `/lib`, `/lib64`, `/bin`, `/etc/alternatives` where present on host) + `--proc /proc --dev /dev --tmpfs /tmp`
    - `--ro-bind <source_root_ro> /src`
    - `--bind <work_dir_rw> /work`
    - `--bind <corpus_dir_rw> /corpus`
    - `--bind <crash_dir_rw> /crashes`
    - Scrubbed env only (`PATH`, `HOME=/work`, `TMPDIR=/tmp`, plus caller's explicit non-secret sanitizer/engine vars). Never leaks host env vars (`API_KEY`, `TOKEN`, `SSH_AUTH_SOCK`, etc.).
  - `pub fn sample_proc_stats(pid: u32) -> (f64, f64)` — reads Linux `/proc/<pid>/stat` and `/proc/<pid>/status` (`VmRSS`) cleanly without panicking if process exited.
- **`scheduler.rs`:**
  - `pub struct WorkerPool` managing `tokio` tasks for `N` concurrent workers (default `max(1, num_cpus / 2)`).
  - Supports interactive runtime controls via command channel:
    - `Start { duration_secs: u64, concurrency: usize }` (`duration_secs == 0` = infinite until stopped)
    - `PauseAll` / `ResumeAll` (uses `SIGSTOP` / `SIGCONT` on sandbox process group)
    - `PauseWorker(worker_id)` / `ResumeWorker(worker_id)` / `KillWorker(worker_id)`
    - `ScaleWorkers(new_concurrency: usize)` (dynamically spawns or gracefully drains workers without losing corpus)
    - `StopAll` (graceful `SIGTERM` -> 3s grace -> `SIGKILL`, ensures zero orphan child processes)
  - Streams stdout/stderr lines into bounded `tokio::sync::mpsc` ring channels for engine parsing and raw-console broadcast.

### Gate
- `cargo test -p arena-runner sandbox` verifies exact `bwrap` security flags, scrubbed env isolation, and a live `bwrap` check confirming network is unreachable (`--unshare-net`) and `/src` is read-only.

---

## `M206` — C/C++ `libFuzzer` (ASan/UBSan) Adapter & AFL++ Live StatsD UDP Parser

### Files to Create
- `arena/crates/arena-runner/src/engines/mod.rs`
- `arena/crates/arena-runner/src/engines/libfuzzer.rs`
- `arena/crates/arena-runner/src/engines/aflpp.rs`

### Requirements
- **`engines/mod.rs`:**
  - `pub trait FuzzEngineAdapter: Send + Sync`:
    - `fn engine_kind(&self) -> EngineKind;`
    - `fn build_command(&self, target: &TargetSpec, lane: &LaneSpec, cfg: &BwrapConfig) -> Result<EngineInvocation, RunnerError>;`
    - `fn parse_log_line(&self, line: &str, state: &mut WorkerTelemetry) -> Option<EngineEvent>;`
  - Factory `pub fn adapter_for(lang: Language, engine: EngineKind) -> Box<dyn FuzzEngineAdapter>`.
- **`engines/libfuzzer.rs`:**
  - Builds libFuzzer invocation inside `bwrap` with `-artifact_prefix=/crashes/`, `-rss_limit_mb=<cap>`, `-print_final_stats=1`, `-max_total_time=<dur>` (omitted when `0`), optional `-dict=/work/fuzz.dict`, and `ASAN_OPTIONS=detect_leaks=1:symbolize=1:abort_on_error=1` / `UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1`.
  - Parses real libFuzzer status lines: `#12345 NEW cov: 874 ft: 4567 corp: 142/12Kb lim: 4096 exec/s: 15230 rss: 128Mb` as well as `pulse`, `REDUCE`, `DONE`, `ERROR: AddressSanitizer:`, `ERROR: libFuzzer: timeout`, `ERROR: libFuzzer: out-of-memory`, `SUMMARY: AddressSanitizer: detected memory leaks`, and `Test unit written to /crashes/...`.
- **`engines/aflpp.rs`:**
  - Runs `afl-fuzz` inside `bwrap` with `AFL_NO_UI=1`, `AFL_SKIP_CPUFREQ=1`, `AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1`, `AFL_STATSD=1`, `AFL_STATSD_HOST=127.0.0.1`, `AFL_STATSD_PORT=<ephemeral>` (note: when running inside `--unshare-net`, also supports polling mounted `/work/afl-out/default/fuzzer_stats` at 5 Hz so telemetry ALWAYS works inside strict `--unshare-net`!).
  - Implements a real **StatsD UDP parser** (`parse_statsd_packet(&str)`) supporting standard AFL++ StatsD metrics (`fuzzing.execs_per_sec`, `fuzzing.execs_done`, `fuzzing.corpus_count`, `fuzzing.bitmap_cvg`, `fuzzing.saved_crashes`, `fuzzing.saved_hangs`, `fuzzing.stability`, `fuzzing.pending_favs`) AND a `fuzzer_stats` key-value parser (`parse_fuzzer_stats(&str)`), plus an optional localhost UDP StatsD listener for host/container AFL++ feeds.

### Gate
- `cargo test -p arena-runner engines::libfuzzer` and `engines::aflpp` pass parser unit tests on real libFuzzer, AFL++ `fuzzer_stats`, and AFL++ StatsD UDP datagrams.

---

## `M207` — Python (Atheris), Go (`go test -fuzz`) & Rust (`cargo-fuzz`) Live Adapters

### Files to Create
- `arena/crates/arena-runner/src/engines/atheris.rs`
- `arena/crates/arena-runner/src/engines/go_fuzz.rs`
- `arena/crates/arena-runner/src/engines/rust_fuzz.rs`

### Requirements
- **`atheris.rs`:** Runs `python3 <harness.py> /corpus -artifact_prefix=/crashes/ -rss_limit_mb=...` inside `bwrap` (`PYTHONDONTWRITEBYTECODE=1`, `PYTHONPATH=/src`), reuses libFuzzer metric parsing (`cov:`, `ft:`, `exec/s:`, `corp:`) plus captures Python `Traceback` exceptions as crash events.
- **`go_fuzz.rs`:** Runs `go test -fuzz=^Fuzz...$ -fuzztime=... -test.fuzzcachedir=/corpus` inside `bwrap` (`GOCACHE=/work/gocache`, `GOMODCACHE` read-only bind), parses real Go fuzz ticker lines (`fuzz: elapsed: 3s, execs: 142310 (47436/sec), new interesting: 18 (total: 22)`), and detects `Failing input written to testdata/fuzz/...` crash files.
- **`rust_fuzz.rs`:** Runs pre-built `cargo-fuzz` target binary (or `cargo +nightly fuzz run --offline <target> /corpus -- -artifact_prefix=/crashes/ ...`) inside `bwrap`, parses libFuzzer telemetry + Rust `thread '...' panicked at` & ASan crashes.

### Gate
- `cargo test -p arena-runner engines::atheris engines::go_fuzz engines::rust_fuzz` passes all real log-line parser tests and argv builder checks.

---

## `M208` — JS/TS (`@jazzer.js/core`), Kotlin (JVM Jazzer) & Swift Adapters

### Files to Create
- `arena/crates/arena-runner/src/engines/js_ts_fuzz.rs`
- `arena/crates/arena-runner/src/engines/kotlin_fuzz.rs`
- `arena/crates/arena-runner/src/engines/swift_fuzz.rs`

### Requirements
- **`js_ts_fuzz.rs`:** Runs Node + `@jazzer.js/core` (respecting `NODE_PATH` RO bind to installed tools dir; compiled JS or `npx`/node target) inside `bwrap`, parses Jazzer.js libFuzzer-compatible status lines (`cov:`, `ft:`, `exec/s:`, `corp:`) and JS crash reports (`== JavaScript Error`, `FuzzerSecurityIssue...`).
- **`kotlin_fuzz.rs`:** Runs `java -cp ... com.code_intelligence.jazzer.Jazzer --target_class=... /corpus -artifact_prefix=/crashes/` inside `bwrap` (`-Xmx<cap>m`), parses Jazzer status lines and Java/Kotlin stack traces (`== Java Exception:`).
- **`swift_fuzz.rs`:** Runs compiled `swiftc -sanitize=fuzzer,address` target binary inside `bwrap` when available; returns clean `RunnerError::ToolchainUnavailable("swiftc")` if neither prebuilt binary nor `swiftc` exists on host; parses libFuzzer status lines + Swift fatal-error/ASan traps.

### Gate
- `cargo test -p arena-runner engines::js_ts_fuzz engines::kotlin_fuzz engines::swift_fuzz` passes all parser + invocation + missing-toolchain tests.

---

## `M209` — Multi-Sanitizer / Ensemble Lane Coordinator (`arena-runner/src/ensemble.rs`)

### File to Create
- `arena/crates/arena-runner/src/ensemble.rs`

### Requirements
- Given a `TargetSpec` with multiple `lanes` (e.g., `asan` + `ubsan` + `aflpp`), assigns each lane its own working corpus subdir while running a periodic async **`CorpusSyncLoop`** (default every `5s`).
- Computes SHA-256 content hashes of newly discovered seeds in each lane's corpus (including AFL++ `default/queue/id:*` and libFuzzer `/corpus/*`), copies unseen valid seeds (respecting max seed size cap `1 MiB` and excluding crash files) into peer lanes' import directories (`aflpp` sync dir or libFuzzer reloadable corpus dir), and emits `WsServerMsg::CorpusSyncEvent`.
- Prevents infinite ping-pong loops via a shared `HashSet<[u8; 32]>` content registry per target.

### Gate
- `cargo test -p arena-runner ensemble` proves 3 simulated lanes exchange distinct seeds once with zero duplicate ping-pong and accurate `CorpusSyncEvent` counts.

---

## `M210` — `arena-runner` Wave 2 Integration & Live `bwrap` Gate

### Files to Create
- `arena/crates/arena-runner/tests/runner_live_bwrap.rs`

### Requirements
- Compiles a tiny temp C libFuzzer target (when `clang` is present on host) with a deliberate 3-byte trigger bug (`"BUG"`), launches it through `WorkerPool` inside real zero-network `bwrap` for 3 seconds, asserts:
  - Live `WorkerTelemetry` emits `execs_per_sec > 0` and `cov_edges > 0`.
  - Crash artifact is captured in `/crashes/` and parsed by `arena_core::crash`.
  - `PauseAll` -> `ResumeAll` -> `StopAll` leaves zero orphan child processes.

### Gate
- `cd arena && cargo test -p arena-runner && cargo clippy -p arena-runner --all-targets -- -D warnings` — 0 warnings, 100% green.
