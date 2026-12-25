# Wave 3 (`M211`–`M214`): OSS-Fuzz / Fuzz Introspector Engine, Corpus Workbench, Crash War Room & Python AI Bridge

> Read `milestones/M200_M232_ARENA_PLAN.md` and `arena-runner/src/{sandbox,scheduler}.rs` first. All target execution inside Wave 3 (`llvm-cov`, `cmin`, crash replay, crash minimize, `git bisect`) MUST run strictly inside zero-network `bwrap`.

---

## `M211` — Live Coverage Collector & Fuzz Introspector Blocker Overlay (`arena-runner/src/coverage.rs`)

### File to Create
- `arena/crates/arena-runner/src/coverage.rs`

### Requirements
- Periodically (default every `10s`, or on-demand via REST) collects real line-level hit counts from the target's active corpus inside `bwrap`:
  - **C/C++/Rust/Swift:** runs coverage-instrumented binary (`LLVM_PROFILE_FILE=/work/cov.profraw`) over `/corpus`, merges with `llvm-profdata merge`, exports JSON via `llvm-cov export --format=text` (falls back gracefully to `sancov` / edge-only summary if `llvm-cov` or coverage build is unavailable).
  - **Go:** runs `go test -coverprofile=/work/cov.out` over corpus inside `bwrap` and parses Go coverprofile blocks into per-file line counts.
  - **Python:** invokes lightweight `sys.settrace` line-count collector inside `bwrap` over `/corpus` (matching `src/fuzzer_llm/verification/uncovered_lines.py`).
- Joins live line counts against `TargetSpec.static_reachability` and `TargetSpec.static_blockers` (from FuzzerLLM's `ckg_builder.py` / `reachability.py` / `blocker_analyzer.py`) into `FileCoverageOverlay`:
  - Per-line status enum: `Hot` (top 15% hit counts), `Covered` (`hits > 0`), `Cold` (`hits == 0` executable line), `Blocker` (`hits == 0` AND matches a static `FuzzBlocker` line/range), `NonExec`.
  - Computes **Reachability Gap**: `static_reachable_functions` vs `dynamically_hit_functions`, plus ranked `BlockerHotspot` list sorted by `(complexity * is_unreached)` descending.
  - Reads target source files strictly from canonicalized paths inside `source_root` (rejecting symlink escapes outside `source_root`).

### Gate
- `cargo test -p arena-runner coverage` validates `llvm-cov` JSON parser, Go `coverprofile` parser, Python line-map parser, blocker-overlay join, and path-escape rejection.

---

## `M212` — Corpus Browser, Live Seed Injector, `fuzz.dict` Editor & Minimization (`arena-runner/src/corpus.rs`)

### File to Create
- `arena/crates/arena-runner/src/corpus.rs`

### Requirements
- `pub struct SeedEntry { pub id: String, pub filename: String, pub lane_id: String, pub size_bytes: u64, pub sha256: String, pub entropy: f64, pub modified_ms: i64, pub preview_ascii: String }`
- Operations:
  - `list_seeds(target, limit, offset)` — computes Shannon entropy (`0.0..=8.0`), SHA-256, and safe ASCII preview (first 96 bytes).
  - `read_seed_bytes(target, seed_id)` — strict filename validation (no `/`, `\`, or `..`), returns raw bytes + hex slice (`arena_core::crash::format_hex_slice`).
  - `inject_seed(target, filename_hint, bytes)` — enforces max size (`2 MiB`), hashes content, writes atomically to active corpus dir(s) so running libFuzzer/AFL++/Atheris workers pick it up live without restart.
  - `read_dict(target)` / `write_dict(target, content)` — validates libFuzzer/AFL++ dictionary syntax (`"token"` or `key="value"` per non-comment line, rejects null bytes / oversized files > `512 KiB`), writes atomically to `fuzz.dict`.
  - `minimize_corpus_in_bwrap(target, lane, cfg)` — runs libFuzzer `-merge=1 /work/cmin_out /corpus` (or `afl-cmin` for AFL++, or pure SHA-256 + length dedup fallback for non-C languages) strictly inside zero-network `bwrap`, swaps minimized corpus atomically, and returns `CorpusMinimizeResult { before_count, after_count, before_bytes, after_bytes }`.

### Gate
- `cargo test -p arena-runner corpus` tests Shannon entropy, live seed injection + path-traversal rejection, `fuzz.dict` syntax validation, and dedup/minimization.

---

## `M213` — Crash War Room: Replay, Minimization & Automated Git Regression Bisection (`arena-runner/src/war_room.rs`)

### File to Create
- `arena/crates/arena-runner/src/war_room.rs`

### Requirements
- **1-Click `bwrap` Replay & Reliability (`replay_crash_in_bwrap`):**
  - Runs the target harness on the crash artifact `N` times (default `5`, configurable `1..=20`) inside zero-network `bwrap` with fixed 10s per-run timeout.
  - Returns `ReplayReport { runs: u32, reproduced: u32, reliability_pct: f64, verified_signature: Option<String>, stderr_tail: String }`.
- **1-Click Crash Minimization (`minimize_crash_in_bwrap`):**
  - For libFuzzer/Atheris/Rust/Swift/Jazzer: runs `-minimize_crash=1 -max_total_time=30 -exact_artifact_path=/work/minimized` inside `bwrap`.
  - Fallback / universal byte-delta ddmin minimizer inside `bwrap` for Go / AFL++ / generic harnesses (binary chunk removal keeping the same crash signature).
  - Returns `MinimizeReport { before_bytes: usize, after_bytes: usize, minimized_path: PathBuf, hex_rows: Vec<HexRow> }`.
- **Automated Git Regression Bisection (`bisect_crash_in_bwrap`):**
  - Requires `source_root` to be a valid git repository with at least 2 commits (`good_rev` optional, defaults to oldest reachable ancestor up to `max_commits = 64`; `bad_rev` defaults to `HEAD`).
  - Creates a temporary detached `git worktree` (or clean copy in `/work/bisect_repo`) — **never mutates the user's original `source_root` working tree!**
  - Runs binary search over the commit range: at each midpoint commit, builds the target inside zero-network `bwrap` and replays the minimized crasher inside `bwrap`, emitting `WsServerMsg::BisectProgress` after every step.
  - Returns `BisectReport { culprit_commit: String, author: String, date: String, subject: String, commits_tested: u32, log_tail: String }` and cleans up the temp worktree unconditionally (even on panic/error via Drop guard).

### Gate
- `cargo test -p arena-runner war_room` includes a real temp `git init` repo with 5 commits (bug introduced at commit #3!) and proves `bisect_crash_in_bwrap` pinpoints commit #3 without modifying the original repo!

---

## `M214` — Python JSON Subprocess Bridge (`arena-runner/src/bridge.rs` + `src/fuzzer_llm/cli/arena_bridge.py`)

### Files to Create
- `arena/crates/arena-runner/src/bridge.rs`
- `src/fuzzer_llm/cli/arena_bridge.py`
- `tests/test_arena_bridge.py`

### Exact Existing Python APIs to Call (verified via AST)
- `fuzzer_llm.verification.false_crash_guard`: `check_false_crash_risks(language, code)`, `is_low_false_crash_risk(risks)`
- `fuzzer_llm.verification.crash_to_sarif`: `build_crash_sarif(validations)`, `export_run_crashes_sarif(run_dir, out_path)`
- `fuzzer_llm.verification.seed_synth`: `validate_seed_generator_ast(script_src)`, `run_seed_generator_in_bwrap(script_src, out_dir)`
- `fuzzer_llm.verification.evolve_loop`: `evolve_harness(bundle_dir, ...)`
- `fuzzer_llm.ingestion.blocker_analyzer`: `analyze_fuzz_blockers(symbol)`
- `fuzzer_llm.ingestion.reachability`: `analyze_reachability(symbol, ckg)`

### Requirements
- `arena_bridge.py` exposes hidden/internal Typer command `fuzzerllm arena-bridge` reading a single JSON request from stdin and writing a single JSON response to stdout (stderr reserved for logs):
  - Actions:
    1. `false_crash_check`: `{ "action": "false_crash_check", "language": "c", "harness_path": "..." }` -> `{ "ok": true, "low_risk": bool, "risks": [...] }`
    2. `export_sarif`: `{ "action": "export_sarif", "crashes": [...], "out_path": "..." }` -> `{ "ok": true, "sarif_path": "...", "sarif": {...} }`
    3. `ai_boost`: `{ "action": "ai_boost", "target_id": "...", "bundle_dir": "...", "corpus_dir": "...", "uncovered_blockers": [...], "mode": "seeds|evolve", "dangerously_execute_created_code": true }` -> invokes `seed_synth` / `evolve_loop` (refuses without `dangerously_execute_created_code: true`), streams JSONL progress lines when `--stream` is passed, and returns newly synthesized seed paths + updated harness path if evolved.
- `bridge.rs` spawns the configured Python/CLI executable (`FUZZERLLM_BIN` or `fuzzerllm`) with strict timeout (`120s` for `ai_boost`, `15s` for `false_crash_check`/`export_sarif`), parses JSON responses safely, and forwards streaming progress to `WsServerMsg::BoostProgress`.

### Gate
- `cd arena && cargo test -p arena-runner && cargo clippy -p arena-runner --all-targets -- -D warnings`
- `pytest tests/test_arena_bridge.py` passes all 3 actions (including refusal of `ai_boost` when `dangerously_execute_created_code` is false).
