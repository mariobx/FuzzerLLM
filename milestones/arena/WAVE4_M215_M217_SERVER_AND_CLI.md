# Wave 4 (`M215`–`M217`): `arena-server` (`axum` + 5 Hz WS + Auth + `rust-embed`) & Python CLI Integration

> Read `milestones/M200_M232_ARENA_PLAN.md`, `arena-core/src/protocol.rs`, and `src/fuzzer_llm/cli/{app,fuzz_cmd}.py` first. Never touch `src/fuzzer_llm/visualizer/`.

---

## `M215` — `axum` REST Control Plane & 5 Hz Batched WebSocket Hub (`arena-server`)

### Files to Create
- `arena/crates/arena-server/Cargo.toml`
- `arena/crates/arena-server/src/state.rs`
- `arena/crates/arena-server/src/routes.rs`
- `arena/crates/arena-server/src/ws.rs`

### Exact REST Endpoints (all under `/api/v1/`)
- `GET /api/v1/health` — `{ "status": "ok", "version": "...", "mode": "live|replay", "auth_required": bool }` (exempt from auth so UI knows whether to show `AuthModal`!)
- `GET /api/v1/campaign` — current manifest, state, elapsed/limit timer, worker count, aggregate snapshot
- `POST /api/v1/campaign/start` — `{ "duration_secs": u64, "workers": usize }`
- `POST /api/v1/campaign/pause` | `POST /api/v1/campaign/resume` | `POST /api/v1/campaign/stop`
- `POST /api/v1/campaign/scale` — `{ "workers": usize }` (clamped to `1..=max_workers`)
- `POST /api/v1/workers/:id/pause` | `POST /api/v1/workers/:id/resume` | `POST /api/v1/workers/:id/kill`
- `GET /api/v1/coverage/:target_id` — returns `FileCoverageOverlay` list + Reachability Gap + ranked `BlockerHotspot`s
- `POST /api/v1/coverage/:target_id/refresh` — triggers immediate `bwrap` coverage refresh
- `GET /api/v1/crashes` — deduped crash matrix with `false_crash_risk`, severity, reliability %
- `GET /api/v1/crashes/:id/hex?offset=0&len=512` — synced Hex/ASCII slice (`Vec<HexRow>`) + raw download `GET /api/v1/crashes/:id/download`
- `POST /api/v1/crashes/:id/replay` — `{ "runs": 5 }` -> `ReplayReport`
- `POST /api/v1/crashes/:id/minimize` -> `MinimizeReport`
- `POST /api/v1/crashes/:id/bisect` — `{ "good_rev": Option<String>, "bad_rev": Option<String> }` -> async job streaming `WsServerMsg::BisectProgress`
- `GET /api/v1/crashes/:id/sarif` — exports SARIF 2.1.0 via `arena-bridge`
- `GET /api/v1/corpus/:target_id` — paginated `SeedEntry` list
- `POST /api/v1/corpus/:target_id/inject` — multipart/raw upload (`<= 2 MiB`) -> live injection
- `POST /api/v1/corpus/:target_id/minimize` — runs `-merge=1` / `cmin` inside `bwrap`
- `GET /api/v1/dict/:target_id` | `PUT /api/v1/dict/:target_id` — read/validate/update `fuzz.dict`
- `POST /api/v1/boost/:target_id` — `{ "mode": "seeds|evolve" }` -> triggers Plateau AI Boost via `arena-bridge` streaming `WsServerMsg::BoostProgress`
- `GET /api/v1/history/campaigns` — lists campaigns in SQLite store
- `GET /api/v1/history/campaigns/:id/replay` — returns full `CampaignReplay`
- `GET /api/v1/history/diff?base=...&compare=...` — returns `CampaignDiff`

### WebSocket Hub (`GET /ws`)
- Pushes `WsServerMsg::TelemetryBatch` on a fixed **200 ms (5 Hz)** interval ticker — never pushes per-line unbounded messages.
- Batches raw worker stdout/stderr into `WsServerMsg::LogBatch` at most every **200 ms** (capped at 200 lines per frame; drops oldest lines if client lags — zero backpressure freeze on fuzzers!).
- Persists snapshots to SQLite `CampaignStore` once every **1000 ms (1 Hz)** on a dedicated blocking writer task.
- Rejects all mutating `POST`/`PUT` control routes with `403 Forbidden` when server is launched in read-only `--replay` mode!

### Gate
- `cargo test -p arena-server` passes Axum `tower::ServiceExt` tests for health, replay read-only lock, control routes, and WS 5 Hz framing.

---

## `M216` — Hard `--dangerously-execute-created-code` Gate, Auth Middleware & `rust-embed` (`arena-server`)

### Files to Create
- `arena/crates/arena-server/src/main.rs`
- `arena/crates/arena-server/src/auth.rs`
- `arena/crates/arena-server/src/assets.rs`

### Requirements
- **`main.rs` (`clap` CLI for `fuzzerllm-arena`):**
  - `--manifest <path>` (live campaign mode) OR `--replay <sqlite_db_path>` (read-only replay mode, mutually exclusive).
  - `--dangerously-execute-created-code` (bool, default `false`) — **REQUIRED** whenever `--manifest` is used! Without it, print a clear security error to stderr and exit with code `2` before binding any port or spawning any process.
  - `--host <ip>` (default `127.0.0.1`), `--port <u16>` (default `8787`), `--auth-token <string>` (optional; if `--host` is non-loopback and `--auth-token` is omitted, auto-generate 32 random bytes hex via `rand::rngs::OsRng` and print `ARENA AUTH TOKEN: <hex>` once to stderr — never store in SQLite or logs).
  - `--duration <secs>` (default `600`; `0` = infinite), `--workers <usize>` (default `0` = `max(1, num_cpus / 2)`), `--mem-limit-mb <u64>` (default `2048`), `--db <path>` (default `<run_dir>/arena_campaign.sqlite3`), `--autostart` (bool, default `false`).
  - Installs `SIGINT`/`SIGTERM` graceful shutdown hook that calls `WorkerPool::stop_all()` so zero orphan `bwrap` processes survive exit.
- **`auth.rs`:**
  - Constant-time comparison (`subtle::ConstantTimeEq`) on `Authorization: Bearer <token>` header (REST) or `?token=<token>` query param / `Sec-WebSocket-Protocol` (WebSocket).
  - Strict CORS policy: same-origin by default (no wildcard `Access-Control-Allow-Origin: *` when auth is enabled).
- **`assets.rs`:**
  - Uses `#[derive(RustEmbed)] #[folder = "../../web/dist"]` (with a compile-safe placeholder `arena/web/dist/index.html` committed/checked before Wave 5 builds the real SPA) to serve static files with exact MIME types (`mime_guess`) and SPA fallback to `index.html`.
  - Sets `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:; img-src 'self' data:;` and `X-Content-Type-Options: nosniff`.

### Gate
- `cargo test -p arena-server auth` verifies:
  1. Missing `--dangerously-execute-created-code` in live mode exits non-zero.
  2. `--replay` works without `--dangerously-execute-created-code` and returns `403` on `POST /api/v1/campaign/start`.
  3. Non-loopback `--host 0.0.0.0` enforces auth and rejects invalid/missing tokens with `401` using constant-time check.

---

## `M217` — Python CLI Integration (`arena_manifest.py`, `arena_cmd.py`, `fuzz_cmd.py --dashboard`)

### Files to Create / Edit
- Create: `src/fuzzer_llm/cli/arena_manifest.py`
- Create: `src/fuzzer_llm/cli/arena_cmd.py`
- Edit: `src/fuzzer_llm/cli/app.py` (register `arena` and hidden `arena-bridge`)
- Edit: `src/fuzzer_llm/cli/fuzz_cmd.py` (add `--dashboard`, `--arena-host`, `--arena-port`, `--arena-duration`, `--arena-workers` — keep existing `--visualize`/`--host`/`--port` completely untouched!)
- Create: `tests/test_arena_cli.py`

### Requirements
- **`arena_manifest.py`:**
  - `build_arena_manifest(run_dir: Path, source_root: Path | None = None) -> dict[str, Any]` — inspects a FuzzerLLM output directory (harnesses, compiled binaries from `sandbox_builder`/`smoke_runner`, corpora, `fuzz.dict`, plus runs zero-exec `analyze_fuzz_blockers` & `analyze_reachability` on target symbols) and writes `<run_dir>/arena_manifest.json` matching Section 3.1 of `M200_M232_ARENA_PLAN.md`.
  - Automatically constructs Multi-Sanitizer lanes (`asan`, `ubsan`, and `aflpp` if `afl-fuzz` binary/target exists) for C/C++ targets when corresponding binaries are present, or single language-native lane for Python/Go/Rust/JS/TS/Kotlin/Swift.
- **`arena_cmd.py`:**
  - `fuzzerllm arena <target_path>` accepts EITHER a run directory (builds/uses `arena_manifest.json`, requires `--dangerously-execute-created-code`) OR an `.sqlite3` campaign database (launches read-only `--replay` without needing the danger flag!).
  - Locates `fuzzerllm-arena` binary in `PATH`, `arena/target/release/fuzzerllm-arena`, or `arena/target/debug/fuzzerllm-arena`; if not built yet, prints clear `cargo build --release --manifest-path arena/Cargo.toml` instructions and exits cleanly.
  - Passes `--dangerously-execute-created-code`, `--host`, `--port`, `--auth-token`, `--duration`, `--workers` straight through and forwards `SIGINT`.
- **`fuzz_cmd.py`:**
  - When `--dashboard` is passed, requires `--dangerously-execute-created-code` (otherwise exits with clear Typer error BEFORE running anything!). After harness synthesis completes, builds `arena_manifest.json` and launches `fuzzerllm-arena`.

### Gate
- `pytest tests/test_arena_cli.py` + `ruff check src tests` + `cd arena && cargo test -p arena-server && cargo clippy -p arena-server --all-targets -- -D warnings`.
