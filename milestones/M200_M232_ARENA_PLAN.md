# FuzzerLLM Arena (`M200`–`M232`): Master Architecture & Milestone Plan

> Locked after `/grill-me` alignment (2026-12-24). Designed as the flagship build for the `local-orchestrator` plugin (Stage 1 `orchestrate` across local/ephemeral GPU nodes -> Stage 2 `triage` with 4 parallel audit subagents).

---

## 1. Mission & Non-Negotiable Architecture Laws

### Mission
Build **`FuzzerLLM Arena`** (`fuzzerllm-arena`), a high-density, OSS-Fuzz / ClusterFuzz / Fuzz Introspector-grade **multi-core live fuzzing campaign orchestrator and real-time telemetry command center** written in **Rust (`axum` + `tokio` + SQLite + `rust-embed`)** with an embedded **React + TypeScript (`Vite` + Tailwind + `uPlot` + `ECharts`)** web UI.

- **V1 (`M200`–`M225`):** Single-host multi-core `tokio` worker pool running `N` parallel zero-network `bwrap` fuzzing sandboxes across **all 9 languages** (C, C++, Python, Go, Rust, JS, TS, Kotlin, Swift) + **AFL++ StatsD**, with live 60fps Canvas telemetry, Fuzz Introspector static-vs-dynamic Blocker overlay, Crash War Room (replay, minimize, `git bisect`, `FalseCrashGuard`, SARIF), Corpus/Dictionary workbench, Multi-Sanitizer Ensemble lanes, SQLite campaign replay, and 1-click Plateau AI Boost.
- **Phase 2 (`M226`–`M232`):** Distributed Multi-Host Worker Agents (`arena-agent`) plugging cleanly into V1's worker-agent protocol so one Arena hub can orchestrate live `bwrap` fuzzers across multiple Linux hosts (e.g., local workstation, secondary laptop, remote Linux VPS) with SHA-256 verified bundle sync, cross-host corpus gossip, and automatic offline-node failover.

### Hard Invariants (VIOLATION = IMMEDIATE REJECTION)
1. **STRICT SEPARATION FROM STATIC VISUALIZER:** Never edit, import, or reuse `src/fuzzer_llm/visualizer/` (`fuzzerllm view`). `FuzzerLLM Arena` lives strictly under `arena/` plus new Python CLI bridge files (`arena_cmd.py`, `arena_manifest.py`, `arena_bridge.py`, and `--dashboard` flag wiring in `fuzz_cmd.py`).
2. **DOUBLE OPT-IN EXECUTION GATE (`--dangerously-execute-created-code`):**
   - Both `fuzzerllm fuzz --dashboard` / `fuzzerllm arena` **AND** the Rust binaries (`fuzzerllm-arena`, `arena-agent`) MUST refuse to execute any target code unless `--dangerously-execute-created-code` is explicitly passed.
   - The ONLY mode exempt from `--dangerously-execute-created-code` is read-only campaign replay (`fuzzerllm-arena --replay <campaign.sqlite3>`), which never spawns target processes or enables mutating control endpoints.
3. **ZERO-NETWORK `bwrap` SANDBOXING:**
   - Every target build, fuzz worker, crash replay, crash minimizer, corpus minimizer (`-merge=1` / `cmin`), and `git bisect` step MUST run inside `bwrap --unshare-all --unshare-net --die-with-parent --cap-drop ALL --clearenv` (source mounted read-only; writable scratch/corpus isolated per worker; default `1 CPU / 2 GiB RAM` cap via `rlimit`/engine flags).
4. **SAFE NETWORK EXPOSURE:**
   - Default HTTP/WS bind is strictly `127.0.0.1:8787`.
   - Binding to non-loopback (`--host 0.0.0.0` or any non-localhost IP) MUST require an auth token (`--auth-token <token>` or auto-generated 32-byte CSPRNG hex token printed once to stderr at startup — never written to SQLite, logs, or telemetry). Every REST route under `/api/*` and `/ws` MUST validate the Bearer/query token using constant-time comparison when auth is active.
5. **100% OFFLINE EMBEDDED UI & ZERO XSS:**
   - Zero CDN `<script>`/`<link>` tags or Google Fonts; all JS/CSS/fonts bundle into `arena/web/dist/` and embed into `fuzzerllm-arena` via `rust-embed`.
   - Never use `dangerouslySetInnerHTML`, `eval`, or unescaped HTML strings for source code, crash traces, ANSI logs, or corpus data.
6. **MACHINE-AGNOSTIC REPO:** Zero personal hostnames, LAN IPs, `/home/<user>` paths, API keys, or hardcoded LLM model names anywhere in `arena/` or `src/fuzzer_llm/`.
7. **NO FAKE STUBS OR UNCHECKED PANICS:** No `todo!()`, `unimplemented!()`, or `.unwrap()` on external process output, network input, or filesystem paths. Every wave ends with real `cargo clippy -- -D warnings`, `cargo test`, `tsc --noEmit`, `npm run build`, and `pytest` / live `bwrap` gates.

---

## 2. Repository & Workspace Layout

```text
FuzzerLLM/
├── arena/                                  # Self-contained Rust + React workspace
│   ├── Cargo.toml                          # Workspace: arena-core, arena-runner, arena-server, arena-agent
│   ├── Cargo.lock
│   ├── crates/
│   │   ├── arena-core/                     # Shared types, SQLite store, stats/plateau, crash triage, agent protocol
│   │   │   ├── Cargo.toml
│   │   │   └── src/
│   │   │       ├── lib.rs
│   │   │       ├── manifest.rs             # ArenaManifest, TargetSpec, LaneSpec, StaticBlockerInput
│   │   │       ├── protocol.rs             # WsEvent, TelemetryDelta, ControlCmd, AgentMsg (Phase 2 ready)
│   │   │       ├── store.rs                # Bundled rusqlite schema, batched 1s snapshots, replay & diff queries
│   │   │       ├── metrics.rs              # RingBuffer, EMA exec/s, plateau detector, anomaly flags
│   │   │       └── crash.rs                # Stack parser, dedup hash, severity, reliability %, hex/ASCII slicer
│   │   ├── arena-runner/                   # Zero-net bwrap pool, 9-lang + AFL++ adapters, coverage, corpus, bisect
│   │   │   ├── Cargo.toml
│   │   │   └── src/
│   │   │       ├── lib.rs
│   │   │       ├── sandbox.rs              # Hardened bwrap argv builder, rlimits, scrubbed env, cgroup/proc stats
│   │   │       ├── scheduler.rs            # Multi-core tokio WorkerPool, Pause/Resume/Kill, scale, timer/infinite
│   │   │       ├── engines/
│   │   │       │   ├── mod.rs              # FuzzEngineAdapter trait + factory for all 9 langs + AFL++
│   │   │       │   ├── libfuzzer.rs        # C/C++ libFuzzer + ASan/UBSan line parser & command builder
│   │   │       │   ├── aflpp.rs            # AFL++ live StatsD UDP listener + fuzzer_stats file poller
│   │   │       │   ├── atheris.rs          # Python Atheris parser & runner
│   │   │       │   ├── go_fuzz.rs          # Go `go test -fuzz` parser & runner
│   │   │       │   ├── rust_fuzz.rs        # Rust `cargo-fuzz` parser & runner
│   │   │       │   ├── js_ts_fuzz.rs       # JS/TS `@jazzer.js/core` parser & runner
│   │   │       │   ├── kotlin_fuzz.rs      # Kotlin/JVM Jazzer parser & runner
│   │   │       │   └── swift_fuzz.rs       # Swift libFuzzer parser & runner (graceful skip if swiftc absent)
│   │   │       ├── ensemble.rs             # Multi-Sanitizer / Multi-Engine lane coordinator + cross-lane corpus sync
│   │   │       ├── coverage.rs             # llvm-cov/sancov/go-cover/python-trace + Fuzz Introspector blocker join
│   │   │       ├── corpus.rs               # Seed browser, entropy, live injection, fuzz.dict editor, -merge=1/cmin
│   │   │       ├── war_room.rs             # 1-click bwrap replay + reliability, crash minimizer, git bisect
│   │   │       └── bridge.rs               # JSON subprocess client for `fuzzerllm arena-bridge`
│   │   ├── arena-server/                   # Single binary `fuzzerllm-arena` (axum + WS + auth + rust-embed)
│   │   │   ├── Cargo.toml
│   │   │   └── src/
│   │   │       ├── main.rs                 # CLI clap entrypoint + `--dangerously-execute-created-code` gate
│   │   │       ├── state.rs                # AppState, broadcast channels, active campaign/replay handle
│   │   │       ├── auth.rs                 # Constant-time Bearer & WS-token middleware + bind validation
│   │   │       ├── routes.rs               # REST control, coverage, crash, corpus, dict, bisect, boost, replay
│   │   │       ├── ws.rs                   # 5 Hz (200 ms) batched delta broadcaster + raw ANSI log multiplexer
│   │   │       ├── hub_agents.rs           # (Phase 2 M227-M229) Remote agent WS endpoint, failover, corpus gossip
│   │   │       └── assets.rs               # `rust-embed` SPA asset handler (index.html fallback)
│   │   └── arena-agent/                    # (Phase 2 M226-M229) Lightweight remote Linux bwrap worker binary
│   │       ├── Cargo.toml
│   │       └── src/
│   │           ├── main.rs                 # CLI requiring `--dangerously-execute-created-code`, `--hub`, `--token`
│   │           ├── bundle_sync.rs          # SHA-256 tar/zstd download & traversal-safe extraction
│   │           └── client.rs               # Persistent WS client, heartbeat, capability probe, corpus gossip
│   └── web/                                # Vite + React 19 + TypeScript + Tailwind + uPlot + ECharts
│       ├── package.json
│       ├── vite.config.ts
│       ├── tailwind.config.ts
│       ├── tsconfig.json
│       ├── index.html
│       └── src/
│           ├── main.tsx
│           ├── App.tsx                     # Obsidian/Crimson shell, navigation tabs, auth modal, controls bar
│           ├── theme/tokens.css            # Red & Black CSS custom properties + monospace typography
│           ├── types/protocol.ts           # Exact TypeScript mirrors of arena-core protocol.rs
│           ├── lib/wsClient.ts             # Reconnecting WS + ring buffers (`useRef`) + rAF subscriber registry
│           ├── lib/api.ts                  # Typed REST client with Bearer token header
│           ├── components/
│           │   ├── TopBar.tsx              # Campaign status, duration/infinite timer, worker slider, Play/Pause/Kill
│           │   ├── AuthModal.tsx           # Token prompt when server returns 401
│           │   ├── UPlotChart.tsx          # Imperative 60fps Canvas wrapper (never drives React state per tick)
│           │   ├── EChartBox.tsx           # Responsive Canvas/WebGL ECharts wrapper with obsidian theme
│           │   └── AnsiLine.tsx            # Safe SGR ANSI parser -> React spans (zero dangerouslySetInnerHTML)
│           └── views/
│               ├── CommandCenter.tsx       # 60fps uPlot streams, KPI strip, anomaly/plateau banners, worker gauges
│               ├── IntrospectorView.tsx    # File tree, HOT/COVERED/COLD source gutter, crimson blockers, ECharts gap
│               ├── CrashWarRoom.tsx        # Dedup matrix, FalseCrash badge, Hex/ASCII viewer, Replay/Min/Bisect/SARIF
│               ├── CorpusWorkbench.tsx     # Seed browser, drag-drop inject, live fuzz.dict editor, cmin, ensemble sync
│               ├── ConsoleBoostDrawer.tsx  # Per-worker live ANSI console + regex filter + Plateau AI Boost tracker
│               └── FleetTopologyView.tsx   # (Phase 2 M230) Multi-host topology, per-host gauges, lane assignment
├── src/fuzzer_llm/
│   └── cli/
│       ├── arena_cmd.py                    # `fuzzerllm arena` + `fuzzerllm arena-bridge` subcommands
│       ├── arena_manifest.py               # Emits `arena_manifest.json` from run artifacts + static intel
│       └── fuzz_cmd.py                     # Adds `--dashboard`, `--arena-host`, `--arena-port`, `--arena-duration`, `--arena-workers`
└── milestones/
    ├── M200_M232_ARENA_PLAN.md             # This master contract
    └── arena/
        ├── WAVE1_M200_M204_CORE.md
        ├── WAVE2_M205_M210_RUNNER_ENGINES.md
        ├── WAVE3_M211_M214_OSSFUZZ_ENGINE.md
        ├── WAVE4_M215_M217_SERVER_AND_CLI.md
        ├── WAVE5_M218_M223_WEB_UI.md
        ├── WAVE6_M224_M225_E2E_TRIAGE.md
        └── WAVE7_M226_M232_DISTRIBUTED_PHASE2.md
```

---

## 3. Canonical Wire Contracts (Rust <-> TypeScript <-> Python)

All JSON fields use `snake_case`. Schema version is `schema_version: 1`.

### 3.1 `arena_manifest.json` (Python -> Rust `fuzzerllm-arena`)
```json
{
  "schema_version": 1,
  "campaign_name": "cjson-parse-audit",
  "run_dir": "/abs/path/to/run_dir",
  "source_root": "/abs/path/to/target_repo",
  "git_commit": "optional_sha",
  "targets": [
    {
      "id": "cjson_parse",
      "name": "cJSON_Parse",
      "language": "c",
      "harness_path": "/abs/path/to/fuzz_cjson_parse.c",
      "binary_path": "/abs/path/to/fuzz_cjson_parse_asan",
      "corpus_dir": "/abs/path/to/corpus/cjson_parse",
      "dict_path": "/abs/path/to/fuzz.dict",
      "source_files": ["/abs/path/to/cJSON.c"],
      "lanes": [
        {"id": "asan", "engine": "libfuzzer", "sanitizer": "asan", "binary_path": "..."},
        {"id": "ubsan", "engine": "libfuzzer", "sanitizer": "ubsan", "binary_path": "..."},
        {"id": "aflpp", "engine": "aflpp", "sanitizer": "asan", "binary_path": "..."}
      ],
      "static_reachability": {
        "reachable_functions": 42,
        "cyclomatic_sum": 188,
        "sink_functions": ["memcpy", "cJSON_ParseWithOpts"]
      },
      "static_blockers": [
        {
          "file": "cJSON.c",
          "line": 1142,
          "function": "parse_value",
          "kind": "magic_bytes",
          "reason": "Exact UTF-8 BOM / tag prefix check blocks nested parser branch",
          "complexity": 14
        }
      ]
    }
  ]
}
```

### 3.2 WebSocket Delta Frame (`WsServerMsg`, pushed at **5 Hz / 200 ms**)
```json
{
  "type": "telemetry_batch",
  "ts_ms": 1766620800200,
  "campaign_state": "running",
  "elapsed_secs": 142,
  "duration_limit_secs": 600,
  "aggregate": {
    "execs_per_sec": 48210.5,
    "total_execs": 6842100,
    "cov_edges": 1492,
    "features": 6811,
    "corpus_count": 318,
    "corpus_bytes": 194560,
    "unique_crashes": 2,
    "stability_pct": 99.4,
    "plateau_secs": 18,
    "anomalies": []
  },
  "workers": [
    {
      "worker_id": "local:cjson_parse:asan:0",
      "host_id": "local",
      "target_id": "cjson_parse",
      "lane_id": "asan",
      "engine": "libfuzzer",
      "language": "c",
      "state": "running",
      "execs_per_sec": 24100.0,
      "cov_edges": 1420,
      "features": 6410,
      "corpus_count": 295,
      "rss_mb": 184.2,
      "cpu_pct": 98.5,
      "oom_count": 0,
      "timeout_count": 0,
      "leak_count": 0
    }
  ]
}
```
Other `WsServerMsg` variants: `log_batch`, `crash_discovered`, `coverage_updated`, `corpus_sync_event`, `boost_progress`, `bisect_progress`, `fleet_status` (Phase 2).

### 3.3 Red & Black Design System Tokens (`arena/web/src/theme/tokens.css`)
| Token | Value | Role |
| :--- | :--- | :--- |
| `--bg-void` | `#050507` | Root canvas & chart backgrounds |
| `--bg-surface` | `#0b0b0f` | Cards, panels, inspector panes |
| `--bg-elevated` | `#13131a` | Hover rows, active headers, inputs |
| `--border-subtle` | `#24242f` | Crisp 1px structural dividers |
| `--border-crimson` | `#dc2626` | Active tab, selected worker, danger focus |
| `--accent-crimson` | `#ff1e38` | Primary CTA, live pulse, crash alerts, Fuzz Blockers |
| `--accent-crimson-dim` | `#7f1d1d` | Crimson tinted badges & blocker gutters |
| `--text-primary` | `#f4f4f7` | High-contrast labels & metrics |
| `--text-muted` | `#8b8b9c` | Axis ticks, timestamps, secondary metadata |
| `--viz-cyan` | `#22d3ee` | `exec/s` series / lane 1 helper |
| `--viz-emerald` | `#10b981` | `cov` edges / `COVERED` source gutter |
| `--viz-amber` | `#f59e0b` | `ft` features / plateau warning / `HOT` highlight |
| `--viz-violet` | `#a855f7` | Corpus size / ensemble sync / lane 3 helper |

---

## 4. Master Milestone Matrix & `local-orchestrator` Dispatch Map

> **Routing policy:** Run `local-coder route --task-type <type>` dynamically — never hardcode model IDs. Keep **at most 1 distinct model active per physical node** and fan out independent milestones in parallel across online nodes (`Ananke` + `NYX` + ephemeral `Colab Ultra` when live).

| Wave | Milestone | Crate / Module | Parallel Group | Gate |
| :--- | :--- | :--- | :--- | :--- |
| **W1** | `M200` | `arena/Cargo.toml` + `arena-core/{lib,manifest,protocol}.rs` | W1-A (base) | `cargo check --workspace` |
| **W1** | `M201` | `arena-core/src/store.rs` (SQLite schema, replay & diff) | W1-B (parallel) | `cargo test -p arena-core store` |
| **W1** | `M202` | `arena-core/src/metrics.rs` (ring buffer, EMA, plateau, anomalies) | W1-B (parallel) | `cargo test -p arena-core metrics` |
| **W1** | `M203` | `arena-core/src/crash.rs` (stack parser, dedup, severity, hex) | W1-B (parallel) | `cargo test -p arena-core crash` |
| **W1** | `M204` | `arena-core/tests/` unit & property test suite | W1-C (gate) | `cargo test -p arena-core && cargo clippy -p arena-core -- -D warnings` |
| **W2** | `M205` | `arena-runner/src/{sandbox,scheduler}.rs` (`bwrap` + `tokio` pool) | W2-A (base) | `cargo test -p arena-runner sandbox` |
| **W2** | `M206` | `arena-runner/src/engines/{mod,libfuzzer,aflpp}.rs` (C/C++ + AFL++ StatsD) | W2-B (parallel) | `cargo test -p arena-runner engines::` |
| **W2** | `M207` | `arena-runner/src/engines/{atheris,go_fuzz,rust_fuzz}.rs` | W2-B (parallel) | `cargo test -p arena-runner engines::` |
| **W2** | `M208` | `arena-runner/src/engines/{js_ts_fuzz,kotlin_fuzz,swift_fuzz}.rs` | W2-B (parallel) | `cargo test -p arena-runner engines::` |
| **W2** | `M209` | `arena-runner/src/ensemble.rs` (ASan+UBSan+AFL++ corpus sync) | W2-C (sync) | `cargo test -p arena-runner ensemble` |
| **W2** | `M210` | `arena-runner/tests/` engine-parser & live `bwrap` smoke gate | W2-D (gate) | `cargo test -p arena-runner && cargo clippy -p arena-runner -- -D warnings` |
| **W3** | `M211` | `arena-runner/src/coverage.rs` (live cov + Fuzz Introspector blockers) | W3-A (parallel) | `cargo test -p arena-runner coverage` |
| **W3** | `M212` | `arena-runner/src/corpus.rs` (browse, inject, `fuzz.dict`, `-merge=1`/`cmin`) | W3-A (parallel) | `cargo test -p arena-runner corpus` |
| **W3** | `M213` | `arena-runner/src/war_room.rs` (replay, minimize, `git bisect` in `bwrap`) | W3-A (parallel) | `cargo test -p arena-runner war_room` |
| **W3** | `M214` | `arena-runner/src/bridge.rs` + `src/fuzzer_llm/cli/arena_bridge.py` + tests | W3-B (gate) | `cargo test -p arena-runner && pytest tests/test_arena_bridge.py` |
| **W4** | `M215` | `arena-server/src/{state,routes,ws}.rs` (`axum` REST + 5 Hz WS hub) | W4-A (parallel) | `cargo test -p arena-server` |
| **W4** | `M216` | `arena-server/src/{main,auth,assets}.rs` (danger flag, auth, `rust-embed`) | W4-A (parallel) | `cargo test -p arena-server auth` |
| **W4** | `M217` | `src/fuzzer_llm/cli/{arena_cmd,arena_manifest,fuzz_cmd,app}.py` + tests | W4-B (gate) | `pytest tests/test_arena_cli.py && cargo test -p arena-server` |
| **W5** | `M218` | `arena/web/` Vite+React+TS+Tailwind scaffold, tokens, WS ring buffer, TopBar | W5-A (base) | `npm run typecheck` |
| **W5** | `M219` | `views/CommandCenter.tsx` + `components/{UPlotChart,EChartBox}.tsx` | W5-B (parallel) | `npm run typecheck` |
| **W5** | `M220` | `views/IntrospectorView.tsx` (source heatmap + crimson blockers + gap chart) | W5-B (parallel) | `npm run typecheck` |
| **W5** | `M221` | `views/CrashWarRoom.tsx` (matrix, Hex/ASCII, Replay/Min/Bisect/SARIF) | W5-B (parallel) | `npm run typecheck` |
| **W5** | `M222` | `views/CorpusWorkbench.tsx` (seeds, drag-drop inject, `fuzz.dict`, ensemble) | W5-C (parallel) | `npm run typecheck` |
| **W5** | `M223` | `views/ConsoleBoostDrawer.tsx` + `components/AnsiLine.tsx` + build gate | W5-C (gate) | `npm run typecheck && npm run build` |
| **W6** | `M224` | Single-binary release embed + live multi-core `bwrap` E2E proof (`cjson`/Atheris/`godotenv`) | W6-A (proof) | Live HTTP/WS/SQLite replay assertions |
| **W6** | `M225` | **Stage 2 Triage (`local-orch triage`)** — 4-subagent parallel audit & full gate | W6-B (triage) | `clippy`, `cargo test`, `tsc`, `npm build`, `ruff`, `pytest` |
| **W7** | `M226` | `arena-agent/` crate CLI (`--dangerously-execute-created-code`), capability probe | W7-A (base) | `cargo test -p arena-agent` |
| **W7** | `M227` | Hub<->Agent WS protocol (`hub_agents.rs` + `client.rs`), heartbeats & failover | W7-B (parallel) | `cargo test --workspace hub_agents` |
| **W7** | `M228` | `arena-agent/src/bundle_sync.rs` (SHA-256 tar/zstd + tar-slip defense) | W7-B (parallel) | `cargo test -p arena-agent bundle_sync` |
| **W7** | `M229` | Cross-host corpus delta gossip & remote crash upload/verification | W7-C (sync) | `cargo test --workspace gossip` |
| **W7** | `M230` | `views/FleetTopologyView.tsx` (multi-host red/black topology, lane assignment) | W7-C (parallel) | `npm run typecheck && npm run build` |
| **W7** | `M231` | Multi-host E2E & mid-campaign node-drop failover test | W7-D (proof) | Hub + 2 local agent daemons live proof |
| **W7** | `M232` | **Phase 2 Stage 2 Triage (`local-orch triage`)** — security/tar-slip/auth audit & docs | W7-E (triage) | Full workspace & Python gate green |
