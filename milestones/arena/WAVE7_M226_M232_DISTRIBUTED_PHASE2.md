# Wave 7 (`M226`–`M232`): Arena Phase 2 — Distributed Multi-Host Worker Agents (`arena-agent`)

> Builds directly on the Phase-2-ready protocol traits defined in `M200` (`arena-core/src/protocol.rs`) so a single `fuzzerllm-arena` hub can orchestrate live zero-network `bwrap` fuzzers across multiple Linux machines (workstation, secondary laptop, remote Linux VPS) over Tailscale, LAN, or SSH tunnels.
> **Hard Security Laws:**
> 1. `arena-agent` MUST also require explicit `--dangerously-execute-created-code` and run every target inside strict zero-network `bwrap`.
> 2. Every hub<->agent connection MUST authenticate with a shared Bearer token (constant-time check; TLS/WSS or SSH/Tailscale transport documented and enforced).
> 3. Bundle transfer MUST verify SHA-256 digests and reject ALL tar-slip (`..`), absolute paths, symlinks escaping the extraction root, and oversized archives (`> 256 MiB`).

---

## `M226` — `arena-agent` Crate Scaffold, Danger Gate & Capability Probe

### Files to Create
- Edit: `arena/Cargo.toml` (add `"crates/arena-agent"` to workspace members)
- `arena/crates/arena-agent/Cargo.toml` (depends on `arena-core`, `arena-runner`, `tokio`, `tokio-tungstenite`, `reqwest`, `clap`, `sha2`, `tar`, `zstd`)
- `arena/crates/arena-agent/src/main.rs`
- `arena/crates/arena-agent/src/capabilities.rs`

### Requirements
- CLI flags for `arena-agent`:
  - `--hub <ws://host:port/ws/agent | wss://...>` (required)
  - `--token <string>` or env `ARENA_AGENT_TOKEN` (required; never logged)
  - `--host-id <string>` (default system hostname sanitized to `[a-zA-Z0-9_-]`)
  - `--max-workers <usize>` (default `max(1, num_cpus / 2)`)
  - `--mem-limit-mb <u64>` (default `2048`)
  - `--work-root <path>` (default `$TMPDIR/fuzzerllm-arena-agent`)
  - `--dangerously-execute-created-code` (REQUIRED; exit code `2` if omitted)
- `capabilities.rs` probes local host read-only (`num_cpus`, total/available RAM from `/proc/meminfo`, `bwrap` presence, installed toolchains: `clang`, `afl-fuzz`, `python3`+`atheris`, `go`, `cargo`, `node`, `kotlinc`, `swiftc`, `llvm-cov`) and builds `HostCapabilities` to announce on connect.

### Gate
- `cargo test -p arena-agent` tests CLI danger gate, missing token rejection, and capability probe struct construction.

---

## `M227` — Hub<->Agent WebSocket Control, Heartbeats & Automatic Failover

### Files to Create / Edit
- Create: `arena/crates/arena-server/src/hub_agents.rs`
- Edit: `arena/crates/arena-server/src/routes.rs` (add `GET /ws/agent`, `GET /api/v1/fleet`, `POST /api/v1/fleet/assign`)
- Create: `arena/crates/arena-agent/src/client.rs`

### Requirements
- **`hub_agents.rs` (Hub side):**
  - Authenticates incoming `/ws/agent` connections via `auth.rs` constant-time Bearer token check.
  - Receives `AgentHello { host_id, capabilities, max_workers }`, registers host in `FleetRegistry`, and broadcasts `WsServerMsg::FleetStatus` to UI clients.
  - Dispatches `AgentTaskAssign` (target/lane + bundle URL/SHA-256 + worker count + resource caps) to compatible agents based on advertised language toolchains and available worker slots.
  - Monitors **5s heartbeats** (`15s` dead threshold): if a remote agent disconnects or times out mid-campaign, marks host `Offline`, emits an `AnomalyFlag`, and automatically **requeues its assigned lanes** onto healthy remaining hosts (including `local`) without stopping the campaign!
  - Merges remote `WorkerTelemetry` and `LogBatch` frames seamlessly into the hub's 5 Hz `TelemetryAggregator` and 1 Hz SQLite writer (`host_id != "local"`).
- **`client.rs` (Agent side):**
  - Exponential-backoff reconnecting WS client (`1s -> 30s`), forwards local `arena-runner::WorkerPool` telemetry & logs at 5 Hz, obeys hub `Pause / Resume / Kill / Scale / Stop` commands, and stops all local `bwrap` children cleanly if disconnected for `> 30s` or on `SIGTERM`.

### Gate
- `cargo test --workspace hub_agents` proves agent registration, capability-aware assignment, telemetry merge, and automatic failover requeue when an agent drops.

---

## `M228` — Content-Addressed Bundle Sync with SHA-256 & Tar-Slip Defense

### Files to Create / Edit
- Create: `arena/crates/arena-agent/src/bundle_sync.rs`
- Edit: `arena/crates/arena-server/src/hub_agents.rs` (add authenticated `GET /api/v1/bundles/:target_id.tar.zst` streaming endpoint + SHA-256 header)

### Requirements
- Hub packages each target's read-only source subset, compiled harness binary/scripts, initial corpus, and `fuzz.dict` into a deterministic zstd-compressed tar archive (`tar.zst`) with cached SHA-256 digest.
- Agent downloads to a staging file, verifies **exact SHA-256 match** before extracting, caches by SHA-256 (skips re-download on reconnect), and extracts using a hardened extractor that **strictly rejects**:
  - Any archive member with `..` path components or leading `/`
  - Any symlink / hardlink pointing outside the target bundle root (or symlinks altogether)
  - Total uncompressed size exceeding `max_bundle_bytes` (`256 MiB`, zip-bomb protection)
  - Device/FIFO special files
- Mounts extracted source read-only (`--ro-bind`) into `bwrap` identically to local workers.

### Gate
- `cargo test -p arena-agent bundle_sync` includes adversarial tests feeding malicious tar archives (`../escape`, `/etc/passwd`, symlink escape, oversized bomb, bad SHA-256) and proving every single one is rejected!

---

## `M229` — Distributed Cross-Host Corpus Gossip & Remote Crash Aggregation

### Files to Edit / Create
- Edit: `arena/crates/arena-server/src/hub_agents.rs`
- Edit: `arena/crates/arena-agent/src/client.rs`
- Create: `arena/crates/arena-runner/src/gossip.rs`

### Requirements
- Extends `ensemble.rs` SHA-256 seed deduplication across hosts:
  - Agents push newly discovered unseen seed hashes (`SeedAnnounce`) to the hub every `10s`; hub requests only globally unseen seeds (`<= 1 MiB` cap) and gossips them to peer hosts running the same target, emitting `WsServerMsg::CorpusSyncEvent` with `from_host -> to_host`.
- When a remote agent captures a crash inside `bwrap`:
  - Uploads the crash artifact bytes + sanitized stack trace to the hub over authenticated REST/WS.
  - Hub deduplicates via `arena-core::crash`, stores in SQLite with `host_id`, broadcasts `WsServerMsg::CrashDiscovered`, and allows Crash War Room **Replay / Minimize / Bisect / SARIF** either locally or delegated back to the originating host!

### Gate
- `cargo test --workspace gossip` proves 2 simulated hosts exchange novel seeds once (zero infinite echo loop) and propagate a remote crash artifact into the hub's SQLite Crash War Room.

---

## `M230` — Multi-Host Fleet Topology UI (`FleetTopologyView.tsx`)

### Files to Create / Edit
- Create: `arena/web/src/views/FleetTopologyView.tsx`
- Edit: `arena/web/src/App.tsx` (enable `Fleet` tab with online host counter)
- Edit: `arena/web/src/views/ConsoleBoostDrawer.tsx` (add `Host` filter alongside worker filter)

### Requirements
- Obsidian/crimson **Fleet Topology View**:
  - **Node Cards Grid:** Each connected host (`local`, remote Linux hosts) displays online/offline status dot, CPU/RAM utilization gauges (ECharts), installed language badges, active workers / max capacity, and aggregate `exec/s`.
  - **Interactive Lane Assignment Matrix:** Assign or rebalance target lanes across available online hosts (`POST /api/v1/fleet/assign`).
  - **Failover Alert Strip:** Crimson alert banner whenever a remote node drops, showing which lanes were automatically requeued.
  - **Copy-Ready Agent Join Command:** Displays redacted command template (`arena-agent --hub ws://<host>:8787/ws/agent --token <YOUR_TOKEN> --dangerously-execute-created-code` — never exposes raw secret token in DOM text by default).

### Gate
- `cd arena/web && npm run typecheck && npm run build` passes cleanly with zero errors.

---

## `M231` — Multi-Host E2E & Mid-Campaign Node-Drop Failover Proof

### Files to Create
- `tests/test_arena_distributed.py`

### Requirements
- Compiles release `fuzzerllm-arena` + `arena-agent`.
- Launches 1 Hub (`fuzzerllm-arena --host 127.0.0.1 --port <ephemeral> --auth-token <test-token> --dangerously-execute-created-code`) + 2 real local `arena-agent` processes (`agent-a`, `agent-b`) over loopback WS.
- Verifies:
  1. Both agents register in `GET /api/v1/fleet` with live capabilities.
  2. Bundle sync transfers target archive with SHA-256 match and both agents execute live `bwrap` fuzzers reporting combined `execs_per_sec > 0`.
  3. Injecting a seed on `agent-a` gossips to `agent-b`.
  4. Killing `agent-b` (`SIGKILL`) mid-campaign triggers hub failover detection (`Offline` status) and requeues work onto `agent-a` without crashing the campaign, and remote crash capture appears in hub SQLite!

### Gate
- `pytest tests/test_arena_distributed.py -v` passes 100%.

---

## `M232` — Phase 2 Stage 2 Triage (`local-orch triage`), Security Audit & Docs

### Procedure
1. Invoke `local-orch triage` (with user `force_ask` approval).
2. Run 4 parallel audit subagents auditing:
   - Hub<->Agent auth & constant-time token checks (zero token leaks in logs/SQLite/UI).
   - Tar-slip / symlink / zip-bomb / path-traversal defenses in `bundle_sync.rs`.
   - Failover race conditions, deadlocks, and orphan `bwrap` cleanup in `arena-agent` & `hub_agents.rs`.
   - Full lint/test/release build gate across Rust, TypeScript, and Python.
3. Update `README.md`, `ARCHITECTURE.md`, and `milestones/INDEX.md` with Phase 2 Distributed Arena architecture and setup instructions.

### Final Phase 2 Gate
- `cd arena && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`
- `cd arena/web && npm run typecheck && npm run build`
- `ruff check src tests && pytest` (all V1 + Phase 2 + core FuzzerLLM tests green)
- Release binaries `fuzzerllm-arena` and `arena-agent` build cleanly with embedded SPA.
