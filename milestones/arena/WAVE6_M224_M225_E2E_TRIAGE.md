# Wave 6 (`M224`–`M225`): Single-Binary Release Embed, Live Multi-Core `bwrap` E2E Proof & Stage 2 Triage

> Wave 6 closes **FuzzerLLM Arena V1**. `M224` proves the compiled single-binary release works end-to-end against real multi-language targets inside zero-network `bwrap`; `M225` executes Stage 2 Triage (`local-orch triage`) with 4 parallel audit subagents.

---

## `M224` — Single-Binary Embedded Release & Live Multi-Core `bwrap` E2E Proof

### Requirements
1. Build production React SPA (`cd arena/web && npm run build`) and compile release Rust binary (`cd arena && cargo build --release --bin fuzzerllm-arena`) verifying `arena/web/dist/` is embedded inside `fuzzerllm-arena` (verify serving `/` returns the compiled React `index.html` even when launched from `/tmp` with zero relative asset files!).
2. Create automated E2E integration test suite (`tests/test_arena_e2e.py`) verifying:
   - **Security Gates:**
     - `fuzzerllm-arena --manifest ...` WITHOUT `--dangerously-execute-created-code` fails with exit code `2`.
     - `fuzzerllm-arena --host 0.0.0.0 --manifest ... --dangerously-execute-created-code` auto-enables auth and rejects unauthenticated `GET /api/v1/campaign` with `401`.
   - **Live Multi-Core `bwrap` Fuzzing Proof** (using real host toolchains inside zero-network `bwrap`):
     - **Target 1 (C Ensemble):** `cjson` (or temp multi-file C parser with a planted 4-byte overflow) running **ASan + UBSan** lanes simultaneously, verifying live WebSocket `telemetry_batch` delivers `execs_per_sec > 0`, `cov_edges > 0`, real crash capture in Crash War Room, `1-click replay` returning `reliability_pct == 100.0`, `minimize` shrinking the crasher, and `FalseCrashGuard` + `SARIF` export succeeding.
     - **Target 2 (Python Atheris):** live Atheris harness verifying live coverage overlay & seed injection (`POST /api/v1/corpus/.../inject`).
     - **Target 3 (Go `go test -fuzz`):** live Go fuzz target verifying ticker parsing (`execs_per_sec > 0`) & crash capture.
   - **SQLite Replay Proof:** Stop live campaign, relaunch `fuzzerllm-arena --replay <db>` WITHOUT `--dangerously-execute-created-code`, confirm `GET /api/v1/history/campaigns/:id/replay` returns recorded snapshots & crashes while `POST /api/v1/campaign/start` returns `403`.
   - **Zero Orphan Process Proof:** Confirm zero surviving `bwrap` or target fuzz processes remain after graceful `SIGTERM`.

### Gate
- `pytest tests/test_arena_e2e.py -v` passes 100% live against `arena/target/release/fuzzerllm-arena`.

---

## `M225` — Stage 2 Triage (`local-orch triage`): 4-Subagent Parallel Audit, Fixes & Docs

### Procedure
1. Invoke `local-orch triage` (requiring explicit user `force_ask` approval) to unlock direct triage fixes.
2. Run 4 parallel audit subagents (via `run_workflow` / bundled `audit_workflow.py`) covering:
   - **Audit 1 — Rust Sandbox, Security & Concurrency:** verify zero `.unwrap()` on untrusted data, zero env leaks into `bwrap`, `--unshare-net` on every target invocation, constant-time auth check, zero orphan child processes, `git bisect` temp-worktree cleanup.
   - **Audit 2 — React/TS 60fps Performance, Theme & XSS:** verify zero `dangerouslySetInnerHTML`, zero CDN URLs, `uPlot` stays strictly off React `useState` hot path, obsidian/crimson contrast & readability, zero TS/Vite warnings.
   - **Audit 3 — Python CLI Bridge & Zero-Exec Preservation:** verify `src/fuzzer_llm/visualizer/` untouched, default `fuzzerllm fuzz` still zero-exec, machine-agnostic grep clean (zero personal paths/IPs/secrets/model names).
   - **Audit 4 — Tests, Clippy & Full Verification Gate:** fix every real finding directly and verify the full gate passes cleanly.
3. Refresh `README.md`, `ARCHITECTURE.md`, and `milestones/INDEX.md` documenting `fuzzerllm arena` and `fuzzerllm fuzz --dashboard`.

### Final V1 Gate
- `cd arena && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`
- `cd arena/web && npm run typecheck && npm run build`
- `ruff check src tests && pytest` (all existing 590+ tests + all new Arena tests green)
- `fuzzerllm doctor` green & zero unintended diff in `src/fuzzer_llm/visualizer/`.
