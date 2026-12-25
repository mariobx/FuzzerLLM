# Wave 5 (`M218`–`M223`): Red & Black 60fps React/TypeScript Command Center (`arena/web/`)

> Read `milestones/M200_M232_ARENA_PLAN.md` Section 3 (Wire Contracts + Red/Black Design Tokens) first.
> **Hard Frontend Rules:**
> 1. **High-contrast obsidian pitch-black (`#050507` / `#0b0b0f` / `#13131a`) + razor crimson (`#ff1e38` / `#dc2626`)** primary theme. Secondary data-viz colors (`#22d3ee` cyan, `#10b981` emerald, `#f59e0b` amber, `#a855f7` violet) used strictly for multi-series charts & coverage states.
> 2. **60fps Performance Law:** NEVER store 5 Hz WebSocket chart arrays in React `useState`. Buffer samples in `Float64Array` / typed ring buffers inside `wsClient.ts` and push imperatively to **`uPlot`** via `useRef` + `requestAnimationFrame`.
> 3. **100% Offline & Zero XSS:** Zero CDN fonts/scripts. Zero `dangerouslySetInnerHTML`, zero `eval`. All ANSI logs, crash traces, and source code render through React elements.
> 4. **Completely separate** from `src/fuzzer_llm/visualizer/`.

---

## `M218` — Vite + React + TS + Tailwind Scaffold, Obsidian/Crimson Theme, WS Ring Buffer & TopBar

### Files to Create
- `arena/web/package.json` (`react`, `react-dom`, `uplot`, `echarts`, `lucide-react`; devDeps: `vite`, `@vitejs/plugin-react`, `typescript`, `tailwindcss`, `@tailwindcss/vite` or `postcss`/`autoprefixer`, `@types/react`, `@types/react-dom`; scripts: `dev`, `build`, `typecheck`: `"tsc --noEmit"`)
- `arena/web/tsconfig.json` (strict mode `true`, `noUnusedLocals`, `noUnusedParameters`)
- `arena/web/vite.config.ts` (`base: './'`, dev proxy `/api` & `/ws` -> `http://127.0.0.1:8787`)
- `arena/web/index.html` (dark `#050507` body, zero external URLs)
- `arena/web/src/theme/tokens.css` (exact CSS variables from Master Plan Section 3.3 + crisp monospace tabular-nums utilities)
- `arena/web/src/types/protocol.ts` (exact TS interfaces matching `arena-core/src/protocol.rs` & REST payloads)
- `arena/web/src/lib/wsClient.ts` (exponential-backoff reconnecting WebSocket, typed ring buffers per aggregate & per worker for `ts`, `execsPerSec`, `covEdges`, `features`, `corpusCount`, `rssMb`, plus `requestAnimationFrame` subscriber callbacks)
- `arena/web/src/lib/api.ts` (typed `fetch` wrapper attaching `Authorization: Bearer <token>` from `sessionStorage`)
- `arena/web/src/components/AuthModal.tsx` (clean obsidian/crimson modal triggered on `401` or `auth_required: true`)
- `arena/web/src/components/TopBar.tsx` (Campaign title, `LIVE` pulsing crimson dot / `REPLAY` badge, elapsed / customizable duration or `∞ INFINITE` selector, live worker concurrency slider, `START / PAUSE / RESUME / KILL` buttons, SQLite campaign replay switcher)
- `arena/web/src/App.tsx` (left/top navigation rail across: `Command Center`, `Introspector & Coverage`, `Crash War Room` with live crimson badge count, `Corpus & Ensembles`, `Fleet` [Phase 2], plus collapsible bottom `Console & AI Boost` drawer)

### Gate
- `cd arena/web && npm install && npm run typecheck` passes with 0 TS errors.

---

## `M219` — Campaign Command Center (`uPlot` 60fps Streams & `ECharts` Worker Gauges)

### Files to Create
- `arena/web/src/components/UPlotChart.tsx` — imperative `uPlot` Canvas wrapper (`useRef` + `ResizeObserver` + `rAF` dirty-flag update, zero React re-renders per WebSocket tick; obsidian `#050507` canvas, subtle `#24242f` gridlines, sharp 1.5px glowing lines, crosshair tooltip).
- `arena/web/src/components/EChartBox.tsx` — responsive Canvas ECharts wrapper with shared obsidian/crimson theme registration and automatic disposal on unmount.
- `arena/web/src/views/CommandCenter.tsx`:
  - **KPI Strip (6 dense tactical cards, `tabular-nums`):** Aggregate `EXEC/S`, `TOTAL EXECS`, `COV EDGES`, `FEATURES`, `CORPUS`, `UNIQUE CRASHES` (glows crimson `#ff1e38` when `> 0`) + `STABILITY %`.
  - **Anomaly & Plateau Banner:** Renders active `AnomalyFlag` pills (`PLATEAU`, `OOM`, `TIMEOUT`, `LEAK`, `LOW STABILITY`) with a direct crimson **"⚡ AI BOOST"** button whenever a plateau is active!
  - **Primary 60fps `uPlot` Charts (2×2 grid):**
    1. `Throughput (exec/s)` — aggregate + toggleable per-lane lines (`#22d3ee` cyan / `#ff1e38` crimson / `#a855f7` violet)
    2. `Coverage Growth (cov edges & ft features)` — dual-axis emerald `#10b981` + amber `#f59e0b`
    3. `Corpus Size & Entropy` — violet `#a855f7`
    4. `Per-Worker RSS Memory (MiB)` — warning dashed threshold line at `mem_limit_mb` in crimson `#dc2626`
  - **Live Worker Fleet Table & ECharts Gauges:** Each active `bwrap` worker with language badge, engine/sanitizer pill (`ASan`/`UBSan`/`AFL++`/`Atheris`/`Go`/`Rust`/`Jazzer`), CPU % + RSS bar, `exec/s`, `cov`, status dot, and per-worker `Pause / Resume / Kill` icons.

### Gate
- `cd arena/web && npm run typecheck` passes cleanly.

---

## `M220` — Fuzz Introspector & Source Coverage Heatmap View (`IntrospectorView.tsx`)

### File to Create
- `arena/web/src/views/IntrospectorView.tsx`

### Requirements
- Target selector + manual **"Refresh Coverage"** trigger + Reachability Summary strip (`Static Reachable Functions` vs `Dynamically Hit`, `Blocker Count`, `Line Coverage %`).
- **3-Pane Tactical Layout:**
  1. **Left Pane — File Tree & Coverage Bars:** Source files sorted by lowest coverage / highest blocker density, with mini crimson/emerald progress bars.
  2. **Center Pane — Live Source-Line Heatmap:** Virtualized/scrollable monospace code viewer showing line number, hit-count badge (`0`, `12`, `48.2K`), and crisp left gutter color coding:
     - `HOT`: amber `#f59e0b` glow gutter
     - `COVERED`: emerald `#10b981` gutter
     - `COLD`: subtle muted slate `#24242f`
     - `BLOCKER`: high-contrast crimson `#ff1e38` gutter + inline crimson callout badge showing `kind` (`magic_bytes`, `checksum`, `complex_branch`) + `reason`!
  3. **Right Pane — Fuzz Introspector ECharts Panel:**
     - Ranked **Top Fuzz Blockers** list (click jumps straight to file:line in center pane + **"Send Blocker to AI Boost"** button).
     - ECharts **Reachability Gap Treemap / Bar Chart** comparing static cyclomatic complexity vs live hit rate per function/file.

### Gate
- `cd arena/web && npm run typecheck` passes cleanly.

---

## `M221` — Crash War Room View (`CrashWarRoom.tsx`)

### File to Create
- `arena/web/src/views/CrashWarRoom.tsx`

### Requirements
- **Left Pane — Deduped Crash Matrix:**
  - Filter by severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `FUNCTIONAL`), target, sanitizer, or `FalseCrashGuard` status (`VERIFIED` vs `LIKELY FP`).
  - Each row shows 16-char stack hash, error kind (`heap-buffer-overflow`, `panic`, `SEGV`), top frame, count, reproducibility reliability badge (`5/5 = 100%`), and crimson highlight if security-impacting.
- **Right Pane — Deep Forensic Inspector (for selected crash):**
  - **Action Toolbar:** `1-Click Replay (bwrap)`, `Minimize Crasher`, `Git Regression Bisect`, `Export SARIF 2.1.0`, `Download Raw Bytes`.
  - **Git Bisect Live Banner:** Streams live `BisectProgress` commits tested and locks onto the crimson culprit commit card (`SHA`, author, date, subject) when finished.
  - **Synchronized Hex / ASCII Payload Viewer:** 16-byte-per-row monospace hex dump where hovering a hex byte highlights its matching ASCII char (and vice versa), with byte-offset gutter and before/after size comparison once minimized.
  - **Stack Trace Panel:** Monospace sanitized trace highlighting top user frames in crimson/white and dimming runtime/sanitizer frames.

### Gate
- `cd arena/web && npm run typecheck` passes cleanly.

---

## `M222` — Corpus & Dictionary Workbench + Ensemble Sync View (`CorpusWorkbench.tsx`)

### File to Create
- `arena/web/src/views/CorpusWorkbench.tsx`

### Requirements
- **Seed Browser:** Paginated table of corpus seeds with filename, lane pill, size, Shannon entropy bar (`0.0–8.0`), SHA-256 prefix, and ASCII preview; clicking a seed displays its Hex/ASCII inspector.
- **Drag-and-Drop Live Seed Injector:** Drop any file or paste raw text/hex bytes (`<= 2 MiB`) to inject straight into running fuzzers via `POST /api/v1/corpus/:target/inject` with instant toast confirmation.
- **1-Click Corpus Minimization (`cmin` / `-merge=1`):** Runs minimization in `bwrap` and displays exact before/after seed count & byte reduction.
- **Live `fuzz.dict` Editor:** Monospace editor with client-side syntax hint, `Save & Apply` button (`PUT /api/v1/dict/:target`), and error display if invalid syntax.
- **Ensemble Sync Feed & ECharts Sankey/Flow Graph:** Visualizes live `CorpusSyncEvent` flows across `ASan` <-> `UBSan` <-> `AFL++` lanes so you can literally watch one sanitizer's discovery unlock another lane!

### Gate
- `cd arena/web && npm run typecheck` passes cleanly.

---

## `M223` — Live Raw Console, Plateau AI Boost Drawer & Production Build Gate

### Files to Create
- `arena/web/src/components/AnsiLine.tsx` — safe pure-TS SGR ANSI color code parser rendering `<span>` fragments (zero `dangerouslySetInnerHTML`).
- `arena/web/src/views/ConsoleBoostDrawer.tsx`:
  - **Tab 1 — Raw Worker Console:** Per-worker dropdown (`All Workers` or individual worker ID), regex search input, severity filter (`All`, `Errors/Sanitizer`, `Coverage Events`), pause-scroll toggle, clear button, capped 2,000-line virtual/ring log list rendered via `AnsiLine`.
  - **Tab 2 — Plateau AI Boost Panel:** Select target + mode (`Synthesize G2FUZZ Seeds` or `Evolve Harness`), click **"Launch AI Boost"**, watch real-time `BoostProgress` stages (`analyzing blockers -> synthesizing seeds -> verifying in bwrap -> injected`), and inspect `cov_before -> cov_after` delta!

### Gate
- `cd arena/web && npm run typecheck && npm run build` produces clean zero-error offline bundle in `arena/web/dist/` (verify `grep -rn "https\?://" arena/web/dist/index.html` returns empty — zero external CDN links, and `grep -rn "dangerouslySetInnerHTML" arena/web/src` returns empty!).
