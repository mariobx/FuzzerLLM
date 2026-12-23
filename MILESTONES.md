# AtherisLiteLLM Redesign — `MILESTONES.md`

> **READ THIS ENTIRE FILE BEFORE EDITING A SINGLE FILE.**
> This document is 100% self-contained. Everything you need (architecture, schemas, APIs, anti-cheat rules, CLI flags, subagent briefing templates, and verification commands) is written directly below. You cannot see any external repository — do not try to read paths outside `/workspace`.

---

## 1. Mission & Explicit Non-Goals

### Mission
Upgrade **AtherisLiteLLM** from its legacy ~1,100-line one-shot `argparse` script (`ai_fuzzer/`) into a **6-stage, DSPy-powered, execution-verified, self-healing Python fuzzing harness generator** (`src/atheris_llm/`) with:

1. **Stage 1 (Target Ingestion & DSPy Triage):** Deterministic AST target discovery, full import/dependency context extraction, Radon complexity metrics, test/smell filtering, and a DSPy triage/strategy router.
2. **Stage 2 (Hybrid DSPy + Pydantic Harness Spec):** Isolated single-purpose DSPy synthesis emitting a validated `AtherisHarnessSpec` Pydantic JSON object (with 1-shot schema self-correction).
3. **Stage 3 (Deterministic Harness Emitter):** Strict Python `ast` anti-cheat validation followed by deterministic emission of a clean, runnable `atheris_harness.py` + `seeds/` directory.
4. **Stage 4 (Preflight Executability Gate):** Static AST/import check + isolated subprocess Atheris dry-run (`-runs=50`) with process-group `SIGKILL` timeout separating `CLEAN`, `HARNESS_DEFECT`, and `TARGET_BUG`.
5. **Stage 5 (Cycle-Aware Self-Healing Repair Loop):** Canonical SHA-256 spec cycle detection (with anti-oscillation temperature bump), pure-Python BM25 lookup against an offline bundled `references/atheris_kb/`, anti-weakening regression guard, and DSPy AST repair (max attempts capped).
6. **Stage 6 (Bounded Fuzz Runner, Crash Triage & 4-Zone Exporter):** Bounded libFuzzer/Atheris run with stats parsing, crash replay separating `TARGET_BUG` vs `HARNESS_BUG`, deterministic quality grading (`GOLD` / `SILVER` / `BRONZE` / `REJECTED`), 4-zone output layout, `-r` in-place resume, USD/token cost controls, and a modular `O(1)`-RAM `aiohttp` web visualizer.

### Explicit Non-Goals (HARD BAN — DO NOT BUILD)
- **NO SFT / training data pipelines:** Zero SFT JSONL builders, zero DPO pair generators, zero `<think>` trace distillers, zero RLVR/GRPO reward engines, zero mutant generators, zero model training scripts.
- **NO live GitHub scraping at runtime:** Do NOT call `raw.githubusercontent.com` during fuzzing or tests. Use the bundled offline Knowledge Base at `references/atheris_kb/`.
- **NO `pip install` hacks inside generated harnesses:** Never emit `subprocess.check_call([..., "pip", "install", ...])` in any harness.
- **NO touching forbidden files:** Do NOT edit or delete `LICENSE` (`MITNC-1.0`), `.claude/`, or `.codex/`.

### Reference Snapshot: Legacy Repo (`ai_fuzzer/` — To Be Replaced in M9)
The current repository layout you are replacing is:
- `pyproject.toml` (name `AtherisLiteLLM`, version `0.2.200`, script `atherislitellm = "ai_fuzzer.cli:main"`, `requires-python = ">=3.11, <3.14"`)
- `ai_fuzzer/cli.py` (`argparse` CLI)
- `ai_fuzzer/atherislitellm/run.py` (orchestrator + `ThreadPoolExecutor` writing `analysis.csv`)
- `ai_fuzzer/atherislitellm/llm/llm_requests.py` + `prompts.yaml` (monolithic YAML prompts + raw `litellm.completion`)
- `ai_fuzzer/atherislitellm/fetch/fetch_docs.py` (live GitHub README scraper — **REMOVE**)
- `ai_fuzzer/atherislitellm/parsing/function_parser.py`, `test_probability.py`, `file_saver.py`
- `ai_fuzzer/atherislitellm/smell/smell.py` (Radon MI filter)
- `ai_fuzzer/atherislitellm/analysis/analysis.py` (pandas CSV)
- `ai_fuzzer/atherislitellm/logger/logs.py`
- Note: There are **zero** tests today. Every milestone below creates real `pytest` tests and requires `ruff` to pass.

---

## 2. Sandbox, Hardware & Multi-Agent Operating Contract (`coi` `workers` Profile)

Follow these exact runtime constraints so neither the Lead nor subagents waste turns:

### Live Model Topology (`~/.local/share/coi-hermes/workers/policy/config.yaml`)
- **Lead Orchestrator:** `ananke/qwen4-35b-a3b-ultra` via unified NYX router `http://10.109.122.1:11435/v1` (if Ananke is offline, switch via `/model gemma-4-12B-agentic-v2` on the same NYX endpoint).
- **Delegated Subagents (`delegate_task`):** `gemma-4-12B-agentic-v2` via NYX `http://10.109.122.1:11435/v1`.
- **Subagent limits (hard runtime rules):**
  - `max_concurrent_children: 2` — **NEVER** put more than **2** items inside a single `delegate_task(tasks=[...])` call.
  - `worktree_isolation: true` — **EVERY** child executes inside its own isolated git worktree.
    - **NEVER** assign two parallel children to create or edit the same file.
    - After children finish, the Lead **MUST** inspect every child's returned branch/worktree/diff (`git status`, `git diff`, `git log`), merge or cherry-pick changes cleanly onto `feat/dspy-verified-pipeline`, resolve any integration wiring, and **personally run** that milestone's full verification gate inside `/workspace`.
    - **NEVER** trust a child's claim that tests passed without running them yourself in `/workspace`.
  - `delegate_task` does **NOT** accept a `model` parameter. Children automatically use `gemma-4-12B-agentic-v2`.

### Container Rules (`SOUL.md`)
- **Workspace:** `/workspace` (persists to host). A branch guard blocks direct commits/pushes to `main` and `master`. Work **ONLY** on branch `feat/dspy-verified-pipeline`.
- **Privileges:** Unprivileged `code` user. **NO `sudo`, NO `apt`, NO Docker.** Limits: `8 CPUs`, `8 GiB RAM`, `4h` runtime cap.
- **Python Version & Venv:** `atheris>=2.3.0` requires Python `>=3.11, <3.14`. The host's `venv/` may contain host-specific paths; create a fresh container-local venv in M0 with `uv venv --python 3.12 .venv` and install via `uv pip install --python .venv/bin/python -e ".[dev]"`. (If `3.12` is not cached locally, run `uv python install 3.12` first.)
- **Network Allowlist:** Only `github.com`, `pypi.org`, `files.pythonhosted.org`, `crates.io`, `registry.npmjs.org`, NYX `:11435`, and local `websearch` (`:8889`) are reachable. No host `.env`, SSH keys, or cloud API keys exist in the container.
- **Offline Tests Rule:** Every `pytest` unit/integration test MUST pass 100% offline with mocked LLM calls. Live `atheris` execution tests run locally against tiny synthetic target modules in `tmp_path` with zero network access.

---

## 3. Anti-Dumb-Model Subagent Briefing Protocol

Delegated subagents (`gemma-4-12B-agentic-v2`) start with **zero memory of this conversation** and will hallucinate imports, skip edge cases, or cheat tests if given vague instructions.

### Mandatory Template for Every `delegate_task` Brief
Copy this exact structure into every `goal` / `context` you pass to `delegate_task`:

```text
GOAL:
<One atomic objective touching 1-3 files max.>

EXACT FILES TO CREATE / EDIT:
- <path 1>
- <path 2>

DO NOT TOUCH:
- LICENSE, .claude/, .codex/, MILESTONES.md, and any file not listed above.
- Do NOT add SFT/DPO/<think>/RLVR/training code.

EXACT INTERFACES & SCHEMAS:
<Paste exact Pydantic field names, types, function signatures, constants,
and return shapes straight from Section 4 / the target milestone.>

HARD ANTI-CHEAT RULES:
- NO `except Exception: pass` or bare `except:`.
- NO `subprocess.check_call([..., "pip", "install", ...])`.
- NO `# TODO`, `pass` placeholders, or skipped/weakened tests.
- NO inventing `FuzzedDataProvider` methods outside VALID_FDP_METHODS.
- All unit tests calling an LLM MUST mock the LLM call offline.
- Do NOT call `delegate_task` from inside a child.

LOCAL VERIFY BEFORE RETURNING:
Run in your worktree and paste exact stdout (do NOT paraphrase):
  .venv/bin/pytest -v <exact test path>
  .venv/bin/ruff check <exact paths>
```

> **Note for `worktree_isolation: true`:** If a child's fresh git worktree does not have `.venv/`, tell it to run `/workspace/.venv/bin/pytest` and `/workspace/.venv/bin/ruff` (absolute paths) with `PYTHONPATH=src:.`! That avoids wasting turns recreating virtualenvs inside every child worktree.

### Checkpoint & Resume Protocol
1. After completing a milestone **AND** passing its verification gate in `/workspace`, update `[ ] M<N>:` -> `[x] M<N>:` in `MILESTONES.md`.
2. Commit cleanly on `feat/dspy-verified-pipeline`:
   ```bash
   git add -A -- . ':!.claude' ':!.codex' ':!.venv' ':!venv'
   git commit -m "feat(m<N>): <short imperative summary>"
   ```
3. On session restart or resume, run `git status && git branch --show-current && grep -n '^\- \[' MILESTONES.md` and resume from the **first unchecked `[ ]`** milestone. Never redo a checked `[x]` milestone unless its tests fail.

---

## 4. Target System Architecture (Self-Contained Reference)

### 4.1 Directory Layout (After M10)
```text
AtherisLiteLLM/
├── pyproject.toml                        # hatchling build, Python >=3.11,<3.14, CLI: atherislitellm
├── .env.example                          # Optional cloud keys + NYX/Ananke/Ollama bases
├── MILESTONES.md                         # This plan & checkpoint ledger
├── README.md                             # Updated user guide
├── LICENSE                               # MITNC-1.0 (DO NOT TOUCH)
├── prompts/                              # Plain Markdown ONLY (no YAML frontmatter/models)
│   ├── 01_target_triage.md
│   ├── 02_harness_synthesis.md
│   ├── 03_schema_self_correction.md
│   └── 04_harness_repair.md
├── references/
│   └── atheris_kb/                       # Offline, git-tracked Atheris KB
│       ├── 01_core_rules/                # 5 concise Markdown rule guides
│       └── 02_examples/                  # 6 verified runnable golden harnesses (.py)
├── src/
│   └── atheris_llm/
│       ├── __init__.py
│       ├── system_config.py              # Providers, per-stage LLM config, dspy.LM factory
│       ├── cost_tracker.py               # Token/USD tracker + CostBudgetExceededError
│       ├── logging_config.py             # Structured console/file logger + CSV ledger
│       ├── prompt_loader.py              # Hot-reloading prompt loader + parse_llm_json
│       ├── pipeline_events.py            # O(1)-RAM event bus + 4-zone path resolver helpers
│       ├── main_pipeline_orchestrator.py # 6-stage per-target orchestrator
│       ├── kb/
│       │   ├── __init__.py
│       │   └── atheris_kb.py             # Pure-Python BM25 + phrase-match retriever
│       ├── target_ingestion/
│       │   ├── __init__.py
│       │   ├── target_discovery.py       # Repo clone, AST extraction, context builder, Radon metrics
│       │   ├── test_filter.py            # Upgraded AST test-code probability classifier
│       │   ├── smell_filter.py           # Radon Maintainability Index filter
│       │   └── dspy_target_router.py     # Stage 1b DSPy triage + strategy router
│       ├── intermediate_representation/
│       │   ├── __init__.py
│       │   ├── harness_spec.py           # AtherisHarnessSpec Pydantic IR + canonical_hash()
│       │   └── harness_ast_validator.py  # Strict AST anti-cheat + VALID_FDP_METHODS validator
│       ├── harness_synthesis/
│       │   ├── __init__.py
│       │   └── dspy_harness_synthesizer.py # Stage 2 DSPy synth + 1-shot schema correction
│       ├── code_generation/
│       │   ├── __init__.py
│       │   └── harness_emitter.py        # Stage 3 deterministic Python harness + seed emitter
│       ├── verification_engine/
│       │   ├── __init__.py
│       │   ├── preflight_gate.py         # Stage 4 AST + Atheris dry-run (-runs=50, SIGKILL cap)
│       │   ├── harness_regression_guard.py # Anti-weakening guard for Stage 5 patches
│       │   ├── dspy_harness_repair.py    # Stage 5 single-call DSPy diagnostic repair
│       │   ├── repair_loop.py            # Stage 5 cycle-aware loop + KB lookup + attempt log
│       │   ├── fuzz_runner.py            # Stage 6 bounded fuzzing + crash replay & triage
│       │   └── trajectory_exporter.py    # Quality grading (GOLD/SILVER/BRONZE/REJECTED) + index
│       ├── cli/
│       │   ├── __init__.py
│       │   ├── app.py                    # Typer root app (`fuzz`, `view`, `doctor`)
│       │   ├── fuzz_cmd.py               # Main pipeline command + `-r` resume + live viewer option
│       │   ├── view_cmd.py               # Offline web viewer command
│       │   ├── doctor_cmd.py             # Environment/Python/Atheris/KB/endpoint check
│       │   └── resume.py                 # run_manifest.json + output/.last_run helpers
│       └── visualizer/
│           ├── __init__.py
│           ├── server.py                 # O(1)-RAM aiohttp server (SSE + REST)
│           └── static/
│               ├── index.html            # Clean HTML shell (modular — NO giant monolith)
│               ├── styles.css
│               └── app.js
└── tests/
    ├── test_config_and_cost.py
    ├── test_atheris_kb.py
    ├── test_target_ingestion.py
    ├── test_target_router.py
    ├── test_ir_and_emitter.py
    ├── test_dspy_synthesizer.py
    ├── test_preflight_and_guard.py
    ├── test_repair_loop.py
    ├── test_fuzz_and_exporter.py
    ├── test_orchestrator_and_cli.py
    ├── test_visualizer.py
    ├── test_adversarial_ast_and_guard.py
    ├── test_edge_cases_and_resilience.py
    ├── test_live_atheris_e2e_matrix.py
    └── test_visualizer_and_cli_e2e.py
```

### 4.2 Exact Verified Atheris `FuzzedDataProvider` API
Verified live against `atheris` on Python `3.12.15` in this repo's environment. Put this exact `frozenset` in `src/atheris_llm/intermediate_representation/harness_ast_validator.py`:

```python
VALID_FDP_METHODS: frozenset[str] = frozenset({
    "ConsumeBool",
    "ConsumeBytes",
    "ConsumeFloat",
    "ConsumeFloatInRange",
    "ConsumeFloatList",
    "ConsumeFloatListInRange",
    "ConsumeInt",
    "ConsumeIntInRange",
    "ConsumeIntList",
    "ConsumeIntListInRange",
    "ConsumeProbability",
    "ConsumeProbabilityList",
    "ConsumeRegularFloat",
    "ConsumeRegularFloatList",
    "ConsumeString",
    "ConsumeUInt",
    "ConsumeUnicode",
    "ConsumeUnicodeNoSurrogates",
    "PickValueInList",
    "buffer",
    "remaining_bytes",
})
```
Any call or attribute access on `fdp.<name>` where `<name> not in VALID_FDP_METHODS` MUST be rejected by `harness_ast_validator.py`.

### 4.3 Why Hybrid Pydantic + DSPy + Deterministic Emitter (Stage 2 & 3)
A pure rigid JSON-DSL cannot cleanly express custom mutators, nested dict/class builders, or temp-file sandboxing without reinventing Python inside JSON. Conversely, raw unconstrained Python from small models constantly invents `fdp` methods, forgets `instrument_imports()`, adds `pip install` hacks, or swallows bugs with `except Exception: pass`.

The **Hybrid Design** gets the best of both worlds:
- **Every LLM stage is an isolated, single-purpose DSPy module** (no multi-turn chat history / context rot) backed by `dspy.LM` over LiteLLM, with a robust `parse_llm_json()` + `json_repair` fallback when local models fail strict DSPy adapters.
- **Stage 2 outputs `AtherisHarnessSpec` (Pydantic JSON):** The LLM writes ONLY structured metadata plus two small, focused code fragments (`helper_code` and `test_one_input_body`). It never writes the outer boilerplate, instrumentation block, `asyncio` loop setup, exception-swallowing trap, or `atheris.Setup()`/`atheris.Fuzz()` trailer.
- **AST Validator (`harness_ast_validator.py`)** statically enforces correctness and anti-cheat rules on `helper_code` and `test_one_input_body` BEFORE emission.
- **Stage 3 Emitter (`harness_emitter.py`)** deterministically wraps validated specs into a complete, formatted, syntax-checked runnable `atheris_harness.py` and writes seed files to `harness/seeds/`.

### 4.4 Exact Pydantic Schemas

#### `TargetCandidate` (`src/atheris_llm/target_ingestion/target_discovery.py`)
```python
class TargetCandidate(BaseModel):
    target_id: str                 # Stable unique ID, e.g. "pkg.mod:ClassName.method" or "pkg.mod:func"
    slug: str                      # Filesystem-safe lowercase folder name (unique per run)
    entity_type: Literal["function", "async_function", "method", "class"]
    name: str                      # Callable/class name
    class_name: Optional[str] = None
    file_path: str                 # Absolute path to source .py file
    module_import: str             # Dotted module path relative to src_root (e.g. "pkg.parser")
    source_root: str               # Import root directory to place on sys.path / PYTHONPATH
    signature: str                 # Exact def line(s) + type annotations
    code: str                      # Full source segment of target function/method/class
    context_code: str              # Module imports + constants + helper deps + target (bounded chars)
    loc: int = 0
    lloc: int = 0
    sloc: int = 0
    cyclomatic_complexity: float = 0.0
    complexity_rank: str = "A"
    maintainability_index: float = 100.0
    test_probability: float = 0.0
    is_test_code: bool = False
    is_smelly: bool = False
```

#### `TargetTriageDecision` (`src/atheris_llm/target_ingestion/dspy_target_router.py`)
```python
FuzzStrategy = Literal[
    "stateless_function",
    "stateful_class",
    "file_io_sandbox",
    "async_coroutine",
    "mock_isolated",
    "custom_mutator",
]

class TargetTriageDecision(BaseModel):
    is_fuzzable: bool
    ineligibility_reason: Optional[str] = None
    recommended_strategy: FuzzStrategy = "stateless_function"
    risk_score: int = Field(default=5, ge=1, le=10)
    needs_mocking: bool = False
    needs_temp_files: bool = False
    is_async: bool = False
    rationale: str = ""
```

#### `AtherisHarnessSpec` (`src/atheris_llm/intermediate_representation/harness_spec.py`)
```python
class SeedInputSpec(BaseModel):
    name: str                      # Short filename stem, e.g. "seed_valid_json"
    content_utf8: Optional[str] = None
    content_hex: Optional[str] = None

class AtherisHarnessSpec(BaseModel):
    target_id: str
    is_fuzzable: bool = True
    ineligibility_reason: Optional[str] = None
    strategy: FuzzStrategy = "stateless_function"
    target_import_module: str      # e.g. "pkg.parser"
    target_callable: str           # e.g. "parse_record" or "MyParser.parse"
    class_name: Optional[str] = None
    extra_imports: List[str] = Field(default_factory=list)   # Plain stdlib/target import lines ONLY
    mock_targets: List[str] = Field(default_factory=list)    # Dotted patch targets (NOT target_callable!)
    expected_exceptions: List[str] = Field(default_factory=list) # Narrow exception names ONLY
    helper_code: str = ""          # Optional helper functions (e.g. CustomMutator or dict builder)
    test_one_input_body: str = ""  # Body statements inside `def TestOneInput(data: bytes):`
    invariants: List[str] = Field(default_factory=list)      # Short human descriptions of asserted properties
    seed_inputs: List[SeedInputSpec] = Field(default_factory=list)
    dict_tokens: List[str] = Field(default_factory=list)     # Optional libFuzzer dictionary tokens
    max_len: int = Field(default=4096, ge=16, le=1048576)
```
**Forbidden in `expected_exceptions`:** `"Exception"`, `"BaseException"`, `"AssertionError"`, `"MemoryError"`, `"RecursionError"`, `"SystemExit"`, `"KeyboardInterrupt"`, `"OSError"` (unless specifically justified — forbid bare `"Exception"` / `"BaseException"` / `"AssertionError"` / `"MemoryError"` / `"RecursionError"` / `"SystemExit"` / `"KeyboardInterrupt"` unconditionally).
**Canonical Hash:** `spec.canonical_hash()` returns SHA-256 of JSON with `sort_keys=True` after stripping prose-only fields (`ineligibility_reason`, `invariants`) so comment/prose rewrites never hide a repair cycle `A -> B -> A`.

### 4.5 4-Zone Per-Target Output Layout
Every run writes to `output/run_YYYY-MM-DD_HH-MM-SS/`:
```text
output/
├── .last_run                              # Saved CLI tokens for `atherislitellm fuzz -r`
└── run_YYYY-MM-DD_HH-MM-SS/
    ├── metadata_index.json                # Master index: runs[] (accepted) + filtered_targets[]
    ├── run_manifest.json                  # Target queue + CLI config for in-place `-r` resume
    ├── pipeline_runs.csv                  # Deduplicated per-target metrics ledger
    └── <target_slug>/                     # Created ONLY for targets passing Stage 1 filtering
        ├── harness/
        │   ├── atheris_harness.py         # Emitted runnable Atheris harness
        │   ├── seeds/                     # Optional seed corpus files
        │   └── fuzz.dict                  # Optional libFuzzer dictionary
        ├── crashes/
        │   ├── crash-* / timeout-*        # Any real crash artifacts from Atheris
        │   └── triage_report.json         # Replay classification (TARGET_BUG vs HARNESS_BUG)
        ├── context/
        │   ├── target_context.py          # Extracted source + imports + helper context
        │   └── triage_decision.json       # Stage 1b triage JSON checkpoint
        └── metadata/
            ├── initial_spec.json          # Stage 2 initial AtherisHarnessSpec checkpoint
            ├── events.jsonl               # Compact event stream for O(1)-RAM visualizer hydration
            ├── run.log                    # Per-target log file
            └── <target_slug>_trajectory.json # Full specs, repair attempts, fuzz stats, quality tier
```
Targets rejected at Stage 1a (test/smell filter) or Stage 1b (not fuzzable) use **deferred directory creation**: record them in `metadata_index.json["filtered_targets"]` and `pipeline_runs.csv` without creating empty folders.

### 4.6 Deterministic Quality Tiers (`trajectory_exporter.py`)
| Tier | Exact Rule |
| :--- | :--- |
| `GOLD` | Preflight passed AND bounded fuzz completed (or stopped on a verified `TARGET_BUG`), `cov_edges > 0`, `fdp_calls_count >= 1`, `len(invariants) >= 1` (or verified `TARGET_BUG` reproduced), `anti_cheat_violations == []`. |
| `SILVER` | Preflight passed AND bounded fuzz executed `runs > 0` with `cov_edges > 0`, `fdp_calls_count >= 1`, `anti_cheat_violations == []`, but missing `invariants` (or exited with non-fatal warning). |
| `BRONZE` | Static AST/import passed or preflight ran, but `cov_edges == 0` or bounded fuzz timed out with zero crash/coverage progress. |
| `REJECTED` | Exhausted `max_repairs` without passing preflight, OR tripped anti-cheat guard, OR failed `TARGET_BUG` vs `HARNESS_BUG` triage as `HARNESS_BUG`. |

### 4.7 Provider Routing (`system_config.py`)
Support these exact model prefixes via LiteLLM / `dspy.LM`:
- `nyx/<model>` -> `openai/<model>`, `api_base=NYX_API_BASE` (default `http://10.109.122.1:11435/v1`), `api_key=NYX_API_KEY` (default `local-ai-dash`)
- `ananke/<model>` -> `openai/ananke/<model>` routed through `NYX_API_BASE` (`http://10.109.122.1:11435/v1`) so tracing stays centralized on NYX (with optional `ANANKE_API_BASE` direct override only if explicitly configured via `--direct-ananke` or env)
- `ollama/<model>` -> `ollama_chat/<model>`, `api_base=OLLAMA_API_BASE` (default `http://localhost:11434`)
- `nous/<model>` -> strips `nous/`, sends `openai/<model>` to `NOUS_API_BASE` (`https://inference-api.nousresearch.com/v1`) with `NOUS_API_KEY`
- `openai/<model>`, `anthropic/<model>`, `gemini/<model>` -> standard LiteLLM keys (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`)
- Fallback model env var: `ATHERIS_LLM_MODEL` (optional).
- **Local endpoints (`nyx/`, `ananke/`, `ollama/`)**: omit `response_format={"type": "json_object"}` if unsupported; rely on prompt schema + `parse_llm_json()`.
- **Per-stage CLI overrides:** `router`, `synthesize`, `repair` (`--model` / `-m` global fallback; `--router-model`, `--synth-model`, `--repair-model`; matching `*-max-tokens` and `*-timeout`).

### 4.8 Error Classification & Repair Rules
Stage 4 preflight (`preflight_gate.py`) and Stage 6 crash triage (`fuzz_runner.py`) classify subprocess failures into:
- `CLEAN`: Exit 0 with `runs >= target_runs` and no crash artifact.
- `TARGET_BUG`: Crash/exception traceback whose **innermost non-harness frame is inside the target's `file_path` (under `source_root`)** and is NOT `TypeError`/`SyntaxError`/`ImportError`/`ModuleNotFoundError`/`AttributeError` raised directly inside `atheris_harness.py`!
- `HARNESS_DEFECT`: Any failure in:
  - AST validator rejection (`HARNESS_ANTI_CHEAT`)
  - `SyntaxError` / `IndentationError` / `ImportError` / `ModuleNotFoundError` / `NameError` in `atheris_harness.py`
  - `AttributeError` on `FuzzedDataProvider`
  - `TypeError` calling target callable from `TestOneInput` (wrong arg count/types)
  - `atheris.Setup` / `custom_mutator` signature failure
  - Harness-originating `ValueError` in `fdp.ConsumeIntInRange(lo, hi)` where `lo > hi`
  - Timeout on `-runs=50` preflight (`HARNESS_HANG`)

Only `HARNESS_DEFECT` enters Stage 5 repair! A real `TARGET_BUG` is **immediately preserved as a finding** and never "repaired away" by weakening assertions or suppressing exceptions.

---

## 5. Milestones (`M0` through `M11`)

Work strictly in order. Do NOT skip ahead. Check off `[x]` and commit after each milestone passes in `/workspace`.

---

### [x] M0: Sandbox Bootstrap & Environment Setup
**Mode:** Lead Only (no subagents).

**Tasks:**
1. Verify git state and create feature branch (branch guard blocks `main`):
   ```bash
   git status
   git checkout -b feat/dspy-verified-pipeline
   ```
2. Update `.gitignore` so local artifacts never enter git: add `.venv/`, `venv/`, `output/`, `logs/`, `.pytest_cache/`, `.ruff_cache/`, `*.egg-info/`, `.claude/`, `.codex/`, `crash-*`, `timeout-*`, `oom-*`.
3. Create fresh container-local Python 3.12 virtualenv using `uv`:
   ```bash
   uv venv --python 3.12 .venv
   uv pip install --python .venv/bin/python pytest pytest-cov ruff "atheris>=2.3.0"
   ```
   *(If `3.12` is unavailable locally, run `uv python install 3.12` first.)*
4. Verify live `atheris.FuzzedDataProvider` methods in `.venv/bin/python` match `VALID_FDP_METHODS` in Section 4.2. (If any method differs on the installed wheel, update Section 4.2 AND record the exact delta in your commit message.)

**Gate:**
```bash
git branch --show-current | grep -q '^feat/dspy-verified-pipeline$'
.venv/bin/python -c "import atheris, sys; print(sys.version); assert sys.version_info < (3, 14)"
.venv/bin/pytest --version && .venv/bin/ruff --version
```
**Commit:** `chore(m0): bootstrap branch, py3.12 .venv, and gitignore`

---

### [ ] M1: Core Package Skeleton, Config, Prompts, Logging & Cost Tracker
**Mode:** Subagent A + Subagent B in parallel (disjoint files), then Lead integrates & verifies.

**Tasks:**
- **Lead First:** Create `pyproject.toml` (`hatchling` backend, `name = "atherislitellm"`, `version = "0.3.0"`, `requires-python = ">=3.11, <3.14"`, dependencies: `litellm>=1.65.0`, `dspy>=3.0.0`, `pydantic>=2.10.0`, `pydantic-settings>=2.6.0`, `python-dotenv>=1.0.0`, `json-repair>=0.30.0`, `typer>=0.15.0`, `aiohttp>=3.10.0`, `radon>=5.0.0`, `GitPython>=3.1.46`, `pyyaml>=6.0`; optional `dev`: `pytest>=8.0.0`, `pytest-cov>=6.0.0`, `ruff>=0.8.0`; script `atherislitellm = "atheris_llm.cli.app:main"`; wheel `packages = ["src/atheris_llm"]` and `force-include` for `prompts` -> `atheris_llm/_bundled_data/prompts` and `references/atheris_kb` -> `atheris_llm/_bundled_data/atheris_kb`; `[tool.pytest.ini_options] pythonpath = ["src"], testpaths = ["tests"], addopts = "-v"`; `[tool.ruff] line-length = 120, src = ["src", "tests"]`), create `.env.example`, create empty `src/atheris_llm/__init__.py` and `src/atheris_llm/cli/__init__.py` + minimal placeholder `src/atheris_llm/cli/app.py` (just enough so editable install works), and run `uv pip install --python .venv/bin/python -e ".[dev]"`.
- **Subagent A:**
  - `src/atheris_llm/system_config.py`:
    - `STAGE_DEFAULT_TIMEOUTS` (`router`: 300, `synthesize`: 600, `repair`: 600)
    - `STAGE_DEFAULT_TEMPERATURES` (`router`: 0.0, `synthesize`: 0.1, `repair`: 0.1)
    - `StageLLMConfig(BaseModel)` (`stage`, `model`, `api_base`, `api_key`, `max_tokens`, `timeout`, `temperature`, `is_local`)
    - `SystemEnvironmentConfig(BaseSettings)` with `resolve_runtime_paths()` (works in source checkout AND wheel `_bundled_data`), `resolve_stage_llm_config(stage, model=..., global_model=..., max_tokens=..., timeout=...)`, `get_llm_kwargs(cfg)`, and `build_dspy_lm(cfg)` (returns `dspy.LM` configured with model/api_base/api_key/temperature/max_tokens/timeout).
    - Routing rules exactly per Section 4.7 (`nyx/`, `ananke/`, `ollama/`, `nous/`, `openai/`, `anthropic/`, `gemini/`).
    - Export `SYSTEM_CONFIG`.
  - `src/atheris_llm/cost_tracker.py`:
    - `CostBudgetExceededError(RuntimeError)`
    - `PipelineCostTracker`: `reset_target(target_id)`, `record_llm_call(response, role, model_name, stage)`, `check_budget()`, `set_limits(max_target_cost_usd=..., max_batch_cost_usd=...)`, `get_target_summary()`, `get_batch_summary()`, thread-safe with `threading.Lock`. Gracefully records `$0.0` (while still tracking tokens!) for local models (`nyx/`, `ananke/`, `ollama/`) or when `litellm.completion_cost` fails.
    - Export `GLOBAL_COST_TRACKER`.
- **Subagent B (disjoint files):**
  - `src/atheris_llm/prompt_loader.py`:
    - `load_prompt(filename)` (reads `prompts/<filename>` fresh on every call — hot reload, no caching — with `_FALLBACK_PROMPTS` dict if missing).
    - `build_schema_system_prompt(filename, model_cls)` (appends Pydantic `model_json_schema()` + instruction to return a populated JSON instance, NOT the schema).
    - `parse_llm_json(raw_text)` (strips `<think>...</think>` leading/inline blocks, strips markdown fences, tries `json.JSONDecoder().raw_decode` from first `{` to handle trailing prose cleanly, falls back to `json_repair.loads`, catches `RecursionError`, unwraps single-element list if it contains a dict).
  - Plain-Markdown prompt files (NO YAML frontmatter, NO model names inside):
    - `prompts/01_target_triage.md`
    - `prompts/02_harness_synthesis.md` (explicitly lists all 21 `VALID_FDP_METHODS`, forbids `pip install`, forbids `except Exception: pass`, emphasizes property assertions/invariants)
    - `prompts/03_schema_self_correction.md` (contains `{validation_error}` placeholder)
    - `prompts/04_harness_repair.md` (instructs minimal surgical fix preserving target call, `fdp` usage, and invariants; never suppress real target bugs)
  - `src/atheris_llm/logging_config.py`:
    - `configure_pipeline_logging(level=logging.INFO, run_log_file=None)`
    - `get_pipeline_logger(name)`
    - `log_structured_event(logger, level, event, **fields)`
    - `RunMetricsCSVLogger(csv_path)` (thread-safe, deduplicates/updates rows by `target_id`).
- **Lead:** Write `tests/test_config_and_cost.py` testing:
  - Provider routing for `nyx/`, `ananke/`, `ollama/`, `nous/`, `openai/` (asserting `ananke/` goes through `NYX_API_BASE` by default)
  - `resolve_stage_llm_config` precedence (per-stage > global > `ATHERIS_LLM_MODEL` > raises `ValueError`)
  - `build_dspy_lm` constructs a `dspy.LM` without making network calls
  - `parse_llm_json` handles `<think>`, markdown fences, trailing prose, malformed JSON, and `RecursionError` guard
  - `PipelineCostTracker` enforces `max_target_cost_usd` & `max_batch_cost_usd` circuit breakers and logs local `$0` token counts
  - `RunMetricsCSVLogger` deduplicates rows cleanly on update.

**Dumb-Model Traps to Avoid:**
- Do NOT put `model:` or `temperature:` inside `prompts/*.md`.
- Do NOT use `litellm.completion_cost` without catching exceptions (local models like `gemma-4-12B-agentic-v2` raise `NotFoundError`).
- Do NOT import `dspy` inside `test_config_and_cost.py` in a way that triggers network calls.

**Gate:**
```bash
.venv/bin/pytest -v tests/test_config_and_cost.py
.venv/bin/ruff check src tests
```
**Commit:** `feat(m1): core src/atheris_llm skeleton, config, prompts, logging, cost tracker`

---

### [ ] M2: Offline Atheris Knowledge Base & Pure-Python BM25 Retriever
**Mode:** Subagent A + Subagent B in parallel, then Lead verifies all 6 golden example harnesses compile & dry-run cleanly with real `atheris`.

**Tasks:**
- **Subagent A:** Create `references/atheris_kb/01_core_rules/` with 5 concise, accurate Markdown files (zero fluff, high signal for small repair models):
  1. `01_fdp_api_reference.md` — Exact 21 `VALID_FDP_METHODS` with signatures and common pitfalls (`ConsumeIntInRange(lo, hi)` requires `lo <= hi`; use `ConsumeUnicodeNoSurrogates` for UTF-8 safety; always bound collection/string lengths).
  2. `02_instrumentation_and_imports.md` — `with atheris.instrument_imports():` MUST wrap target import; `PYTHONHASHSEED=0`; `atheris.Setup(sys.argv, TestOneInput, enable_python_coverage=True)` + `atheris.Fuzz()`; `instrument_all()` pitfall.
  3. `03_exception_handling_and_invariants.md` — Narrow expected exceptions (`ValueError`, `KeyError`) vs real bugs (`AssertionError`, `RuntimeError`, `MemoryError`, `RecursionError`, `ZeroDivisionError`); never `except Exception: pass`; round-trip / idempotence / postcondition invariants.
  4. `04_stateful_async_file_mock_patterns.md` — Persistent `asyncio.new_event_loop()` (never `asyncio.run()` per input), `tempfile.TemporaryDirectory()` with cleanup, `unittest.mock.patch` for external I/O (never mock target), bounded `while fdp.remaining_bytes() > 0` loops for stateful classes.
  5. `05_common_errors_catalog.md` — Exact diagnostic -> fix table mapping common Atheris/libFuzzer/Python errors (`AttributeError: 'FuzzedDataProvider'`, `TypeError: missing required positional argument`, `ModuleNotFoundError`, `ValueError: empty range`, `custom_mutator` signature `(data, max_size, seed) -> bytes`, libFuzzer timeout/OOM flags).
- **Subagent B (disjoint files):**
  - Create `references/atheris_kb/02_examples/` with 6 self-contained, runnable golden `.py` harnesses (each using a tiny inline target function/class so they run standalone with `atheris -runs=20`!):
    1. `01_stateless_parser.py`
    2. `02_stateful_class.py`
    3. `03_file_io_sandbox.py`
    4. `04_async_coroutine.py`
    5. `05_mock_isolated.py`
    6. `06_custom_mutator.py`
  - Implement `src/atheris_llm/kb/__init__.py` and `src/atheris_llm/kb/atheris_kb.py`:
    - `KBDocument(BaseModel)`: `doc_id`, `title`, `category`, `path`, `content`
    - `KBSearchResult(BaseModel)`: `doc`, `score`, `matched_terms`
    - `AtherisKnowledgeBase`: loads all `.md` and `.py` files under `references/atheris_kb/`, pure-Python BM25 tokenization (preserving snake_case, CamelCase, dotted identifiers like `atheris.Setup`, `ConsumeUnicodeNoSurrogates`, `custom_mutator`), exact error-phrase boost, `search(query, top_k=4, category=None) -> List[KBSearchResult]`, `format_context(results, max_chars=8000) -> str`.
    - Zero external vector DB, zero Ollama embeddings, zero network calls.
- **Lead:** Write `tests/test_atheris_kb.py` testing:
  - All 5 rule docs and 6 example files load cleanly
  - Queries for `"ConsumeUnicodeNoSurrogates"`, `"asyncio.new_event_loop"`, `"custom_mutator"`, `"except Exception"`, `"instrument_imports"` return the expected top doc/example
  - All 6 golden `.py` examples pass `py_compile` AND execute cleanly via `.venv/bin/python <example> -runs=20` (with 15s timeout).

**Gate:**
```bash
.venv/bin/pytest -v tests/test_atheris_kb.py
.venv/bin/ruff check src tests references/atheris_kb/02_examples
```
**Commit:** `feat(m2): offline atheris KB rules, 6 verified examples, BM25 retriever`

---

### [ ] M3: Stage 1a Target Discovery, Context Extraction, Test & Smell Filters
**Mode:** Subagent A + Subagent B in parallel, then Lead integrates & writes tests.

**Tasks:**
- **Subagent A:** Create `src/atheris_llm/target_ingestion/__init__.py`, `test_filter.py`, and `smell_filter.py`:
  - `test_filter.py`: Clean upgraded version of legacy `test_probability.py` providing `TestCodeClassifier(ast.NodeVisitor)`, `compute_test_probability(node_or_source) -> float` (in `[0.0, 1.0]`), and `is_test_code(node_or_source, threshold=0.8) -> bool` (threshold `< 0` or `> 1` disables filter). Check file path patterns too (`test_*.py`, `*_test.py`, `/tests/`).
  - `smell_filter.py`: `compute_maintainability_index(python_code) -> Optional[float]` and `is_smelly(python_code, threshold=65.0) -> bool` using `radon.metrics.mi_visit`. Never crash on syntax errors (return `False` / `None`).
- **Subagent B (disjoint files):** Create `src/atheris_llm/target_ingestion/target_discovery.py`:
  - `TargetCandidate` Pydantic model (exact schema from Section 4.4).
  - `resolve_source_repo(src_dir=None, url=None) -> Path` (clones git URL into `src_dir/<repo>` or `./workspace_targets/<repo>` if provided; never uses `~/Downloads` hardcoding).
  - `infer_source_root_and_module(py_file: Path, repo_root: Path) -> tuple[str, str]` (handles both `src/` layout and flat package layout cleanly).
  - `build_context_code(tree: ast.Module, source_code: str, target_node: ast.AST, max_chars: int = 12000) -> str` (includes module imports, module-level constants/dataclasses referenced by target, helper functions called inside target if defined in same file, and the target itself — bounded cleanly by `max_chars`).
  - `discover_targets(src_dir: Path, *, max_targets: Optional[int] = None, test_threshold: float = 1.1, smell_only: bool = False, smell_threshold: float = 65.0, include_private: bool = False, exclude_dirs: Optional[Set[str]] = None) -> tuple[List[TargetCandidate], List[dict]]`:
    - Walks `.py` files skipping `.venv`, `venv`, `.git`, `__pycache__`, `build`, `dist`, `node_modules`, and `tests`/`test`/`docs` (when `test_threshold <= 1.0`).
    - Extracts top-level functions, async functions, and class methods (skipping `__repr__`/`__str__` unless requested; skipping `_private` unless `include_private=True`).
    - Computes unique deterministic `target_id` and filesystem-safe unique `slug` (note: legacy bug overwrote duplicate function names across files — fix that by keying on `module_import:qualname`!).
    - Computes Radon LOC/LLOC/SLOC/CC/rank/MI safely.
    - Returns `(eligible_candidates, filtered_records)` where `filtered_records` records `{"target_id", "file_path", "reason", "stage": "1a"}`.
- **Lead:** Write `tests/test_target_ingestion.py` using `tmp_path` synthetic Python package fixtures (duplicate function names in 2 different modules, `src/` layout, async function, stateful class, test file, complex function with Radon CC > 1).

**Dumb-Model Traps to Avoid:**
- Legacy bug: `func_name_contents[func_name] = ...` silently overwrote functions with the same name across files! MUST key by `module_import:qualname`.
- Handle `SyntaxError` and `UnicodeDecodeError` per file gracefully without aborting discovery.

**Gate:**
```bash
.venv/bin/pytest -v tests/test_target_ingestion.py
.venv/bin/ruff check src tests
```
**Commit:** `feat(m3): Stage 1a target discovery, full context extraction, test/smell filters`

---

### [ ] M4: Stage 1b DSPy Target Triage & Strategy Router
**Mode:** Single Subagent (1 module + 1 test) OR Lead + Subagent A.

**Tasks:**
- **Subagent A:** Implement `src/atheris_llm/target_ingestion/dspy_target_router.py`:
  - `TargetTriageDecision` Pydantic model (exact schema from Section 4.4).
  - `TargetTriageSignature(dspy.Signature)`: inputs (`target_id`, `signature`, `context_code`, `metrics_summary`, `instructions`); outputs (`triage_json`).
  - `heuristic_triage(candidate: TargetCandidate) -> TargetTriageDecision`: deterministic fallback (detects `async_function` -> `async_coroutine`, class with multiple mutating methods -> `stateful_class`, `open(`/`Path(`/`tempfile` -> `file_io_sandbox`, `requests`/`socket`/`subprocess`/`urllib`/`sqlite3` -> `mock_isolated`, `json.loads`/`yaml`/`zlib`/`struct.unpack`/`pickle` -> `custom_mutator`, trivial 1-line getter/setter -> `is_fuzzable=False`).
  - `triage_target(candidate: TargetCandidate, llm_cfg: StageLLMConfig, *, cost_tracker=None, use_llm: bool = True, lm_override=None) -> TargetTriageDecision`:
    - When `use_llm=False`, returns `heuristic_triage(candidate)`.
    - Loads `prompts/01_target_triage.md` live via `prompt_loader.load_prompt`.
    - Runs isolated `dspy.Predict(TargetTriageSignature)` with `dspy.context(lm=lm)` (never mutates global `dspy.settings` unsafely in threads!).
    - Parses with `parse_llm_json()` and validates with `TargetTriageDecision.model_validate(...)`.
    - On LLM/adapter failure (except `CostBudgetExceededError`, which MUST re-raise!), logs warning and falls back cleanly to `heuristic_triage(candidate)`.
    - Records token usage via `cost_tracker` when response usage is available.
- **Lead:** Write `tests/test_target_router.py` testing:
  - All 6 strategy classifications via `heuristic_triage`
  - Mocked DSPy prediction returning valid JSON (including wrapped in `<think>` + fences)
  - Invalid JSON triggers clean heuristic fallback
  - `CostBudgetExceededError` propagates immediately (never swallowed!).

**Gate:**
```bash
.venv/bin/pytest -v tests/test_target_router.py
.venv/bin/ruff check src tests
```
**Commit:** `feat(m4): Stage 1b DSPy target triage and strategy router`

---

### [ ] M5: Stage 2 & 3 Hybrid `AtherisHarnessSpec` IR, AST Validator, Emitter & DSPy Synthesizer
**Mode:** Subagent A + Subagent B in parallel (disjoint files), then Lead writes synthesizer wiring + tests.

**Tasks:**
- **Subagent A:** Create `src/atheris_llm/intermediate_representation/__init__.py`, `harness_spec.py`, and `harness_ast_validator.py`:
  - `harness_spec.py`: `SeedInputSpec`, `FuzzStrategy`, `AtherisHarnessSpec` (exact schema from Section 4.4), plus `canonical_hash() -> str` and `FORBIDDEN_EXCEPTIONS` constant.
  - `harness_ast_validator.py`:
    - `VALID_FDP_METHODS` (exact 21-member `frozenset` from Section 4.2).
    - `ValidationIssue(BaseModel)`: `code`, `message`, `line`.
    - `ASTValidationResult(BaseModel)`: `is_valid`, `issues`, `fdp_calls`, `calls_target`, `has_assertions`.
    - `validate_harness_spec(spec: AtherisHarnessSpec) -> ASTValidationResult` checking BOTH `helper_code` and `test_one_input_body` (wrapped inside dummy `def TestOneInput(data: bytes):` for parsing):
      1. Valid Python syntax (`ast.parse`).
      2. No `pip` / `subprocess` / `os.system` / `exec` / `eval` / `time.sleep` calls.
      3. No bare `except:` and no `except Exception:` (or `BaseException`) handler whose body only contains `pass` / `return` / `...` (swallowing bugs).
      4. `expected_exceptions` contains no item from `FORBIDDEN_EXCEPTIONS` (`Exception`, `BaseException`, `AssertionError`, `MemoryError`, `RecursionError`, `SystemExit`, `KeyboardInterrupt`).
      5. No `except` handler catching `AssertionError`, `MemoryError`, `RecursionError`, `SystemExit`, or `KeyboardInterrupt`.
      6. Every attribute access `fdp.<attr>` (and `data_provider.<attr>`) is in `VALID_FDP_METHODS`.
      7. No `sys.maxsize` usage for unbounded lengths/allocations.
      8. Target callable (final attribute or bare function name) appears as an `ast.Call` or is invoked inside `test_one_input_body` / `helper_code`.
      9. No `unittest.mock.patch` targeting `spec.target_import_module + "." + spec.target_callable`.
      10. `extra_imports` lines each parse as valid `ast.Import` or `ast.ImportFrom` only (no arbitrary code injection).
      11. If `strategy == "custom_mutator"`, `helper_code` defines `CustomMutator` taking 3 args.
- **Subagent B (disjoint files):** Create `src/atheris_llm/code_generation/__init__.py` and `harness_emitter.py`:
  - `emit_harness_source(spec: AtherisHarnessSpec, candidate: TargetCandidate) -> str`:
    - Runs `validate_harness_spec(spec)` first; raises `HarnessEmissionError` with formatted issues if invalid.
    - Deterministically emits clean, runnable Python:
      - Header docstring with `target_id`, `strategy`, `invariants`, and recommended libFuzzer flags (`-max_len=...`, `-timeout=10`, `-artifact_prefix=...`).
      - `import os; os.environ.setdefault("PYTHONHASHSEED", "0")`, `import sys`, `import atheris`, plus `extra_imports`.
      - Optional `asyncio` + persistent `_LOOP = asyncio.new_event_loop()` for `async_coroutine`.
      - `with atheris.instrument_imports():` wrapping `from <target_import_module> import <root_symbol>`.
      - `helper_code` (if present).
      - `def TestOneInput(data: bytes) -> None:` wrapping `test_one_input_body` in `try: ... except (<expected_exceptions>): return` (if `expected_exceptions` is non-empty), ensuring `AssertionError`/unexpected errors propagate.
      - `if __name__ == "__main__":` calling `atheris.Setup(sys.argv, TestOneInput, enable_python_coverage=True)` (plus `custom_mutator=CustomMutator` and `atheris.MutateAndTestOneInput` when `strategy == "custom_mutator"`), followed by `atheris.Fuzz()`.
    - Verifies emitted full source passes `ast.parse(...)` before returning.
  - `write_harness_bundle(spec: AtherisHarnessSpec, candidate: TargetCandidate, harness_dir: Path) -> dict[str, Path]`: writes `harness/atheris_harness.py`, `harness/seeds/*`, and optional `harness/fuzz.dict` (UTF-8 or hex decoded cleanly).
- **Lead:** Implement `src/atheris_llm/harness_synthesis/__init__.py` and `dspy_harness_synthesizer.py`:
  - `HarnessSynthesisSignature(dspy.Signature)` and `SchemaCorrectionSignature(dspy.Signature)`.
  - `synthesize_harness_spec(candidate, triage, llm_cfg, kb_context="", *, cost_tracker=None, lm_override=None) -> tuple[AtherisHarnessSpec, Optional[str]]`:
    - Loads `prompts/02_harness_synthesis.md` live.
    - Runs isolated `dspy.Predict` inside `dspy.context(lm=lm)`.
    - Parses JSON -> validates `AtherisHarnessSpec` -> runs `validate_harness_spec(spec)`.
    - On Pydantic `ValidationError` OR `ASTValidationResult.is_valid == False`, runs **1-shot schema self-correction** using `prompts/03_schema_self_correction.md` with `{validation_error}` filled.
    - Re-raises `CostBudgetExceededError`.
  - Write `tests/test_ir_and_emitter.py` and `tests/test_dspy_synthesizer.py` covering every single one of the 11 AST anti-cheat rules, all 6 strategies' emitted syntax, seed file writing, and 1-shot self-correction retry (mocked LLM).

**Dumb-Model Traps to Avoid:**
- `emit_harness_source` MUST indent `test_one_input_body` cleanly (use `textwrap.dedent` before re-indenting).
- When `strategy == "custom_mutator"`, pass `atheris.MutateAndTestOneInput` carefully OR wrap `CustomMutator` with `atheris.Setup(..., TestOneInput, custom_mutator=CustomMutator, enable_python_coverage=True)` — verify against real `atheris` installed in `.venv`! (In Atheris 2.3+, `atheris.Setup(sys.argv, TestOneInput, custom_mutator=CustomMutator, enable_python_coverage=True)` works directly with `TestOneInput`.)

**Gate:**
```bash
.venv/bin/pytest -v tests/test_ir_and_emitter.py tests/test_dspy_synthesizer.py
.venv/bin/ruff check src tests
```
**Commit:** `feat(m5): hybrid AtherisHarnessSpec IR, AST anti-cheat validator, emitter, DSPy synthesizer`

---

### [ ] M6: Stage 4 Preflight Executability Gate & Anti-Weakening Regression Guard
**Mode:** Subagent A + Subagent B in parallel, then Lead runs real live `atheris` tests.

**Tasks:**
- **Subagent A:** Implement `src/atheris_llm/verification_engine/__init__.py` and `preflight_gate.py`:
  - `PreflightResult(BaseModel)`: `passed: bool`, `classification: Literal["CLEAN", "TARGET_BUG", "HARNESS_DEFECT"]`, `exit_code: int`, `runs_completed: int`, `cov_edges: int`, `error_category: str`, `diagnostic: str`, `raw_stderr: str`, `crash_file: Optional[str]`, `duration_seconds: float`.
  - `parse_libfuzzer_stats(stderr_text: str) -> dict`: parses `cov:`, `ft:`, `corp:`, `exec/s:`, and total `runs` (`#N\tDONE` / `#N\tINITED` / `#N\tNEW`).
  - `classify_traceback(stderr_text: str, harness_path: Path, source_root: Path, target_file: Path) -> tuple[str, str]`: implements exact rules from Section 4.8 (`TARGET_BUG` vs `HARNESS_DEFECT` with clear `error_category`).
  - `run_preflight_check(harness_path: Path, source_root: Path, target_file: Path, *, python_executable: Optional[str] = None, runs: int = 50, timeout_seconds: int = 20, seed_dir: Optional[Path] = None, max_len: int = 4096) -> PreflightResult`:
    - First runs `py_compile` check.
    - Runs in isolated `tempfile.TemporaryDirectory()` with `PYTHONPATH=source_root`, `-artifact_prefix=<tmp>/`, `-runs=<runs>`, `-max_len=<max_len>`, `-timeout=5`, `-close_fd_mask=0`.
    - Launches with `start_new_session=True`; on `subprocess.TimeoutExpired`, kills entire process group via `os.killpg(proc.pid, signal.SIGKILL)` and returns `HARNESS_DEFECT` (`HARNESS_HANG`).
    - Returns `CLEAN` if exit 0; returns `TARGET_BUG` if traceback confirms bug inside `target_file`; else `HARNESS_DEFECT`.
- **Subagent B (disjoint files):** Implement `src/atheris_llm/verification_engine/harness_regression_guard.py`:
  - `RegressionAuditResult(BaseModel)`: `passed: bool`, `violations: List[str]`, `baseline_metrics: dict`, `candidate_metrics: dict`, with `format_diagnostic() -> str`.
  - `audit_harness_regression(baseline: AtherisHarnessSpec, candidate: AtherisHarnessSpec) -> RegressionAuditResult`:
    - Rejects patches that:
      1. Remove target invocation or change `target_callable` to a mock/different function.
      2. Drop all `fdp.*` calls (replacing dynamic fuzzing with hardcoded constants!).
      3. Drop `invariants` count below baseline (unless explicitly empty baseline).
      4. Add broad/forbidden exceptions to `expected_exceptions`.
      5. Introduce any new AST anti-cheat violation (`validate_harness_spec`).
- **Lead:** Write `tests/test_preflight_and_guard.py` running REAL `atheris` dry-runs on 4 synthetic targets in `tmp_path`:
  1. Clean parser target -> `CLEAN`, `cov_edges > 0`
  2. Target with real `ZeroDivisionError` / `AssertionError` bug -> `TARGET_BUG` (NOT `HARNESS_DEFECT`!)
  3. Broken harness with wrong arg count (`TypeError`) or bad import -> `HARNESS_DEFECT`
  4. Infinite-loop harness (`while True: pass`) -> killed cleanly by `SIGKILL` process group within timeout -> `HARNESS_DEFECT` (`HARNESS_HANG`)
  5. Plus regression guard tests catching constant-hardcoding, dropped invariants, and broadened exceptions.

**Gate:**
```bash
.venv/bin/pytest -v tests/test_preflight_and_guard.py
.venv/bin/ruff check src tests
```
**Commit:** `feat(m6): Stage 4 live Atheris preflight gate and anti-weakening regression guard`

---

### [ ] M7: Stage 5 Cycle-Aware Self-Healing Repair Loop
**Mode:** Subagent A (repair module + loop), then Lead writes tests.

**Tasks:**
- **Subagent A:** Implement:
  - `src/atheris_llm/verification_engine/dspy_harness_repair.py`:
    - `HarnessRepairSignature(dspy.Signature)`
    - `repair_harness_spec(spec, candidate, diagnostic, kb_context, prior_attempts, llm_cfg, *, temperature_override=None, cycle_detected=False, cost_tracker=None, lm_override=None) -> AtherisHarnessSpec`
    - Loads `prompts/04_harness_repair.md` live; passes full target `context_code`, broken `spec` JSON, exact compiler/runtime `diagnostic`, BM25 `kb_context`, and summary of `prior_attempts`.
    - When `cycle_detected=True`, appends an explicit anti-oscillation instruction and uses `temperature >= 0.5`.
    - Re-raises `CostBudgetExceededError`.
  - `src/atheris_llm/verification_engine/repair_loop.py`:
    - `RepairAttemptRecord(BaseModel)`: `attempt`, `rejected_spec`, `diagnostic`, `kb_doc_ids`, `cycle_detected`, `regression_rejected`, `regression_violations`, `candidate_spec`, `preflight_passed`, `classification`.
    - `RepairLoopResult(BaseModel)`: `final_spec`, `final_preflight`, `attempts: List[RepairAttemptRecord]`, `cycles_detected: int`, `regression_rejections: int`.
    - `run_self_healing_repair_loop(initial_spec, candidate, harness_dir, llm_cfg, *, kb=None, max_attempts=6, preflight_runs=50, preflight_timeout=20, cost_tracker=None, lm_override=None, event_callback=None) -> RepairLoopResult`:
      - Tracks `seen_hashes: set[str]` using `spec.canonical_hash()`.
      - Stops immediately on `CLEAN` OR `TARGET_BUG` (never repairs away a real target bug!).
      - On `HARNESS_DEFECT`: queries `AtherisKnowledgeBase.search(diagnostic, top_k=3)`, calls `repair_harness_spec`, validates via `harness_regression_guard.audit_harness_regression(baseline_spec, candidate_spec)`.
      - If regression guard fails, records `regression_rejected=True`, attaches `format_diagnostic()` to next attempt's feedback, and keeps previous valid baseline.
      - Otherwise emits harness via `write_harness_bundle` and re-runs `run_preflight_check`.
- **Lead:** Write `tests/test_repair_loop.py` testing:
  - Broken harness repaired on attempt 2 -> `CLEAN` (real `atheris` executes fixed harness!)
  - Cycle detection (`A -> B -> A` same canonical hash) triggers `cycle_detected=True` and temperature `>= 0.5`
  - Regression guard blocks an LLM patch that deletes `fdp` calls / drops invariants and feeds violation back on next attempt
  - `TARGET_BUG` immediately halts loop with `0` repair calls.

**Gate:**
```bash
.venv/bin/pytest -v tests/test_repair_loop.py
.venv/bin/ruff check src tests
```
**Commit:** `feat(m7): Stage 5 cycle-aware self-healing repair loop with offline KB and guard`

---

### [ ] M8: Stage 6 Bounded Fuzz Runner, Crash Triage, Quality Exporter & Event Bus
**Mode:** Subagent A + Subagent B in parallel, then Lead integrates & tests.

**Tasks:**
- **Subagent A:** Implement `src/atheris_llm/verification_engine/fuzz_runner.py` and `trajectory_exporter.py`:
  - `fuzz_runner.py`:
    - `CrashTriageEntry(BaseModel)`: `artifact_path`, `classification: Literal["TARGET_BUG", "HARNESS_BUG", "UNKNOWN"]`, `exception_type`, `summary`, `traceback_excerpt`, `reproduced: bool`.
    - `FuzzRunResult(BaseModel)`: `completed`, `exit_code`, `runs`, `exec_per_sec`, `cov_edges`, `features`, `corpus_size`, `duration_seconds`, `timed_out`, `crashes: List[CrashTriageEntry]`, `has_target_bug: bool`, `has_harness_bug: bool`, `raw_stderr`.
    - `run_bounded_fuzz(harness_path, source_root, target_file, crashes_dir, *, seed_dir=None, max_total_time=15, max_runs=None, max_len=4096, dict_path=None, python_executable=None) -> FuzzRunResult`:
      - Runs Atheris with `start_new_session=True`, `-max_total_time=<N>`, `-artifact_prefix=<crashes_dir>/`, `-print_final_stats=1`, hard watchdog `max_total_time + 10s` `SIGKILL` cap.
      - Replays every `crash-*` / `timeout-*` file found in `crashes_dir` individually (5s cap each) to classify `TARGET_BUG` vs `HARNESS_BUG` and writes `crashes/triage_report.json`.
  - `trajectory_exporter.py`:
    - `grade_quality_tier(preflight, fuzz_result, spec, ast_validation) -> tuple[str, List[str]]` implementing exact rules from Section 4.6.
    - `write_trajectory_bundle(target_dir, candidate, triage, spec, ast_validation, repair_result, fuzz_result, cost_summary, duration_s) -> Path` writing `<target_dir>/metadata/<slug>_trajectory.json`.
    - `update_run_metadata_index(run_root_dir, *, accepted_entry=None, filtered_entry=None) -> Path` updating `metadata_index.json` atomically (`tmp` + `os.replace`).
- **Subagent B (disjoint files):** Implement `src/atheris_llm/pipeline_events.py`:
  - `PipelineEvent(BaseModel)`: `timestamp`, `event_type`, `target_id`, `slug`, `stage`, `payload`.
  - `PipelineEventBus`: holds **ONLY** the active target's events in RAM (`_active_events`), streams slimmed JSON lines to `<target_dir>/metadata/events.jsonl`, tracks compact tab summaries (`~150 bytes/target`) and `filtered_targets`, supports subscriber queues (`asyncio.Queue` / callback) for SSE streaming.
  - Helper functions: `resolve_target_dir_from_trajectory(path)`, `find_trajectory(target_dir)`, `find_events_jsonl(target_dir)`, `find_harness_py(target_dir)`, `find_triage_report(target_dir)`.
  - Export `GLOBAL_EVENT_BUS`.
- **Lead:** Write `tests/test_fuzz_and_exporter.py` covering live bounded fuzzing on a clean target (`GOLD` or `SILVER`), live crash discovery + replay on a buggy target (`TARGET_BUG` preserved in `crashes/triage_report.json`), quality tier grading across all 4 tiers, `metadata_index.json` atomic updates, and `PipelineEventBus` `O(1)` memory reset between targets.

**Gate:**
```bash
.venv/bin/pytest -v tests/test_fuzz_and_exporter.py
.venv/bin/ruff check src tests
```
**Commit:** `feat(m8): Stage 6 bounded fuzz runner, crash triage, 4-zone exporter, O(1) event bus`

---

### [ ] M9: Orchestrator, `-r` Resume, Unified Typer CLI & Legacy Removal
**Mode:** Lead + Subagent A (CLI helpers) in disjoint files, then Lead removes legacy `ai_fuzzer/` and verifies full CLI.

**Tasks:**
- **Subagent A:** Implement `src/atheris_llm/cli/resume.py`, `src/atheris_llm/cli/doctor_cmd.py`, and `src/atheris_llm/cli/view_cmd.py`:
  - `resume.py`: `save_run_manifest()`, `load_run_manifest()`, `save_last_run_tokens()`, `resolve_resume_target(arg)` (handles bare `-r`, numeric recent index `1-3`, or explicit run folder path), `get_completed_target_ids(csv_path)`.
  - `doctor_cmd.py`: checks Python version (`>=3.11, <3.14`), `atheris` import & `VALID_FDP_METHODS` match, `dspy` + `litellm` imports, offline KB file counts (5 rules + 6 examples), prompt files (4/4), and optional `--ping-endpoint` connectivity check against NYX `:11435`.
  - `view_cmd.py`: launches the `aiohttp` visualizer (built in M10) on `--host` (default `127.0.0.1`), `--port` (default `8095`), `--keep-alive`, `--no-open`.
- **Lead:**
  - Implement `src/atheris_llm/main_pipeline_orchestrator.py`:
    - `TargetExecutionSummary(BaseModel)`
    - `run_target_pipeline(candidate, run_root_dir, stage_configs, *, fuzz_seconds=15, max_repairs=6, use_llm_triage=True, resume_checkpoints=True, preflight_runs=50, preflight_timeout=20, max_target_cost_usd=None) -> TargetExecutionSummary`
    - Coordinates Stages 1b -> 2 -> 3 -> 4 -> 5 -> 6 with deferred directory creation for filtered targets, checkpoint reuse (`context/triage_decision.json`, `metadata/initial_spec.json`), structured logging, `GLOBAL_COST_TRACKER`, `GLOBAL_EVENT_BUS`, `RunMetricsCSVLogger`, and `metadata_index.json` updates.
  - Implement `src/atheris_llm/cli/fuzz_cmd.py` and `src/atheris_llm/cli/app.py`:
    - Subcommands: `atherislitellm fuzz`, `atherislitellm view`, `atherislitellm doctor`.
    - `fuzz` supports: `--src-dir`/`-s`, `--url`/`-u`, `--output-dir`/`-o`, `--resume`/`-r` (optional value!), `--model`/`-m`, `--router-model`, `--synth-model`, `--repair-model`, `--max-tokens`, `--timeout`, `--max-cost-usd`, `--max-batch-cost-usd`, `--fuzz-seconds` (default `15`), `--max-repairs` (default `6`), `--preflight-runs` (default `50`), `--limit`/`-n`, `--smell`, `--smell-threshold`, `--test-threshold`, `--include-private`, `--heuristic-triage`, `--visualize`/`--no-visualize`, `--host`, `--port`, `--keep-alive`, `--debug`.
  - Remove legacy `ai_fuzzer/` directory (`git rm -r ai_fuzzer`).
  - Reinstall editable: `uv pip install --python .venv/bin/python -e ".[dev]"`.
  - Write `tests/test_orchestrator_and_cli.py` testing full end-to-end mocked-LLM + real-Atheris run producing exact 4-zone folders, `-r` in-place resume skipping completed targets, `atherislitellm doctor`, `--help` on all subcommands, and verifying `ai_fuzzer/` is gone.

**Dumb-Model Traps to Avoid:**
- Do NOT break `CliRunner` help-text tests under narrow/dumb terminals: avoid brittle column-wrapping assertions or set `COLUMNS=200`, `NO_COLOR=1`.
- Ensure `-r` works both bare (`atherislitellm fuzz -r`) and with an argument (`atherislitellm fuzz -r output/run_...`).

**Gate:**
```bash
.venv/bin/pytest -v tests/test_orchestrator_and_cli.py
.venv/bin/atherislitellm doctor
.venv/bin/ruff check src tests
```
**Commit:** `feat(m9): orchestrator, -r resume, Typer CLI (fuzz/view/doctor), remove legacy ai_fuzzer`

---

### [ ] M10: Modular `O(1)`-RAM Web Visualizer, Docs & End-to-End Smoke Verification
**Mode:** Subagent A (backend server) + Subagent B (modular frontend static assets), then Lead updates `README.md`, wires visualizer tests, and runs final smoke verification.

**Tasks:**
- **Subagent A:** Implement `src/atheris_llm/visualizer/__init__.py` and `src/atheris_llm/visualizer/server.py`:
  - `aiohttp` async server with `O(1)` RAM hydration directly from disk (`metadata_index.json`, `metadata/<slug>_trajectory.json`, `metadata/events.jsonl`, `crashes/triage_report.json`).
  - Routes:
    - `GET /` -> `static/index.html`
    - `GET /static/{filename}` -> `static/styles.css`, `static/app.js`
    - `GET /api/events` -> SSE stream (`X-Accel-Buffering: no`)
    - `GET /api/tabs` -> compact `#1..#N` accepted target summaries
    - `GET /api/filtered?page=1&page_size=100&q=` -> paginated searchable filtered drawer
    - `GET /api/tab/{tab_index}` -> full hydrated trajectory, repair attempts, harness code, fuzz stats, crash triage
    - `GET /api/csv` -> `pipeline_runs.csv` summary
    - `GET /api/artifact?path=` -> **safe path-traversal-guarded** artifact read (must resolve strictly inside run root dir!)
  - `run_visualizer_in_background(run_root_dir, host="127.0.0.1", port=8095)` helper.
- **Subagent B (disjoint files):** Implement clean, modular, zero-build-step frontend under `src/atheris_llm/visualizer/static/`:
  - `index.html` (< 120 lines — clean semantic shell, NO inline giant scripts/CSS!)
  - `styles.css` (< 250 lines — crisp dark/monochrome technical aesthetic, responsive layout)
  - `app.js` (< 400 lines — relative `api/...` paths so Tailscale/reverse-proxy subpaths work cleanly; virtualized/compact tab bar, collapsible searchable Filtered drawer, 6-stage progress strip, repair attempt stepper showing rejected vs fixed spec + diagnostic + KB citations, harness code viewer, fuzz stats & crash triage table, live SSE updates).
- **Lead:**
  - Rewrite `README.md` matching the real `v0.3.0` CLI (`fuzz`, `view`, `doctor`), 4-zone layout, offline KB, provider routing (`nyx/`, `ananke/`, `ollama/`, cloud), and explicit non-goals (no SFT).
  - Write `tests/test_visualizer.py` using `aiohttp.test_utils` testing `/`, `/static/app.js`, `/api/tabs`, `/api/tab/1`, `/api/filtered`, `/api/csv`, and confirming `/api/artifact?path=../../etc/passwd` returns HTTP `403`.
  - Check JS syntax if `node` exists (`node --check src/atheris_llm/visualizer/static/app.js`).
  - Run the FULL test suite + `ruff` + `atherislitellm doctor` + a live smoke run against a tiny temporary target directory (`--heuristic-triage` + optional quick live check against `gemma-4-12B-agentic-v2` if router `:11435` responds).

**Gate:**
```bash
.venv/bin/pytest -v tests/
.venv/bin/ruff check src tests
node --check src/atheris_llm/visualizer/static/app.js
.venv/bin/atherislitellm doctor
```
**Commit:** `feat(m10): modular O(1) aiohttp web visualizer, updated README, full verification`

---

### [ ] M11: Extensive Adversarial, Edge-Case, Resilience & Live 6-Strategy Test Suite
**Mode:** 2 waves of 2 parallel subagents (`max_concurrent_children: 2`, strictly disjoint test files), then Lead merges, fixes any real bugs uncovered in `src/atheris_llm/`, and runs the coverage gate.

**Hard Anti-Fake-Test Rules (apply to ALL M11 tests):**
- Every test must assert concrete behavior, emitted files, exit codes, structured fields, or raised exception types — NO `assert True` and NO call-without-assert coverage padding.
- Zero `@pytest.mark.skip`, `pytest.skip`, or `xfail` workarounds.
- If an M11 test exposes a real bug in `src/atheris_llm/`, **fix the bug in `src/atheris_llm/`** — NEVER weaken or delete the test to hide it.

**Wave 1 (Parallel — Disjoint Files):**
- **Subagent A (`tests/test_adversarial_ast_and_guard.py`):**
  - Adversarial tests exercising every single one of the 11 AST anti-cheat rules and `harness_regression_guard.py`:
    - `except Exception as e: pass`
    - `except (ValueError, Exception): return`
    - bare `except:`
    - `import subprocess as sp; sp.check_call(...)`
    - `pip install` hacks inside `helper_code` or `test_one_input_body`
    - `time.sleep(...)`
    - `sys.maxsize` allocation bombs
    - hallucinated `fdp.ConsumeStr()`, `fdp.ConsumeDict()`, `fdp.ReadBytes()`
    - mocking out the target itself via `unittest.mock.patch`
    - `extra_imports` code injection (`import os; os.system('id')`)
    - malformed `helper_code` syntax
    - `custom_mutator` wrong arity (e.g., 2 args instead of 3)
    - zero-false-positive verification across all 6 golden KB examples under `references/atheris_kb/02_examples/` (every golden example passes the strict rules cleanly).
- **Subagent B (`tests/test_edge_cases_and_resilience.py`):**
  - Real messy-repo fixtures & failure injection:
    - syntax-broken `.py` files alongside valid ones
    - non-UTF-8 binary/latin-1 files
    - empty `.py` files
    - nested `src/` layout vs flat package layout
    - duplicate function/method names across 3 different modules (verifying zero key collisions)
    - `@staticmethod`, `@classmethod`, and `@property` edge cases
    - malformed LLM responses (unclosed `<think>`, deeply nested broken JSON triggering `RecursionError` guard, empty string, prose-wrapped JSON, list-wrapped JSON)
    - `CostBudgetExceededError` raised mid-batch halting cleanly while preserving prior `pipeline_runs.csv` and `metadata_index.json` rows
    - `SIGKILL` process-group termination on a hanging harness leaving zero orphan/zombie child processes
    - corrupted/partial checkpoints on `-r` resume
    - atomic `metadata_index.json` writes (no partial JSON left on failure).

**Wave 2 (Parallel — Disjoint Files):**
- **Subagent A (`tests/test_live_atheris_e2e_matrix.py`):**
  - Real live `atheris` end-to-end execution matrix (zero mocked subprocesses!) covering ALL 6 strategies on synthetic Python targets in `tmp_path`:
    1. `stateless_function` clean -> `GOLD`, `cov_edges > 0`
    2. `stateless_function` with planted `ZeroDivisionError` / `AssertionError` -> `TARGET_BUG` detected, replayed to `crashes/triage_report.json`, NEVER repaired away, graded `GOLD`
    3. `stateful_class` state machine with planted invalid-transition crash -> `TARGET_BUG` reproduced
    4. `file_io_sandbox` -> runs cleanly with zero leftover temporary files
    5. `async_coroutine` -> persistent `asyncio` loop executes 50+ inputs cleanly
    6. `mock_isolated` -> target referencing fake network I/O passes offline via `unittest.mock.patch`
    7. `custom_mutator` -> runs live with `CustomMutator`
    8. Full live self-healing recovery: bad initial spec (`TypeError` wrong arg count) -> Stage 4 `HARNESS_DEFECT` -> Stage 5 offline KB + repair -> Stage 4 `CLEAN` -> Stage 6 `GOLD`
    9. Installed/non-repo `cwd` check verifying `resolve_runtime_paths()` resolves bundled `prompts/` and `references/atheris_kb/` cleanly.
- **Subagent B (`tests/test_visualizer_and_cli_e2e.py`):**
  - 500-target synthetic run stress-testing `/api/tabs` and `/api/filtered` pagination/search
  - live SSE stream delivery on `/api/events`
  - path-traversal attack matrix (`../`, `%2e%2e`, symlink escaping run root -> all HTTP `403`)
  - malformed `events.jsonl` and missing `triage_report.json` graceful handling
  - full CLI flag matrix (`--smell`, `--test-threshold`, `--limit`, `--max-cost-usd`, `--heuristic-triage`, `-r` bare / `-r 1` / `-r <dir>`, `--no-visualize`).

**Gate:**
```bash
.venv/bin/pytest --cov=atheris_llm --cov-report=term-missing --cov-fail-under=85 -v tests/
.venv/bin/ruff check src tests
```
**Commit:** `test(m11): extensive adversarial, resilience, live 6-strategy Atheris, and visualizer/CLI test suite`

---

## 6. Final Done Criteria

Do NOT declare completion until **every** item below passes with real command output pasted in your final summary:

- [ ] Active branch is `feat/dspy-verified-pipeline` (not `main`).
- [ ] All 12 milestones `M0` through `M11` are checked `[x]` in `MILESTONES.md`.
- [ ] `.venv/bin/pytest --cov=atheris_llm --cov-report=term-missing --cov-fail-under=85 -v tests/` passes with `>= 100` passing tests, `0` failures, `0` skipped, and `>= 85%` coverage across `src/atheris_llm/`.
- [ ] `.venv/bin/ruff check src tests` passes with `0` errors.
- [ ] `.venv/bin/atherislitellm doctor` exits `0`.
- [ ] `ai_fuzzer/` legacy directory is deleted; `src/atheris_llm/` is installed editable and wheel-buildable (`pyproject.toml` includes `prompts/` and `references/atheris_kb/`).
- [ ] Zero SFT / DPO / `<think>` / RLVR / training code exists anywhere in the repo.
- [ ] Zero live `raw.githubusercontent.com` fetching exists anywhere in `src/`.
- [ ] `LICENSE`, `.claude/`, and `.codex/` are untouched.
- [ ] `git status` is clean (only intentional feature-branch commits, no stray temp/crash files).
- [ ] Final summary includes: exact commit list, exact pytest count and coverage percentage, live smoke-run result (model, target, quality tier, coverage, crash triage), and any real bugs/blockers hit (never fabricate outputs).
