# Local Worker Lessons & Model Playbook

> Continuously updated by the orchestrator after every milestone triage.
> Mirror verified reusable patterns into `/home/mario/.local/share/coi-hermes/workers/` (`skills/` / `memory/`).

## Verified Fleet Topology (2026-12-24)

| Lane | Model ID (via `coi` proxy `:11435`) | Backend | Strengths | Weaknesses / Limits |
| :--- | :--- | :--- | :--- | :--- |
| **Ananke Unsloth** | `ornith` | Unsloth (`llama-server`) | Fastest solo (~117 tok/s), clean single-file Python creation & focused patches | Drops to ~33–41 tok/s if fighting `qwen4-strata` for LPDDR5X bandwidth |
| **Ananke Unsloth** | `qwen4` | Unsloth (`llama-server`) | Strong reasoning & multi-section module authoring with exact inline specs | Slower than `ornith`; avoid loading concurrently with `qwen4-strata` |
| **Ananke Strata** | `qwen4-strata` | Strata | Strong heavy reasoning / complex design | RAM contention when co-resident with Unsloth models on 128 GB UMA |
| **NYX Vulkan** | `nyx/gemma-4-26B-A4B-it` | NYX `llama-server` (Tailscale HTTP) | Runs in TRUE parallel with Ananke (zero UMA contention!), strong quality (`avgQ=88.3` on 9-lang sweep) | Slower decode than Ananke; keep briefs tight and single-file |
| **NYX Vulkan** | `nyx/LFM2.5-24B-A2B`, `nyx/MiMo-V2.6-Distill-Qwen-9B` | NYX `llama-server` | Best for small 1–3 line surgical patches | Avoid greenfield large test files |
| **Host Cloud Fallback** | `KIMI_API_KEY` (`~/.hermes/.env`) | Host only (never mounted in `coi`) | Complex multi-file refactors, tricky tests, stalled repairs | Paid API quota — use after local models stall or for hard integration |

## Anti-Thrash & Dispatch Rules

1. **Zero Ananke self-contention:** Run **1 Ananke model** (`ornith` OR `qwen4` OR `qwen4-strata`) + **1 NYX model** (`nyx/gemma-4-26B-A4B-it`) in parallel across isolated git worktrees (`--slot 1`, `--slot 2`). Never double-load Strata + Unsloth on Ananke simultaneously.
2. **Always invoke `/home/mario/.local/bin/coi`** (`INCUS_CONF=/home/mario/.config/coi-incus`) — never touch remote `IncusOS`.
3. **One file per brief** with exact inline Pydantic/dataclass/function signatures, exact imports, and exact return types. Never ask a small model to guess an API from memory.
4. **Always clean partial drafts** before re-dispatching — Hermes refuses `write_file` overwrite on partially written files.
5. **Never trust worker self-reports:** Inspect full `git diff` on host for stubs, `model_construct`, swallowed exceptions, skipped tests, or `assert True`. Run `ruff check` + `pytest` on host before merging.
6. **Use `--reasoning low` / concise prompts** on fast Unsloth models when doing well-specified single-file edits; reserve higher reasoning for complex AST/parser logic.
7. **Track live routing:** On 2026-12-24, `nyx/gemma-4-26B-A4B-it` routed cleanly through `http://127.0.0.1:11435/v1/chat/completions` even while Ananke's `/v1/models` only listed Ananke's 11 local models.

## Wave A Findings Log

*(Append dated entries after triaging each milestone below.)*
- **Pre-Wave A (`sqlparse` live fuzzing, 2026-12-24):** Static-only checks missed three high-impact runtime bugs across 80 generated harnesses: uninstrumented target imports before `atheris.instrument_imports()` (67/80), invalid `\n`/`\t` escapes in `fuzz.dict` (17/80), and `F821` undefined names (21 hits). Fixed for Python in `7112890`; Wave A generalizes this to sandboxed runtime verification + cross-language soundness.
- **Wave A dispatch #1 (2026-12-24):** Always pass `--reasoning low --ignore-rules --max-turns 12 --run-budget 240` to `hermes chat`. Without `--reasoning low`, `ornith` burned **16,037 thinking tokens** in a single turn (observed in Phoenix) before writing a single file, and `nyx/gemma-4-26B-A4B-it` also hung mid-reasoning. Testing `cascade` (Nemotron Cascade 3 30B-A3B Q8_0, SWE+cyber) on `M121` next.
- **Wave A `M121` triage (`cascade`, 2026-12-24):** **WIN!** `cascade` with `--reasoning low --ignore-rules --max-turns 12 --run-budget 240` produced clean, complete `sandbox.py` (passed every unit assertion, zero `subprocess`/`os.environ`/hardcoded paths, only 1 tiny `SIM103` lint nit), and honestly reported its final verification command didn't run before budget hit. **Recommendation:** default Ananke worker = `cascade` (`SWE+cyber` Q8_0) for new modules & security code! Note: `coi` container startup + unpacking takes ~30–60s before turn 1, so prefer `--run-budget 360 --max-turns 14` on medium files.
- **Wave A `M127` triage (`nyx/gemma-4-26B-A4B-it`, 2026-12-24):** **WIN (slow).** Clean, minimal +71-line edit to `cost_tracker.py`, passed `ruff` + `55/55` tests first try. One tiny triage catch: placed `estimate_model_cost` as a class method instead of a module-level function (fixed during host triage). Slow on NYX (~19 min for edit + extra verification turns); keep NYX briefs tight and single-file.
- **Wave A Hermes-vs-direct throughput discovery (2026-12-24):** `coi` Hermes added ~60s container boot + ~12k-token tool schema overhead per turn, causing `M122` (`cascade`) and `M125` (`gemma-4-26B`) to stall or leave stray `uv.lock` after 10–17 min. Calling the exact same `:11435` proxy (`cascade`: **0.53s**, `nyx/gemma-4-26B-A4B-it`: **1.31s**) via `scratch/local_coder.py` with inline specs + `enable_thinking: false` + automatic `ruff`/`pytest` retry loop keeps full Phoenix tracing with **10–20× faster milestone turnaround**!
- **Wave A `M122` triage (`cascade` direct API, 2026-12-24):** **100× speedup!** Wrote 455 lines in **66.5s** and fixed 5 Ruff lints in **12.9s**. Host triage + LIVE `bwrap` execution caught 5 real runtime bugs (`--setenv key=val` → `--setenv key val` in `sandbox.py`, `-I`/`-E` dropping `PYTHONPATH`, venv symlink prefix RO bind, `-m atheris` wrong invocation, missing `time.monotonic()` & `rlimit` double-guard). Once fixed, live `bwrap` caught all 4 real `sqlparse` bug classes (`passed_blind`, `dict_error`, `NameError`, `oracle_failure`) in **3.5s**!
- **Wave A `M128` triage (`kimi-for-coding`, 2026-12-24):** **WIN (88s)!** Note: `api.kimi.com/coding/v1` requires omitting `temperature` (HTTP 400 with `temperature=0.1`). Clean 231-line module; stripped the temporary `ImportError` stand-in once `M122` merged.
- **Wave A `M125`/`M126` (`cascade` vs `kimi` vs `nyx`, 2026-12-24):** `cascade` with `--no-think` is the **clear speed king** for single-file milestones (`M125-rust`: **35.9s**, `M126-js_ts`: **29.1s**, `M126-swift`: **19.6s**, all first-try `VERIFY PASSED`!). For `kimi-for-coding`, always pass `--max-tokens 16384` because reasoning tokens share the completion cap (`8189/8192` truncated attempt 1 of `M126-go`).
- **Wave C Live Known-Bug Benchmark (`eval_benchmark/`, 2026-12-24, `bwrap` verified):**
  - `nous/anthropic/claude-haiku-5.5`: **2G/6S/0B/0R**, **0 blind**, **0 `NameError`**, **0 `dict_error`**, **92.8s** gen, **$0.01501** accurate cost, **up to 1.77M execs in 4s**, caught our real planted `IndexError` in `parse_tlv_packet` (`execs=130`, `cov=7`) autonomously!
  - `nous/deepseek/deepseek-v4.1-flash-1214:tee`: **0G/4S/0B/4R**, **0 blind**, **0 `NameError`**, **0 `dict_error`**, **470.4s** gen, **$0.00812** accurate cost; 4/8 returned empty/null JSON under Nous `:tee` routing.
  - Closed-loop `fuzzerllm verify --repair`: repaired Haiku's `eval_mini_expr_67` missed `ExprEvalError` in **1 attempt (`crash_candidate -> passed_with_cov`)** inside `bwrap` (`260,516 execs`, `cov=21` in 4.05s)!
- **Wave D C/libFuzzer+ASan+UBSan live `bwrap` proof (`eval_benchmark/targets/c_parsers/`, 2026-12-24):**
  - `haiku-5.5` generated **3/3 `GOLD` C harnesses in 33s (0 repairs)**.
  - `fuzzerllm verify --dangerously-execute-created-code --sandbox bwrap` compiled all 3 with `clang -fsanitize=fuzzer,address,undefined` inside zero-network `bwrap`:
    - `checksum_packet_36`: **`passed_with_cov` · 9,665,096 execs (1.93M/s)**
    - `decode_packet_field_22`: **CAUGHT `AddressSanitizer: stack-buffer-overflow` (15,179 execs, `cov=22`)**
    - `parse_packet_header_5`: **CAUGHT `AddressSanitizer: SEGV` null-deref at `buggy_packet.c:17:22` (82 execs, `cov=35`)**
- **Wave D Real OSS Battle-Test (`picohttpparser` C + `tomli` Python, 2026-12-24, `bwrap` verified, `$0.01652` total):**
  - `picohttpparser` (`$0.00688`): **4/4 compiled first try, 0 `dict_error`** — `parse_request` (`cov=201`, 3.38M execs), `parse_response` (`cov=201`, 3.07M execs), `parse_headers` (`cov=154`, 3.19M execs), `decode_chunked` (`cov=113`, hit `assert((size_t)ret <= bufsz)` semantic invariant check at 989 execs).
  - `tomli` (`$0.00964`): **5/5 ran first try, 0 blind, 0 `NameError`, 0 `dict_error`** — `loads` (`cov=260`, 128K execs, hit `s=nan` via mined `"nan"` dict token!), `parse_value` (`cov=217`, 487K), `parse_inline_table` (`cov=206`, 432K), `parse_basic_str` (`cov=63`, 407K), `parse_basic_str_escape` (`cov=45`, 2.03M execs).
- **Wave E SOTA Modules & Live Proofs (`M141`–`M148`, 2026-12-24, `491 passed`):**
  - **`M141` (`crash_validator.py`, `cascade` draft + host triage):** Live `fuzzerllm verify --minimize-crashes` in zero-network `bwrap` shrank `buggy_packet.c` SEGV → **`8B` (`conf=high, origin=target`)**, stack-buffer-overflow → **`69B`**, and `picohttpparser` harness `assert((size_t)ret <= bufsz)` → **`5B` (`b'\x000\r\ne'`)**. Host triage caught C frame regex, `has_public_callers` inversion, `endswith("Error")`, `crash_artifact` persistence before `TemporaryDirectory` cleanup in `smoke_runner.py`, and C `__assert_fail` harness-oracle FP flagging.
  - **`M142` (`uncovered_lines.py`, `kimi-for-coding` attempt 1, 222s):** Pure-stdlib `sys.settrace` inside `bwrap` passed first try; host triage added symlinked `uv` venv RO binds, `-s`, and `seeds/` preference.
  - **`M143` (`seed_synth.py`, `nyx/gemma-4-26B-A4B-it` attempt 3):** Host triage moved `gen.py` into `/work/`, added `generate_seeds(out_dir)` runner wrapper, `bwrap` check + scrubbed env, and fixed `out_dir/seeds/` double nesting.
  - **`M144` (`evolve_loop.py`, `cascade` 44s):** Host triage fixed champion-restore bug (restore `current_source`, not original baseline!), tuple `(cov_edges, features)` comparison, AST syntax pre-check, and baseline gen `0`.
  - **`M145` (`evolve_cmd.py`, `kimi-for-coding` 88s):** Lesson: feeding `cascade` 13K+ tokens of multi-file context triggers truncation/repetition on attempt 2–3; switch to `kimi` or trim context to `<6K` tokens. Fixed `plan.prompt_block` and pre-existing `SYSTEM_CONFIG.default_model` bug in `verify_cmd.py`.
  - **`M146` (`multilang_pipeline.py` + `system_config.py`):** Non-`:tee` `deepseek-v4.1-flash-1214` scored **100/100 `GOLD`** on `parse_ini_section:98` once recovered, but truncated 5/5 calls at `max_tokens=6144` because reasoning tokens share completion budget → raised reasoning-model default `max_tokens=16384`. Also discovered `local/cascade` returned empty `dspy.JSONAdapter` exceptions, causing `_synthesize_spec` to return early before `_direct_json_fallback`; fixed to invoke direct JSON fallback on empty/null/adapter errors.
  - **`M148` (`tests/test_m141_m147.py`):** Always include exact public signatures in `--context` when dispatching tests to `kimi` so it never guesses parameter names (1st draft had `parse_top_frame(text)` instead of `(stdout, stderr)`).
  - **Live `fuzzerllm evolve --g2fuzz-seeds` on real OSS `tomli` (57s, `bwrap`):** G2FUZZ wrote **15/15 unique seeds** (`rejected=0`), and gen 1 jumped **`45 → 288 cov` (`81 → 1,111 features`, 13.7×!)** with instrumented imports, narrow exceptions, and determinism/postcondition oracles; gen 2 preserved the champion when LLM output truncated.
- **Wave F & G Local-First Execution (`M148`–`M162`, 2026-12-24, `512 passed`):**
  - **Root cause fixed in `local_coder.py`:** non-greedy `CODE_BLOCK_RE` (`(.*?)``` `) truncated any file containing ```` ``` ```` literals (`evolve_cmd.py`, `verify_cmd.py`). Switching to outer greedy `(.*)\n``` ` unlocked first-try 16s writes!
  - **Process rule locked in:** local models (`cascade` + `nyx/gemma-4-26B-A4B-it`) author **all drafts, triage fixes, and tests**; host only verifies, triages, and wires imports after milestones complete.
  - **Fast wins from parallel `cascade` + `nyx`:** `c_source_filter.py` (`nyx`, 39.5s + 41.6s fix for `relative_to(src_dir.parent)`), `c_link_diag.py` (`cascade`, 8.5s), `c_compile_helper.py` (`nyx` draft + `cascade` 6.3s fix), `seed_quality.py` (`nyx`, 47.9s), `js_bundle_resolver.py` (`nyx`, 28.4s + 30.7s `/src_other` prefix-escape fix), `init_sequence_guard.py` (`cascade`, 18.2s), `oss_fuzz_linter.py` (`cascade`, 18.9s), `lint_cmd.py` (`cascade`, 14s), `compare_cmd.py` (`nyx`, 20.9s), `test_m158_m159.py` (`cascade`, 4.2s), `test_m160.py` (`cascade`, 7.9s), `test_m161_m162.py` (`cascade`, 7.6s).
  - **Verified real-OSS jump:** `cjson` went **`0/4 → 4/4 passed_with_cov` (`7.1M` execs, `cov=644` on `PrintBuffered`, `ready_for_pr: 4/4`, `lifecycle_warnings=0`)**; `inih` hit **`2/4 passed_with_cov` + 1 real FP catch (`min=200B`)**; `json5` went **`0/4 → 2/4 passed_with_cov` via `node` in `bwrap`**.
- **Wave H Local-First Execution (`M163`–`M165`, 2026-12-24, `514 passed`):**
  - `jazzer_js_shim.py` (`cascade` 22.8s draft + 5.9s fix for signed 32-bit `<<` and `[0,1)` probability float): wired into `js_rust_smoke.py`, took real OSS **`json5` from `2/4 → 3/4 passed_with_cov`** inside zero-network `bwrap` and caught a real `TypeError: parseArgs is not a function` import defect on the 4th harness!
  - `corpus_summary.py` (`nyx` 40.4s draft + 43.4s `metrics.unique_count` fix) + `corpus_cmd.py` (`nyx` 19.7s draft + `ruff --fix`): live `fuzzerllm corpus-health` confirmed `cjson` (`64` seeds, `63` unique, `3.29` bits/byte) and `tomli` (`74` seeds, `74` unique, `3.16` bits/byte).
  - `test_m163_m164.py` (`cascade`, 5.8s fix pass): verified Node.js runtime shim behavior & corpus flagging.
- **Wave I Local-First Execution (`M166`–`M167`, 2026-12-24, `520 passed`):**
  - `harness_audit.py` (`cascade` 11.5s draft + 8.4s fix live-verified against `cjson`) + `test_m166.py` (`cascade`, 7.4s fix pass).
  - `oss_fuzz_contact.py` (`nyx` 46.0s attempt 1 pass) + `test_m167.py` (`nyx`, self-healed to green in 3 attempts).
  - Final gate: `ruff check src tests` clean, **`520 passed in 18.02s`**, `fuzzerllm doctor` all checks passed (9/9 backends, 7/7 offline KBs).
- **Wave J Local-First Execution (`M168`–`M172`, 2026-12-24, `523 passed`):**
  - `pr_prep_cmd.py` (`cascade` 17.9s + 3.4s fix), `crash_to_sarif.py` (`nyx` 74.4s + schema fix), `test_m168_m172.py` (`cascade` 4.3s final fix).
  - Live OSS proofs: `sqlparse` **`5/5 passed_with_cov`, `0 blind`, `494,944` execs**, `rust-semver` **`4/4` `rustc` syntax-checked in `bwrap`**, `cjson` **`clean_bundles: 4/4`**, `buggy_packet.c` SARIF 2.1.0 exported (`error 0f5cb3ba2c86 buggy_packet.c`).
