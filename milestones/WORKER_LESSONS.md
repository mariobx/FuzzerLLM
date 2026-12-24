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
