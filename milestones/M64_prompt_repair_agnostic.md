# M64 — Language-Agnostic `prompts/04_harness_repair.md`

- **Status:** `[ ]`
- **Owner:** Local `coi` Hermes worker
- **File (ONLY):** `prompts/04_harness_repair.md`

## Goal
Rewrite `prompts/04_harness_repair.md` so it targets `HarnessSpec` v2.0 across ALL languages, removing legacy `AtherisHarnessSpec` / `fdp` / `expected_exceptions` terminology while strengthening anti-weakening and anti-oscillation rules.

## Exact Requirements
1. NO YAML frontmatter (`---`) and NO `model:` key anywhere in the file.
2. Reference `HarnessSpec` v2.0, `{language}`, `{engine}`, `target_callable`, fuzz-input consumption calls (language-neutral, not `fdp`), `invariants`, and `expected_errors` (NOT `AtherisHarnessSpec` or `expected_exceptions`).
3. Preserve surgical minimal-fix rule: work from exact compiler/static/runtime diagnostic, offline KB excerpts, and prior attempt summary.
4. Preserve anti-weakening rules: never suppress real target bugs, never remove input-consumption calls, never hardcode constant inputs, never drop invariants, never broaden `expected_errors`.
5. Preserve anti-oscillation rule: if the same failure repeats after an identical fix, try a structurally different valid fix.
6. Zero mention of `atheris`, `fdp`, `expected_exceptions`, `ananke`, `nyx`, or any personal hostname/IP/backend.

## Verification
- `pytest tests/test_config_and_cost.py -k "test_prompts_have_no_frontmatter" -q`
- `! rg -i "atheris|AtherisHarnessSpec|expected_exceptions|\bfdp\b" prompts/04_harness_repair.md`

## DO NOT
- Do NOT edit any file other than `prompts/04_harness_repair.md`.
