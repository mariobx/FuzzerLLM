# M23 — Machine-Agnostic Provider Config (Zero Personal Hardcoding)

> Discovered during `/goal` Round 0 audit: `system_config.py`, `cost_tracker.py`, `cli/fuzz_cmd.py`, `cli/doctor_cmd.py`, and `README.md` still contained personal hostnames/IPs (`ananke`, `nyx`, `10.109.122.1`, `local-ai-dash`, `--direct-ananke`).

## Goals
1. Replace all hardcoded personal hosts/IPs/keys with generic, config-driven OpenAI-compatible routing (`local/`, `openai-compat/`, `ollama/`, `openai/`, `anthropic/`, `gemini/`, `nous/`, `kimi/`).
2. Support `--api-base` and `FUZZER_LLM_API_BASE` / `FUZZER_LLM_API_KEY` on `fuzzerllm fuzz` and `fuzzerllm doctor` (plus optional provider profiles via env vars).
3. Remove `--direct-ananke`, `DEFAULT_NYX_API_BASE`, `DEFAULT_NYX_API_KEY` (`"local-ai-dash"`), `DEFAULT_ANANKE_API_BASE`, and `nyx/`/`ananke/` literals from `src/fuzzer_llm/`, `README.md`, and tests.
4. Keep unit tests 100% passing with `>=85%` coverage and verify `! grep -rniE "ananke|nyx|10\.109\.|100\.115\.|local-ai-dash" src/fuzzer_llm/ README.md`.
