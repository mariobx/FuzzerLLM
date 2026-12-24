# M130: Wave A Live Verification Gate & Triage

## Goal
Host-orchestrator capstone gate for Wave A (`M121`–`M129`):
1. `.venv/bin/ruff check src tests` clean.
2. Full `.venv/bin/pytest -q` suite passes with zero regressions.
3. Run `.venv/bin/fuzzerllm verify --show-sandboxes`.
4. Run `.venv/bin/fuzzerllm verify /tmp/fuzzerllm-sqlparse/haiku-5.5/run_2026-12-24_13-23-56 --dangerously-execute-created-code --sandbox bwrap --src-dir /tmp/fuzzerllm-eval-corpus/sqlparse --seconds 3 --limit 8` and confirm the new sandboxed verifier **automatically catches** the real pre-patch bugs (`uninstrumented`/`passed_blind`, `dict_error`, `oracle_too_strict`, `NameError`).
5. Update `milestones/INDEX.md` and `milestones/WORKER_LESSONS.md`, commit & push to `origin/feat/dspy-verified-pipeline`.
6. Proceed straight into **Wave B (`M131`–`M140`)** — wiring the standalone fuzz-power modules into `multilang_pipeline.py`!
