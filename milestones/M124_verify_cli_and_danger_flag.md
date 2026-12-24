# M124: `fuzzerllm verify` CLI & Opt-In `--dangerously-execute-created-code`

## Goal
Expose the tiered sandbox smoke verifier via a dedicated CLI command (`fuzzerllm verify <run_dir> --dangerously-execute-created-code`) AND wire an explicit opt-in `--dangerously-execute-created-code` flag onto `fuzzerllm fuzz` (strictly `False` by default so normal `fuzzerllm fuzz` stays 100% zero-exec!).

## Hard Constraints
- Do NOT execute generated code unless `--dangerously-execute-created-code` is explicitly passed!
- Without `--dangerously-execute-created-code`, `fuzzerllm verify` exits with code `2` and prints a clear safety message + example flag usage.
- When no sandbox is installed (and `--allow-unsandboxed` is not set), `fuzzerllm verify` exits non-zero cleanly and prints `format_install_guide()`.
- Keep edits surgical inside `src/fuzzer_llm/cli/verify_cmd.py`, `src/fuzzer_llm/cli/app.py`, and `src/fuzzer_llm/cli/fuzz_cmd.py`.
- Zero personal hosts/paths/secrets. Must pass `.venv/bin/ruff check`.

## Exact Files
1. **Create** `src/fuzzer_llm/cli/verify_cmd.py`:
   - `register_verify_cmd(app: typer.Typer) -> None` registering `@app.command("verify")`:
     - `run_dir: Path` (positional: run directory or single target bundle directory)
     - `--dangerously-execute-created-code / --no-execute` (default `False` — required to execute!)
     - `--sandbox` (`"auto"` | `"incus"` | `"docker"` | `"podman"` | `"bwrap"` | `"unsandboxed"`, default `"auto"`)
     - `--allow-unsandboxed` (bool, default `False`)
     - `--src-dir` (`Path | None`, default `None` — mounted read-only as `/src`)
     - `--seconds` (int, default `5`, min `1`, max `300`)
     - `--max-len` (int, default `4096`)
     - `--max-mem-mb` (int, default `512`)
     - `--limit` (int, default `0` — `0` means all target bundles in `run_dir`)
     - `--python-bin` (`str | None`, default `None`)
     - `--no-dict` (bool, default `False`)
     - `--show-sandboxes` (bool, default `False` — prints detected sandboxes + install guide and exits `0` without running anything!)
     - Writes `reports/smoke_verify.json` inside each verified bundle and `smoke_summary.json` at `run_dir` root (when verifying a multi-target run dir).
     - Prints concise per-target status table + summary (`passed_with_cov`, `passed_blind`, `harness_defect`, `target_bug_candidate`, etc.).
2. **Edit** `src/fuzzer_llm/cli/app.py`: import and call `register_verify_cmd(app)`.
3. **Edit** `src/fuzzer_llm/cli/fuzz_cmd.py`: add optional `--dangerously-execute-created-code` (default `False`), `--sandbox` (`"auto"`), `--verify-seconds` (`5`), `--allow-unsandboxed` (`False`). When `False` (default), behavior is **100% unchanged**. When `True`, after batch finishes, run `run_smoke_verification` on each generated bundle and write `smoke_summary.json` (plus print concise summary).

## Verification Gate (Host)
- `.venv/bin/ruff check src/fuzzer_llm/cli/verify_cmd.py src/fuzzer_llm/cli/app.py src/fuzzer_llm/cli/fuzz_cmd.py`
- `.venv/bin/fuzzerllm verify --help`
- `.venv/bin/fuzzerllm verify --show-sandboxes`
