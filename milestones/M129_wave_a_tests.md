# M129: Wave A Comprehensive Tests & Real `bwrap` Sandbox Check

## Goal
Create `tests/test_m121_m128.py` covering every Wave A module:
- `sandbox.py` (`detect_sandboxes`, `select_sandbox` auto/missing/unsandboxed refusal, `format_install_guide` across distros, `build_bwrap_cmd` hardened flags + no network + RO binds + `--clearenv`, `build_container_cmd`, `build_scrubbed_env` drops secret keys!)
- `smoke_runner.py` (`parse_libfuzzer_output`, `classify_python_smoke_result` for every status branch, and a **real `bwrap` integration test** guarded by `if shutil.which("bwrap"):` running a harmless Python snippet that verifies `$HOME` secrets are hidden, network is unreachable/isolated, and wall-clock timeout kills an infinite sleep!)
- `runtime_feedback.py` (every `SmokeStatus` -> `FailureBucket` mapping, `format_runtime_feedback_for_repair`, `summarize_smoke_batch`)
- `coverage_feedback.py` (recommended dictionary extraction filtering junk `\000`/`\377`, every `strategy` branch, `compute_coverage_efficiency`)
- `verify_cmd.py` (refuses without `--dangerously-execute-created-code` with exit code 2, `--show-sandboxes` exits 0 and prints install info)
- `cost_tracker.py` (exact pricing for Haiku 5.5, GPT-6 Luna, DeepSeek v4.1 Flash 1214, Kimi K2.5, local `$0.00`, and `is_unpriced_cloud` flag!)
- Cross-lang soundness (`M125`/`M126` tests for stub bodies, unbalanced delimiters, invalid C/C++ entrypoint sig).

## Constraints
- Only create `tests/test_m121_m128.py`.
- Never use `assert True` or `pytest.skip` to hide core tests.
- Must pass `.venv/bin/ruff check tests/test_m121_m128.py` and `.venv/bin/pytest tests/test_m121_m128.py -q`.
