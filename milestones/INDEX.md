# FuzzerLLM (`M12`-`M21`) Master Milestone Index

> **READ THIS FILE AND YOUR ASSIGNED MILESTONE FILE COMPLETELY BEFORE EDITING ANY FILE.**
> These briefs are written to be 100% self-contained and safe for small local worker models. Do not guess APIs, schemas, allowlists, or paths - copy them verbatim from the milestone doc you are assigned.

---

## 1. Mission & Non-Negotiable Architecture Laws

### Mission
Refactor **AtherisLiteLLM `v0.3.0`** (`src/atheris_llm/`, Python-only with live Atheris execution) in-place into **`FuzzerLLM` (`fuzzerllm`, `src/fuzzer_llm/`)** - a **multi-language, zero-target-execution, static-verified fuzz harness generator** supporting:

- **Python** (`atheris`, static-only - refactored from `v0.3.0`)
- **C and C++** (`libFuzzer` default, `--engine aflpp` option, ASan/UBSan flags in emitted `build.sh`/`run.sh`)
- **Rust** (`cargo-fuzz` + `arbitrary::Arbitrary` default, `--engine libafl` scaffold option)
- **Go** (native `go test -fuzz` / `testing.F`)
- **JavaScript / TypeScript** (`Jazzer.js` / `@jazzer.js/core`)

### Hard Bans (VIOLATION = IMMEDIATE REJECTION)
1. **ZERO EXECUTION OF TARGET CODE OR GENERATED HARNESSES BY DEFAULT:**
   - Default `fuzzerllm fuzz`, `rank`, `audit`, `diff`, `triage`, `oss-fuzz-export`, and `view` must **never** execute target code, `-runs=50` dry-runs, target unit tests, `cargo check` / `cargo build`, `cmake` configure, `npm install` / `node`, or `go test` / `go build` on target repos.
   - Allowed static checks by default: AST / `tree-sitter` parsing, Python `ast.parse` + `py_compile` + `ruff`, `clang -fsyntax-only` / `clang++ -fsyntax-only`, `gofmt -e`, `node --check`, `tsc --noEmit`.
   - **Explicit Opt-In Sandboxed Verification (`M121`-`M124`):** Generated harnesses may be smoke-executed **only** when the user explicitly passes `--dangerously-execute-created-code` (`fuzzerllm verify` or opt-in on `fuzzerllm fuzz`), inside the strongest available sandbox (`incus` / `docker` / `podman` → `bwrap --unshare-all --cap-drop ALL --clearenv` with no network and `rlimit` caps → bare `rlimit` subprocess only with explicit `--allow-unsandboxed`). If no sandbox is installed, refuse to execute and print the OS-aware install guide.
2. **NO `ROI` NAMING:** Never use `ROI`, `roi`, or `ROI_REPORT` in filenames, JSON keys, CLI flags, prompts, or docs. Use plain names: `target_report.md`, `target_ranking.json`, `priority_score`.
3. **NO SFT / DPO / RLVR / GRPO / TRAINING PIPELINES:** Keep structured JSON trajectories (`static_checks.json`, `repair_history.json`, `<slug>_trajectory.json`) for resume, debugging, visualizer, and external evals. Do **not** generate `sft_train.jsonl`, `dpo_pairs.jsonl`, `<think>` distillations, or training scripts.
4. **NO LIVE NETWORK FETCHING AT RUNTIME:** All language fuzzer rule packs live offline under `references/kb/<lang>/` and bundle into the wheel at `fuzzer_llm/_bundled_data/kb/<lang>/`.
5. **NO HARD `atheris` DEPENDENCY IN CORE:** Move `atheris>=2.3.0` to `[project.optional-dependencies] atheris = ["atheris>=2.3.0"]`. Core `fuzzerllm` must install and pass all tests without `atheris`, `clang`, `cargo`, `go`, `node`, or `tsc` installed.
6. **NO TOUCHING FORBIDDEN FILES:** Do **not** edit or delete `LICENSE` (`MITNC-1.0`), `.claude/`, `.codex/`, `HANDOFF.md`, `.venv/`, or `.archive/`.
7. **NO FAKE TESTS OR CHEAT STUBS:** Never use `model_construct`, `assert True`, `pytest.skip` to hide missing core tests, or fake stub modules. Optional external-tool tests must check `shutil.which(...)` explicitly and still test the pure-Python `tree-sitter`/AST fallback path unconditionally.
8. **NEVER PRINT OR COMMIT SECRETS:** No API keys, tokens, or credentials in code, tests, logs, or docs.

---

## 2. Target Repository Layout (After `M20`)

```text
pyproject.toml                      # name="fuzzerllm", script fuzzerllm="fuzzer_llm.cli.app:main"
prompts/
  01_target_triage.md               # Optional LLM triage override
  02_harness_synthesis.md           # Shared synthesis prompt template (language injected)
  03_schema_self_correction.md      # 1-shot schema repair prompt
  04_harness_repair.md              # Static-diagnostic repair prompt
references/kb/
  python/                           # Migrated from references/atheris_kb/
  c_cpp/                            # libFuzzer / AFL++ / FuzzedDataProvider.h rules & examples
  rust/                             # cargo-fuzz / arbitrary / LibAFL rules & examples
  go/                               # testing.F rules & examples
  js_ts/                            # Jazzer.js rules & examples
src/fuzzer_llm/
  __init__.py
  system_config.py                  # Provider routing, model_type="chat", max_tokens=6144
  cost_tracker.py
  logging_config.py
  pipeline_events.py
  prompt_loader.py
  main_pipeline_orchestrator.py     # Zero-execution orchestrator
  cli/
    app.py                          # Typer app: fuzz, view, doctor, rank
    fuzz_cmd.py                     # --lang, --engine, --all-targets, --min-score, --limit, -r
    rank_cmd.py                     # 0-token repo scan & target_ranking.json / target_report.md
    view_cmd.py
    doctor_cmd.py                   # Reports installed optional checkers without failing
    resume.py                       # Atomic JSON checkpoints & manifest
  ingestion/
    scanner.py                      # Multi-language file discovery & language detection
    ckg_builder.py                  # tree-sitter Code Knowledge Graph + caller/test usage miner
    filters.py                      # Hard-reject rules (__main__, tests, getters, server loops)
    ranker.py                       # Deterministic 0-token priority_score & target_report.md
    dspy_target_router.py           # Optional LLM strategy router (heuristic default)
  ir/
    harness_spec.py                 # Language-agnostic HarnessSpec + per-lang literal types
    static_checks.py                # StaticCheckStep, StaticCheckResult, StaticAuditReport
  kb/
    kb_loader.py                    # Pure-Python Okapi BM25 loader scoped by references/kb/<lang>/
  synthesis/
    dspy_harness_synthesizer.py     # Single-turn dspy.Predict + 1-shot schema correction
  verification/
    static_engine.py                # Runs backend static_check_chain() (ZERO target execution)
    regression_guard.py             # Language-agnostic anti-weakening guard
    dspy_harness_repair.py          # Single-turn DSPy repair from static diagnostics
    repair_loop.py                  # SHA-256 cycle detection + temp bump + max_repairs cap
  export/
    bundle_exporter.py              # Writes harness, build.sh, run.sh, manifest, seeds, dict, reports
    trajectory_exporter.py          # metadata_index.json, static_checks.json, repair_history.json
  backends/
    base.py                         # LanguageBackend Protocol + BackendRegistry
    python/                         # M15: Atheris static-only backend
    c_cpp/                          # M16: C/C++ libFuzzer & AFL++ backend
    rust/                           # M17: Rust cargo-fuzz / LibAFL backend
    go/                             # M18: Go testing.F backend
    js_ts/                          # M19: JS/TS Jazzer.js backend
  visualizer/
    server.py                       # O(1)-RAM aiohttp + SSE visualizer
    static/                         # Modular JS (<400 lines/file), HTML, CSS
tests/                              # >=85% coverage, 0 network, 0 target execution
eval_benchmark/                     # M21 (OPTIONAL): standalone user-run external eval harness
```

---

## 3. Dependency Graph

```mermaid
flowchart TD
    M12["M12: Rename, archive & static-only core"] --> M13["M13: Multi-lang CKG, caller/test mining & priority ranker"]
    M12 --> M14["M14: Language-agnostic IR, backend registry & bundle exporter"]
    M13 --> M15["M15: Python static backend (Atheris)"]
    M14 --> M15
    M15 --> M16["M16: C & C++ backend (libFuzzer / AFL++)"]
    M15 --> M17["M17: Rust backend (cargo-fuzz / LibAFL)"]
    M15 --> M18["M18: Go backend (testing.F)"]
    M15 --> M19["M19: JS & TS backend (Jazzer.js)"]
    M16 --> M20["M20: Visualizer, CLI polish, docs & PyPI release"]
    M17 --> M20
    M18 --> M20
    M19 --> M20
    M20 --> M21["M21 (Optional): Standalone external eval benchmark"]
```

*(Once `M15` defines the concrete reference pattern for a backend, `M16`, `M17`, `M18`, and `M19` can be fanned out in parallel across isolated worker worktrees!)*

---

## 4. Milestone Checklist

| ID | File | Scope | Status |
|---|---|---|---|
| `M12` | [`archive/M12_archive_rename_static_core.md`](archive/M12_archive_rename_static_core.md) | Rename to `fuzzerllm`/`src/fuzzer_llm/`, make `atheris` optional, bump `max_tokens=6144`, strip all target execution | `[x]` |
| `M13` | [`archive/M13_multilang_ckg_and_target_ranking.md`](archive/M13_multilang_ckg_and_target_ranking.md) | Multi-language `tree-sitter` CKG + caller/test usage mining + 0-token hard-rejecter + `priority_score` ranker + `--all-targets` | `[x]` |
| `M14` | [`archive/M14_ir_backends_static_engine_and_bundles.md`](archive/M14_ir_backends_static_engine_and_bundles.md) | `HarnessSpec` IR, `LanguageBackend` registry, per-lang offline KB loader, static-only repair loop, portable bundle exporter | `[x]` |
| `M15` | [`archive/M15_python_static_backend.md`](archive/M15_python_static_backend.md) | Python/Atheris static-only backend (11 AST rules, 21 FDP methods, deduped imports, `build.sh`/`run.sh`) | `[x]` |
| `M16` | [`archive/M16_c_cpp_backend.md`](archive/M16_c_cpp_backend.md) | C/C++ backend (`libFuzzer`/`AFL++`, ASan/UBSan, 16 verified LLVM `FuzzedDataProvider` methods, `clang -fsyntax-only`) | `[x]` |
| `M17` | [`archive/M17_rust_backend.md`](archive/M17_rust_backend.md) | Rust backend (`cargo-fuzz`/`arbitrary` + `LibAFL` scaffold, pure `tree-sitter-rust` static checks, zero `build.rs` exec) | `[x]` |
| `M18` | [`archive/M18_go_backend.md`](archive/M18_go_backend.md) | Go backend (`testing.F` primitive allowlist, `tree-sitter-go` + optional `gofmt -e`, zero `go test` exec) | `[x]` |
| `M19` | [`archive/M19_js_ts_backend.md`](archive/M19_js_ts_backend.md) | JS/TS backend (`Jazzer.js`, `tree-sitter-javascript`/`typescript` + optional `node --check`/`tsc --noEmit`) | `[x]` |
| `M20` | [`archive/M20_visualizer_cli_docs_and_release.md`](archive/M20_visualizer_cli_docs_and_release.md) | Multi-lang visualizer (`app.js` split <400 LOC), CLI polish, `README.md`, warning cleanup, PyPI `fuzzerllm` + deprecation redirect | `[x]` |
| `M21` | [`M21_external_eval_benchmark.md`](M21_external_eval_benchmark.md) | **Optional** standalone user-run benchmark in `eval_benchmark/` (not imported by `fuzzer_llm`) | `[ ]` |
| `M22` | [`M22_end_to_end_multilang_pipeline.md`](M22_end_to_end_multilang_pipeline.md) | Wire `fuzzerllm fuzz` end-to-end across all 7 langs + local-LLM hardening loop across 10 real OSS repos | `[x]` |
| `M23` | [`M23_machine_agnostic_provider_config.md`](M23_machine_agnostic_provider_config.md) | Strip all hardcoded personal hosts/IPs/keys (`ananke`, `nyx`, `local-ai-dash`); add `--api-base`/`--api-key` | `[x]` |
| `M24` | [`M24_thinking_control_and_compact_prompts.md`](M24_thinking_control_and_compact_prompts.md) | Add `--disable-thinking`/`--reasoning-effort` and compact prompts for local reasoning models | `[x]` |
| `M25` | [`M25_emitter_import_normalization.md`](M25_emitter_import_normalization.md) | Normalize bare `extra_imports` across C/C++, Rust, Go, JS/TS emitters (+ Go package fix, Jazzer.js auto-import) | `[x]` |
| `M26` | [`M26_semantic_oracles_and_context_grounding.md`](M26_semantic_oracles_and_context_grounding.md) | Rust `crate::`/fmt-arg rules, Jazzer.js FDP allowlist+arity, C++ header-dir+ctor grounding, Go real pkg name | `[x]` |
| `M27` | [`M27_validator_and_header_precision.md`](M27_validator_and_header_precision.md) | Brace-aware Go `seed_arity_match`, Rust `undeclared_unstructured`, C++ repo `rglob` header lookup | `[x]` |
| `M28` | [`M28_final_emitter_and_model_sweep.md`](M28_final_emitter_and_model_sweep.md) | Python bare `extra_imports` normalization + JS/TS duplicate target/FDP import guard + final multi-model sweep | `[x]` |
| `M29` | [`M29_constraints_and_dict_miner.md`](M29_constraints_and_dict_miner.md) | 0-token OSS-Fuzz-Gen constraint/lifecycle/round-trip analyzer + AST `fuzz.dict` token miner | `[x]` |
| `M30` | [`M30_quartetfuzz_quality_scorer.md`](M30_quartetfuzz_quality_scorer.md) | QuartetFuzz 4-principle `harness_quality_score` (P1-P4) + Go `t.Skip` warning | `[x]` |
| `M31` | [`M31_oracle_modes_and_ossfuzz_bundle.md`](M31_oracle_modes_and_ossfuzz_bundle.md) | `--oracle-mode`, merged mined dict, `reports/quality_score.json` & OSS-Fuzz static scaffold | `[x]` |
| `M32` | [`M32_hard_oss_stress_test.md`](M32_hard_oss_stress_test.md) | 10-OSS-repo hard stress test (`simpleini`, `python-semver`, `gjson` + TS) across 4 local models | `[x]` |
| `M33` | - | Emitter hygiene (`textwrap.dedent`, Go unused import stripper, C++ typedef fallback) | `[x]` |
| `M34` | - | OSS-Fuzz pack (`Dockerfile`, `build.sh`, `project.yaml`, `summary_card.md`) & run `SUMMARY.md` | `[x]` |
| `M35` | - | Visualizer multi-lang bundle fix + `quality.js` P1-P4 panel & OSS-Fuzz preview | `[x]` |
| `M36` | - | Round 9 stress test (`picohttpparser`, `httparse`, `cjson-rt`, `python-semver-x2`) | `[x]` |
| `M37` | [`M37_corpus_seed_generator.md`](M37_corpus_seed_generator.md) | Format-aware 0-token corpus seed generator (local model built) | `[x]` |
| `M38` | [`M38_differential_oracle_verifier.md`](M38_differential_oracle_verifier.md) | Static oracle strength & anti-tautology auditor (local model built) | `[x]` |
| `M39` | [`M39_cpp_macro_context.md`](M39_cpp_macro_context.md) | Header-only C++ macro/template/call-site context extractor (local model built) | `[x]` |
| `M40` | [`M40_wire_m37_m39_pipeline.md`](M40_wire_m37_m39_pipeline.md) | Wire `M37`-`M39` into `multilang_pipeline.py` (local model patched) | `[x]` |
| `M41` | [`M41_sarif_loader.md`](M41_sarif_loader.md) | SARIF 2.1.0 importer & sink prioritizer (`sarif_loader.py`) | `[x]` |
| `M42` | [`M42_blocker_analyzer.md`](M42_blocker_analyzer.md) | Fuzz Introspector-style static blocker analyzer (`blocker_analyzer.py`) | `[x]` |
| `M43` | [`M43_sink_scanner.md`](M43_sink_scanner.md) | Multi-lang dangerous sink scanner (`sink_scanner.py`) | `[x]` |
| `M44` | [`M44_sarif_exporter.md`](M44_sarif_exporter.md) | SARIF 2.1.0 exporter (`sarif_exporter.py`, NYX built) | `[x]` |
| `M45` | [`M45_tests_m41_m44.md`](M45_tests_m41_m44.md) | Unit tests for `M41`-`M44` (`tests/test_m41_m44.py`, NYX built) | `[x]` |
| `M46` | [`M46_corpus_deduper.md`](M46_corpus_deduper.md) | SHA-256 + 3-byte Jaccard static corpus deduplicator (`corpus_deduper.py`) | `[x]` |
| `M47` | [`M47_ci_templates.md`](M47_ci_templates.md) | ClusterFuzzLite & GitLab CI pack (`ci_templates.py`) | `[x]` |
| `M48` | [`M48_libafl_scaffold.md`](M48_libafl_scaffold.md) | AFL++ CmpLog & LibAFL scaffold (`libafl_scaffold.py`) | `[x]` |
| `M49` | [`M49_false_crash_guard.md`](M49_false_crash_guard.md) | Static false-positive crash guard (`false_crash_guard.py`, 100% cov) | `[x]` |
| `M50` | [`M50_tests_m46_m49.md`](M50_tests_m46_m49.md) | Unit tests for `M46`-`M49` (`tests/test_m46_m49.py`, 29 tests) | `[x]` |
| `M51` | [`M51_reachability.md`](M51_reachability.md) | Call-graph BFS reachability & complexity scorer (`reachability.py`) | `[x]` |
| `M52` | [`M52_repro_packager.md`](M52_repro_packager.md) | Deterministic SHA-256 checksums & `reproduce.md` (`repro_packager.py`) | `[x]` |
| `M53` | [`M53_audit_cmd.md`](M53_audit_cmd.md) | `fuzzerllm audit <run_dir>` CLI subcommand (`audit_cmd.py`) | `[x]` |
| `M54` | [`M54_diff_cmd.md`](M54_diff_cmd.md) | `fuzzerllm diff <run_a> <run_b>` CLI subcommand (`diff_cmd.py`) | `[x]` |
| `M55` | [`M55_tests_m51_m54.md`](M55_tests_m51_m54.md) | Unit tests for `M51`-`M54` (`tests/test_m51_m54.py`) | `[x]` |
| `M56` | [`M56_html_report.md`](M56_html_report.md) | Standalone offline XSS-escaped HTML report (`html_report.py`, NYX built) | `[x]` |
| `M56b` | [`M56b_oss_fuzz_compliance.md`](M56b_oss_fuzz_compliance.md) | Strict Google OSS-Fuzz PR compliance validator (`oss_fuzz_compliance.py`) | `[x]` |
| `M57` | - | Wire `M41`-`M56b` into `app.py`, `fuzz_cmd.py`, `multilang_pipeline.py` (local model patched) | `[x]` |
| `M58` | [`M58_tests_m56_m57.md`](M58_tests_m56_m57.md) | Integration tests for HTML report, OSS-Fuzz compliance & CLI (`test_m56_m57.py`, NYX built) | `[x]` |
| `M59` | - | Round 10 live sweep (`pico`, `cjson`, `httparse` `q=100.0`, `gjson`, `audit`, `diff`, `compliant: true`) | `[x]` |
| `M60` | - | 60-milestone capstone gate: `337 passed`, `86.27%` cov, `ruff`, `JS`, `doctor`, wheel `133` files, audits `CLEAN` | `[x]` |
| `M61`-`M66` | [`M61_prompt_triage_agnostic.md`](M61_prompt_triage_agnostic.md) .. [`M66_prompt_tests.md`](M66_prompt_tests.md) | Language-agnostic prompts (`01..04*.md`), `render_prompt()`, `prompt_loader.py` & `test_m61_m66.py` | `[x]` |
| `M67`-`M74` | [`M67_kotlin_swift_ir_scanner_ckg.md`](M67_kotlin_swift_ir_scanner_ckg.md) .. [`M74_kotlin_swift_tests.md`](M74_kotlin_swift_tests.md) | Kotlin (`jazzer-jvm`) & Swift (`libfuzzer`) backends, pure-Python CKG, KBs, fixtures, OSS-Fuzz compliance & tests | `[x]` |
| `M75`-`M83` | [`M75_focus_python.md`](M75_focus_python.md) .. [`M83_focus_swift.md`](M83_focus_swift.md) | Dedicated deep static validator hardening across all 9 languages (Python, C, C++, Rust, Go, JS, TS, Kotlin, Swift) | `[x]` |
| `M84`-`M91` | [`M84_grammar_extractor.md`](M84_grammar_extractor.md) .. [`M88_grammar_dict.md`](M88_grammar_dict.md) | Grammar extractor, LPM proto schema/stub, AFL++ custom mutators, Gramatron automaton, structured dict & `test_m84_m91.py` | `[x]` |
| `M92`-`M98` | - | Crash stack parser, LCS deduper, Markdown/ClusterFuzz reports, `fuzzerllm triage` CLI & `test_m92_m98.py` | `[x]` |
| `M99`-`M104` | - | Directed call-graph distances, bypass hints, stateful API sequence graph, AFLGo/LibAFL export & `test_m99_m104.py` | `[x]` |
| `M105`-`M110` | - | `fuzzerllm oss-fuzz-export` CLI, ClusterFuzzLite PR/batch/coverage CI templates, `build.sh` linter, build indexers & `test_m105_m110.py` | `[x]` |
| `M111`-`M114` | - | Visualizer `/api/compliance`, `/api/summary`, Kotlin/Swift resolution, zero-`innerHTML` `insights.js`, CSS badges & `test_m111_m114.py` | `[x]` |
| `M116`-`M119` | - | Round 11-12 cross-machine 9-language live sweep (`kotlin-semver`, `tinycsv` + 7 core repos) & `corpus_deduper` `None` fix | `[x]` |
| `M120a` | [`M120a_structure_and_code_quality_cleanup.md`](M120a_structure_and_code_quality_cleanup.md) | Pre-triage `src/fuzzer_llm/` cleanup (`py.typed`, `__version__` sync, strict Ruff `E,F,I,UP,B,SIM`, legacy-vs-canonical docs, `ARCHITECTURE.md`, `pipeline_reporting.py`, `pipeline_helpers.py`) | `[x]` |
| `M120` | - | Final host triage & 120-milestone capstone gate (`384 passed`, `87%` cov, strict Ruff, JS, `doctor`, wheel, grep audits) | `[x]` |
| `M121` | [`M121_sandbox_policy_and_detector.md`](M121_sandbox_policy_and_detector.md) | Tiered sandbox policy, detector (`incus`/`docker`/`podman`/`bwrap`/`rlimit`), OS install guide & scrubbed env | `[x]` |
| `M122` | [`M122_smoke_runner_and_feedback.md`](M122_smoke_runner_and_feedback.md) | Bounded sandboxed smoke-fuzz runner & libFuzzer/Atheris output parser (`SmokeResult`) | `[x]` |
| `M123` | [`M123_runtime_repair_loop.md`](M123_runtime_repair_loop.md) | Runtime failure diagnosis, crash-vs-defect classifier & repair prompt formatter | `[x]` |
| `M124` | [`M124_verify_cli_and_danger_flag.md`](M124_verify_cli_and_danger_flag.md) | `fuzzerllm verify` CLI & opt-in `--dangerously-execute-created-code` flag | `[x]` |
| `M125` | [`M125_cross_lang_soundness_a.md`](M125_cross_lang_soundness_a.md) | Cross-language static soundness hardening for C/C++ & Rust | `[x]` |
| `M126` | [`M126_cross_lang_soundness_b.md`](M126_cross_lang_soundness_b.md) | Cross-language static soundness hardening for Go, JS/TS, Kotlin & Swift | `[x]` |
| `M127` | [`M127_provider_cost_tracking.md`](M127_provider_cost_tracking.md) | Accurate Nous/DeepSeek/Haiku/Luna/Kimi pricing fallback & `unpriced_calls` tracking | `[x]` |
| `M128` | [`M128_coverage_prompt_mutation.md`](M128_coverage_prompt_mutation.md) | PromptFuzz-inspired coverage-guided prompt mutation & dict harvester | `[x]` |
| `M129` | [`M129_wave_a_tests.md`](M129_wave_a_tests.md) | Wave A unit + real `bwrap` sandbox integration tests | `[x]` |
| `M130` | [`M130_wave_a_live_gate.md`](M130_wave_a_live_gate.md) | Wave A host triage & live `fuzzerllm verify` gate on real `sqlparse` bundles | `[x]` |
| `M131` | [`M131_wire_grammar_and_bypass_hints.md`](M131_wire_grammar_and_bypass_hints.md) | Wire `grammar_extractor`, `grammar_dict` & `bypass_hints` via `target_intel.py` | `[x]` |
| `M132` | [`M132_wire_stateful_sequences.md`](M132_wire_stateful_sequences.md) | Wire `stateful_graph` lifecycle call-order hints via `sequence_context.py` | `[x]` |
| `M133` | [`M133_wire_directed_fuzzing.md`](M133_wire_directed_fuzzing.md) | Wire `directed_distance` & `directed_export` via `directed_runner.py` | `[x]` |
| `M134` | [`M134_wire_mutators_and_scaffolds.md`](M134_wire_mutators_and_scaffolds.md) | Wire CmpLog, LibAFL, LPM proto & Gramatron via `power_pack.py` | `[x]` |
| `M135` | [`M135_wire_runtime_repair_loop.md`](M135_wire_runtime_repair_loop.md) | PromptFuzz-inspired closed-loop runtime smoke-repair (`smoke_repair.py`) | `[x]` |
| `M136` | [`M136_wave_b_tests.md`](M136_wave_b_tests.md) | Unit & integration tests for all Wave B wired modules | `[x]` |
| `M137` | [`M137_known_bug_benchmark.md`](M137_known_bug_benchmark.md) | Standalone `eval_benchmark/` with seeded real parser/state bugs + runner | `[x]` |
| `M138` | [`M138_verify_repair_cli.md`](M138_verify_repair_cli.md) | Wire closed-loop smoke repair into `fuzzerllm verify --repair` | `[x]` |
| `M139` | [`M139_visualizer_verify_and_compare.md`](M139_visualizer_verify_and_compare.md) | Surface `smoke_verify`, `power_pack/` & `/api/smoke-summary` in visualizer | `[x]` |
| `M140` | [`M140_real_cve_c_benchmark.md`](M140_real_cve_c_benchmark.md) | Standalone C memory-safety benchmark target (`buggy_packet.c/.h`) | `[x]` |
| `M141` | [`M141_crash_minimizer_and_validator.md`](M141_crash_minimizer_and_validator.md) | `FalseCrashReducer` crash validator, deduper, C/Python harness-assert FP guard & `bwrap` minimizer (`crash_validator.py`) | `[x]` |
| `M142` | [`M142_uncovered_branch_analyzer.md`](M142_uncovered_branch_analyzer.md) | PromeFuzz-style stdlib `sys.settrace` uncovered-line analyzer inside `bwrap` (`uncovered_lines.py`) | `[x]` |
| `M143` | [`M143_g2fuzz_seed_generator.md`](M143_g2fuzz_seed_generator.md) | G2FUZZ AST-checked pure-stdlib seed generator executed inside zero-network `bwrap` (`seed_synth.py`) | `[x]` |
| `M144` | [`M144_evolutionary_harness_loop.md`](M144_evolutionary_harness_loop.md) | Champion-preserving evolutionary coverage loop writing `reports/evolution_history.json` (`evolve_loop.py`) | `[x]` |
| `M145` | [`M145_evolve_and_minimize_cli.md`](M145_evolve_and_minimize_cli.md) | `fuzzerllm evolve [--g2fuzz-seeds]` CLI (`evolve_cmd.py`) + `fuzzerllm verify --minimize-crashes` | `[x]` |
| `M146` | [`M146_local_model_synth_reliability.md`](M146_local_model_synth_reliability.md) | `lm.history` `reasoning_content` recovery, direct JSON fallback on empty/null DSPy errors & `max_tokens=16384` for reasoning models | `[x]` |
| `M147` | [`M147_visualizer_runtime_truth.md`](M147_visualizer_runtime_truth.md) | Visualizer runtime-truth KPIs (`cov-pass`, execs, bugs, blind), `crash_validation`, `evolution_history` & `power_pack/` cards | `[x]` |
| `M148` | [`M148_fake_definition_guard.md`](M148_fake_definition_guard.md) | `HarnessAgent` fake-definition & mock guard across Python/C/C++/Rust/Go/JS/TS (`fake_def_guard.py`) | `[x]` |
| `M149` | [`M149_runtime_run_comparator.md`](M149_runtime_run_comparator.md) | Runtime-truth run comparator & `fuzzerllm compare` CLI (`run_compare.py`, `compare_cmd.py`) | `[x]` |
| `M150` | [`M150_js_and_rust_smoke_adapters.md`](M150_js_and_rust_smoke_adapters.md) | Zero-network `bwrap` JS (`node`) & Rust (`rustc`) smoke adapters (`js_rust_smoke.py`) | `[x]` |
| `M151` | [`M151_evolve_c_cpp_support.md`](M151_evolve_c_cpp_support.md) | C/C++ `libFuzzer+ASan+UBSan` support + `check_fake_definitions` in `fuzzerllm evolve` | `[x]` |
| `M152` | [`M152_wave_f_oss_sweep.md`](M152_wave_f_oss_sweep.md) | Live OSS sweep (`cjson` 4/4, `inih` 2/4 + FP catch, `json5` 2/4 in `bwrap`) | `[x]` |
| `M153` | [`M153_sandbox_auto_probe.md`](M153_sandbox_auto_probe.md) | `select_sandbox("auto")` usability probe preferring working `bwrap` over uninitialized containers | `[x]` |
| `M155` | - | `SynapseFlow` C/C++/Python lifecycle hygiene guard (`init_sequence_guard.py`) | `[x]` |
| `M156` | - | Strict Google OSS-Fuzz PR reproducibility linter (`oss_fuzz_linter.py`) | `[x]` |
| `M157` | - | `fuzzerllm lint-oss-fuzz` CLI combining `oss_fuzz_linter` + `init_sequence_guard` (`lint_cmd.py`) | `[x]` |
| `M158` | - | C/C++ linker stderr diagnostics for missing `-lm`/`-lpthread`/`-lz`/`-ldl` (`c_link_diag.py`) | `[x]` |
| `M159` | - | Pure-stdlib seed corpus entropy & duplicate scorer (`seed_quality.py`) | `[x]` |
| `M160` | - | C/C++ library source filter handling `int CJSON_CDECL main(...)` & `/tests/`/`/unity/` (`c_source_filter.py`) | `[x]` |
| `M161` | - | Reusable C/C++ compile argv & `-lm` retry helper wired into `smoke_runner` + `crash_validator` (`c_compile_helper.py`) | `[x]` |
| `M162` | - | Traversal-safe JS relative `require()` rewriter wired into `js_rust_smoke` (`js_bundle_resolver.py`) | `[x]` |
| `M163` | - | Offline `@jazzer.js/core` `FuzzedDataProvider` shim in `bwrap` (`jazzer_js_shim.py`; took `json5` to `3/4`) | `[x]` |
| `M164` | - | Run-level seed corpus entropy & duplicate aggregator (`corpus_summary.py`) | `[x]` |
| `M165` | - | `fuzzerllm corpus-health` CLI reporting entropy, uniqueness & G2FUZZ recommendations (`corpus_cmd.py`) | `[x]` |
| `M166` | - | Unified zero-exec bundle audit combining fake-def, lifecycle, OSS-Fuzz PR & corpus checks (`harness_audit.py`) | `[x]` |
| `M167` | - | Bulk OSS-Fuzz `project.yaml` contact/CC patcher for PR prep (`oss_fuzz_contact.py`) | `[x]` |
| `M168` | - | `fuzzerllm audit-bundles` & `fuzzerllm set-contact` CLI subcommands (`pr_prep_cmd.py`) | `[x]` |
| `M169` | - | Rust `fuzz/fuzz_targets/*.rs` verification detection + live `rust-semver` `4/4` `bwrap` check | `[x]` |
| `M171` | - | Post-Wave-I `sqlparse` verification (`5/5 passed_with_cov`, `0 blind`, `494,944` execs) | `[x]` |
| `M172` | - | SARIF 2.1.0 exporter for verified `CrashValidation` findings (`crash_to_sarif.py`) | `[x]` |
| `M173`-`M179` | [`M173_M196_PLAN.md`](M173_M196_PLAN.md) | Build-system parity: detector, zero-net `bwrap` CMake/Meson/Make builder, `compile_commands.json` parser, static `.a` linker, CMake repair, `fuzzerllm build` | `[x]` |
| `M180`-`M191` | [`M173_M196_PLAN.md`](M173_M196_PLAN.md) | Full 9-language Atheris-grade coverage: Rust (`cargo-fuzz`), Go (`go test -fuzz`), JS/TS (`@jazzer.js/core`), Kotlin (Jazzer), Swift (`swiftc`), deep KBs, cross-lang CLI wiring & tests | `[x]` |
| `M192`-`M196` | [`M173_M196_PLAN.md`](M173_M196_PLAN.md) | Live sanitized `bwrap` proofs (`cjson`, `inih`, `simpleini`), real `godotenv` HEAD panic PoC + SARIF, 4-subagent parallel audit remediation (`590/590` green) | `[x]` |
| `M200`-`M204` | [`arena/WAVE1_M200_M204_CORE.md`](arena/WAVE1_M200_M204_CORE.md) | **Arena Wave 1 (`arena-core`):** Cargo workspace, manifest/protocol schemas, bundled SQLite replay/diff store, ring-buffer/plateau/anomaly engine, crash parser/dedup/hex slicer | `[x]` |
| `M205`-`M210` | [`arena/WAVE2_M205_M210_RUNNER_ENGINES.md`](arena/WAVE2_M205_M210_RUNNER_ENGINES.md) | **Arena Wave 2 (`arena-runner`):** Zero-net `bwrap` pool + `tokio` scheduler, all 9 language adapters + AFL++ StatsD UDP parser, Multi-Sanitizer Ensemble corpus sync | `[x]` |
| `M211`-`M214` | [`arena/WAVE3_M211_M214_OSSFUZZ_ENGINE.md`](arena/WAVE3_M211_M214_OSSFUZZ_ENGINE.md) | **Arena Wave 3 (OSS-Fuzz Engine):** Live coverage + Fuzz Introspector Blocker overlay, Corpus/Dict/cmin manager, Crash Replay/Minimize/Git Bisect, Python `arena-bridge` AI Boost | `[x]` |
| `M215`-`M217` | [`arena/WAVE4_M215_M217_SERVER_AND_CLI.md`](arena/WAVE4_M215_M217_SERVER_AND_CLI.md) | **Arena Wave 4 (`arena-server` + CLI):** `axum` REST + 5 Hz WS hub, `--dangerously-execute-created-code` Rust gate, Bearer/WS auth, `rust-embed`, `fuzzerllm arena` & `fuzz --dashboard` | `[x]` |
| `M218`-`M223` | [`arena/WAVE5_M218_M223_WEB_UI.md`](arena/WAVE5_M218_M223_WEB_UI.md) | **Arena Wave 5 (`arena/web/`):** Red/Black 60fps Vite+React+TS+Tailwind+`uPlot`+`ECharts` Command Center, Introspector Heatmap, Crash War Room, Corpus Workbench, ANSI Console & Boost Drawer | `[x]` |
| `M224`-`M225` | [`arena/WAVE6_M224_M225_E2E_TRIAGE.md`](arena/WAVE6_M224_M225_E2E_TRIAGE.md) | **Arena Wave 6 (V1 Proof & Triage):** Single-binary release embed + live multi-core `bwrap` E2E (`cjson`/Atheris/`godotenv`) + Stage-2 `local-orch triage` 4-subagent parallel audit | `[x]` |
| `M226`-`M232` | [`arena/WAVE7_M226_M232_DISTRIBUTED_PHASE2.md`](arena/WAVE7_M226_M232_DISTRIBUTED_PHASE2.md) | **Arena Phase 2 (`arena-agent`):** Distributed multi-host Linux `bwrap` agents, Hub<->Agent WS heartbeat/failover, SHA-256 tar-slip-safe bundle sync, cross-host corpus gossip, Fleet UI, Phase-2 triage | `[x]` |
| `M233`-`M242` | [`WAVE8_WAVE9_M233_M242.md`](WAVE8_WAVE9_M233_M242.md) | **Waves 8-9:** Differential patch verifier, semantic oracle checks, PR diff fuzzer, CIFuzz pack, stateful sequence fuzzer & Rust audit | `[x]` |
| `M243`-`M255` | [`WAVE10_M243_M248_SOTA_ENGINE.md`](WAVE10_M243_M248_SOTA_ENGINE.md) · [`WAVE11_M249_M256_SOTA_ARENA_AND_SOLVER.md`](WAVE11_M249_M256_SOTA_ARENA_AND_SOLVER.md) | **Waves 10-11:** Introspector blockers, cross-target bug transfer, grammar seeds, crash clustering, CI gate, live monitor, diff oracle, coverage feedback & benchmark suite | `[x]` |
| `M257`-`M278` | [`WAVE12_M257_M262_SOTA_INTELLIGENCE.md`](WAVE12_M257_M262_SOTA_INTELLIGENCE.md) .. [`WAVE15_M275_M278_READINESS_AND_REGRESSION.md`](WAVE15_M275_M278_READINESS_AND_REGRESSION.md) | **Waves 12-15:** Harness grader, seed bank, campaign health, corpus minimizer, readiness checker, regression test synthesizer, SQLite campaign diff & E2E showcase | `[x]` |
| `M279`-`M366` | [`WAVE16_24_SOTA_SUITE.md`](WAVE16_24_SOTA_SUITE.md) | **Waves 16-25:** 35-path (36-op) full-stack Arena SOTA expansion, 93 CLIs, C11 custom mutators, live 3-way ablation & 5-target benchmarks, AFL++ planner, branch seed & concolic CRC32 solver, greedy set-cover cmin, dual-binary patch verifier, seed lineage DAG, Mann-Whitney U + A12 evaluator, adaptive operator bandit, 9-lang OSS-Fuzz pack, SARIF PR bot & live `bwrap` proofs | `[x]` |
| `M256` | [`WAVE16_24_SOTA_SUITE.md`](WAVE16_24_SOTA_SUITE.md) | **Final Release Gate:** 4-subagent parallel audit remediation (Rust security/sandbox/concurrency, React/TS wire parity, Python security/CLI, test hardening), release rebuild & 100% green Rust (`252/252`) / TS / Python (`972/972`, 0 skips) / live-`bwrap` gate | `[x]` |
| `M367`-`M372` | [`arena_v2/WAVE1_M367_M372_LIVE_BACKEND_FIDELITY.md`](arena_v2/WAVE1_M367_M372_LIVE_BACKEND_FIDELITY.md) | **Arena v2 Wave 1 (Live Backend Fidelity):** PID-prefixed ASan/UBSan crash parsing + 200-line tail, live `campaign.state` & `unique_crashes` KPI sync, multi-slot worker IDs, `.venv` Python Atheris `bwrap` runner, real source lines in coverage overlay | `[x]` |
| `M373`-`M380` | [`arena_v2/WAVE2_M373_M380_QUEUE_AND_BATCH_SCHEDULER.md`](arena_v2/WAVE2_M373_M380_QUEUE_AND_BATCH_SCHEDULER.md) | **Arena v2 Wave 2 (Queue & Batch Scheduler):** SQLite persistent Queue, 9-lang folder scanner, bounded `bwrap` build pool, live folder watcher, Fair Time-Slice / UCB1 / Manual Pin core rotation, safe server folder picker & CLI `--watch` | `[x]` |
| `M381`-`M385` | [`arena_v2/WAVE3_M381_M385_BYOK_AND_SEED_SYNTHESIS_API.md`](arena_v2/WAVE3_M381_M385_BYOK_AND_SEED_SYNTHESIS_API.md) | **Arena v2 Wave 3 (BYOK & Seed Synthesis API):** Murmur-style BYOK provider registry & secret-safe tester, unified 4-engine Seed Synthesis (`Branch Magic`, `Concolic CRC32`, `Grammar Mining`, `LLM G2FUZZ`) + auto-recommend + WS progress | `[x]` |
| `M386`-`M391` | [`arena_v2/WAVE4_M386_M391_DESIGN_SYSTEM_AND_SHELL_V2.md`](arena_v2/WAVE4_M386_M391_DESIGN_SYSTEM_AND_SHELL_V2.md) | **Arena v2 Wave 4 (Anti-Slop Design System & Shell):** Radix UI + Lucide + TanStack Table, Murmur Pure OLED & Subtle Liquid Glass tokens, 3-layer contextual help + `match-my-writing-style` glossary, top tabs + collapsible left Workspace Batch Rail + Logs drawer | `[x]` |
| `M392`-`M399` | [`arena_v2/WAVE5_M392_M399_VIEWS_V2_OVERHAUL.md`](arena_v2/WAVE5_M392_M399_VIEWS_V2_OVERHAUL.md) | **Arena v2 Wave 5 (All 8 Views & Synced Charts):** Synced `uPlot` crosshairs + crash pins + token `ECharts`, complete rebuild of `Overview`, `Queue`, `Seed Synthesis`, `Crashes`, `Coverage`, `Corpus`, `Compare`, and `Nodes` with cross-tab jump workflow | `[x]` |
| `M400`-`M406` | [`arena_v2/WAVE6_M400_M406_ANTI_SLOP_VISUAL_GATE_AND_RELEASE.md`](arena_v2/WAVE6_M400_M406_ANTI_SLOP_VISUAL_GATE_AND_RELEASE.md) | **Arena v2 Wave 6 (Anti-Slop Gate & Visual Sign-Off):** Automated copy/style/hex lint gate, worker style guide, headless Brave `1440x900` screenshot audit in Glass & OLED modes, visual polish pass, live E2E proof & release gate | `[x]` |
| `M407`-`M412` | [`arena_v3/WAVE1_M407_M412_BACKEND_DIAGNOSTICS_COVERAGE_AND_MODELS.md`](arena_v3/WAVE1_M407_M412_BACKEND_DIAGNOSTICS_COVERAGE_AND_MODELS.md) | **Arena v3 Wave 1 (Diagnostics, Reliability, Coverage & Model APIs):** Redacted JSONL diagnostics + client error endpoint, live SQLite flush, `atheris.rs` dict & crash capability prechecks, Local Host in Fleet, All Targets Coverage/Corpus + per target telemetry, bounded `bwrap` coverage & live `/v1/providers/{id}/models` | `[x]` |
| `M413`-`M418` | [`arena_v3/WAVE2_M413_M418_RUST_GLASS_OPTICS_AND_SHELL.md`](arena_v3/WAVE2_M413_M418_RUST_GLASS_OPTICS_AND_SHELL.md) | **Arena v3 Wave 2 (`rust-glass` Optics & Global Rail Shell):** Port `MasterKPG/rust-glass` smoked refraction & specular rim curves to CSS/SVG, deep obsidian ribbon backdrop, drop Solid OLED & OLED white, compact hover tooltips, pinned `ALL` floating rail & Diagnostics tab in LogsDrawer | `[x]` |
| `M419`-`M426` | [`arena_v3/WAVE3_M419_M426_VIEWS_GLOBAL_SCOPE_AND_MODELS.md`](arena_v3/WAVE3_M419_M426_VIEWS_GLOBAL_SCOPE_AND_MODELS.md) | **Arena v3 Wave 3 (Global Scope & Plain English Views):** Single Left Rail scope across all 8 views, All Targets Coverage Matrix & Unified Corpus, searchable live Model Combobox + Trace Inspector in Seed Synthesis, capability aware Crash Inspector, Target vs Target Compare & Local Host Nodes | `[x]` |
| `M427`-`M431` | [`arena_v3/WAVE4_M427_M431_ACTION_TESTS_AND_SECURITY_AUDIT.md`](arena_v3/WAVE4_M427_M431_ACTION_TESTS_AND_SECURITY_AUDIT.md) | **Arena v3 Wave 4 (Action Tests & Security Hardening):** Live diagnostics/models/global scope/coverage/security test suites + 4 angle security & code safety audit remediation + OpenAPI/anti slop contract update | `[x]` |
| `M432`-`M436` | [`arena_v3/WAVE5_M432_M436_VISUAL_AUDIT_AND_RELEASE.md`](arena_v3/WAVE5_M432_M436_VISUAL_AUDIT_AND_RELEASE.md) | **Arena v3 Wave 5 (Visual/Interactive Audit & Live Release):** Upgraded headless Brave `1440x900` visual + interactive action verification, polish pass, docs sync, full release gate & live 3 language showcase relaunch | `[x]` |
| `M437`-`M440` | [`arena_v3/WAVE6_M437_M440_MURMUR_DOGFOOD_AND_CRASH_REPORTS.md`](arena_v3/WAVE6_M437_M440_MURMUR_DOGFOOD_AND_CRASH_REPORTS.md) | **Arena v3 Wave 6 (Murmur Dogfooding & External Crash Reports):** Read only ranking, harness synthesis, and live `bwrap` Arena v3 fuzzing against `Local-AI-Dash` (`murmur-core`, `murmur-daemon`), exporting verified crash advisories, SARIF, git bisect findings, and minimized PoCs into `~/Downloads/murmur-fuzz-reports/` while fixing any FuzzerLLM issues discovered | `[x]` |
| `M441`-`M465` | [`arena_v4_studio/ARENA_V4_STUDIO_MASTER_PLAN.md`](arena_v4_studio/ARENA_V4_STUDIO_MASTER_PLAN.md) | Arena v4 Unified Studio (Create + Arena 13-view shell, two-tier safety lock, live pipeline streaming) | `[x]` |
| `M466`-`M515` | [`sota_v5_research/SOTA_V5_MASTER_PLAN.md`](sota_v5_research/SOTA_V5_MASTER_PLAN.md) | Academic SOTA v5 core roadmap (M469-M470 deferred multi-PC rollout; M483/M490/M496/M498/M499/M504/M507 cut) | `[x]` |
| `M516`-`M723` | [`MASTER_EXECUTION_PLAN.md`](MASTER_EXECUTION_PLAN.md) | Academic and industry SOTA Waves F through AF (MOpt, RedQueen, Nautilus, AFL-cmin, STADS, Entropic, FairFuzz, Call-Seq, Exploitability SLA, SBOM, Signed Release Gate) | `[x]` |
| `M724`-`M741` | [`MASTER_EXECUTION_PLAN.md`](MASTER_EXECUTION_PLAN.md) | Wave AE cross-module 8-engine Rust E2E, 10-route Replay HTTP contract, zero-duplicate CLI registry gate, and Python SOTA E2E | `[x]` |

---

## 5. Local Worker Fleet Playbook (Lessons Verified During `M0`-`M11`)

When dispatching sandboxed Hermes workers via `coi` (`workers` profile):
1. **Always call `coi` from `~/.local/bin/coi`.** Never touch remote `IncusOS`.
2. **One file per brief:** Ananke `qwen4` (`Qwen4-35B-A3B`) is 5-10× faster than NYX Vulkan and handles single-file creation well when given **exact inline Pydantic/function signatures** and `--reasoning low --ignore-rules --max-turns 8..12`.
3. **Surgical patches only on NYX small models:** Use `nyx/MiMo-V2.6-Distill-Qwen-9B` or `nyx/LFM2.5-24B-A2B` for 1-3 line fixes, never greenfield test files.
4. **Delete stale partial drafts before re-dispatching:** Hermes refuses `write_file` overwrite on partially written files.
5. **Never assume a worker's diff is honest:** On host, always inspect `git diff` for fake stubs, `model_construct` shortcuts, swallowed exceptions, or skipped tests, then run the milestone's exact verification gate.
6. **Fresh `--max-turns`:** `--resume` inherits the original `--max-turns`; start a fresh call when raising the limit.
7. **Always leave host git clean before merging worktree branches.**

## 6. Known Host Toolchain Baseline (Verified 2026-12-24)

- Installed on host: `bwrap`, `clang`/`clang++`, `gcc`, `cmake`, `meson`, `ninja`, `cargo`, `rustc` (`1.100.1`) + `cargo-fuzz` + nightly, `go`, `node` (`v24.22.3`), `npm`, `tsc`, `@jazzer.js/core`, `java`/`kotlinc`, `atheris`.
- **Missing on host:** `swiftc` (optional; Swift backend & Arena Swift adapter gracefully report toolchain unavailable when absent).
- Every backend MUST treat external syntax-checker binaries as **optional** (`status="skipped_tool_missing"` when `shutil.which(...)` is `None`), and pure-Python `tree-sitter` / `ast` checks MUST always run regardless of host binaries.

## Arena v3 (M407-M440, Shipped)

Backend diagnostics, live provider model discovery, Python bwrap dynamic
coverage, rust-glass dark obsidian frosted surface, global Left Rail target
scope, capability-aware Crash Inspector, Murmur dogfooding (~/Downloads/
murmur-fuzz-reports/), and FuzzerLLM self-fuzzing are complete. See
[ARENA_V3_MASTER_PLAN.md](arena_v3/ARENA_V3_MASTER_PLAN.md),
[WAVE1](arena_v3/WAVE1.md) through [WAVE6](arena_v3/WAVE6.md).

## Arena v4 Unified Studio (M441-M465, Shipped)

See [ARENA_V4_STUDIO_MASTER_PLAN.md](arena_v4_studio/ARENA_V4_STUDIO_MASTER_PLAN.md).

## Academic SOTA Roadmap (M466-M741, Shipped; M469-M470 Deferred)

See [SOTA_V5_MASTER_PLAN.md](sota_v5_research/SOTA_V5_MASTER_PLAN.md).
