# Wave 14 Milestones (`M269`–`M274`): Corpus Minimization, Harness Quality Grader, 12-Format Valid Seed Bank, Stall/Leak Profiler & Arena Power-User UX

## Milestone Checklist
- [ ] **M269:** Dual-Mode Corpus Minimizer — Offline Set-Cover Distillation & Sandboxed `bwrap` libFuzzer `-merge=1` (`src/fuzzer_llm/verification/corpus_minimizer.py` + `tests/test_corpus_minimizer.py`)
- [ ] **M270:** Multi-Language Fuzz Harness Quality Grader (`0–100` / `A–F` Rubric across Python, C/C++, Rust, Go, JS) (`src/fuzzer_llm/verification/harness_grader.py` + `tests/test_harness_grader.py`)
- [ ] **M271:** 12-Format Valid + Edge-Case Binary/Protocol Seed Bank (`PNG`, `ZIP`, `TAR`, `ELF`, `PDF`, `SQLite`, `JWT`, `HTTP`, `DNS`, `Protobuf`, `CBOR`, `TLS`) (`src/fuzzer_llm/verification/format_seed_bank.py` + `tests/test_format_seed_bank.py`)
- [ ] **M272:** Arena Telemetry Stall, Coverage-Velocity & RSS Memory-Leak Profiler (`src/fuzzer_llm/verification/stall_detector.py` + `tests/test_stall_detector.py`)
- [ ] **M273:** Arena Web UI Power-User Upgrade — Keyboard Shortcuts HUD (`1–6`, `b`, `?`) + Live Edge-Velocity & Stall Banner in `CommandCenter.tsx` & `App.tsx`
- [ ] **M274:** Wave 14 Unified CLI Wiring (`grade-harness`, `seed-bank`, `campaign-health`, `minimize-corpus`, `cov-feedback`) + Integration Test Suite (`tests/test_wave14_cli.py`)
