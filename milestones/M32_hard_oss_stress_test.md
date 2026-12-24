# M32 — Hard OSS Stress Test & Multi-Model Quality Comparison

## Scope
1. Run Round 8 across **10 real OSS repos** (adding harder untouched repos: `simpleini` C++, `python-semver` Python, `gjson` Go) + TypeScript fixture (`uri_parser.ts`) across `unsloth/qwen4`, `unsloth/ornith`, `unsloth/cascade`, and `unsloth/muse`.
2. Measure before/after deltas: `harness_quality_score` (P1–P4), cleanup compliance, `t.Skip` elimination, mined dict token count, `inih` C++ pass rate on `ornith`, round-trip oracle adoption.
3. Fix any newly surfaced tool/prompt/validator bugs via `coi` workers and record results in `SCOREBOARD.md`.
