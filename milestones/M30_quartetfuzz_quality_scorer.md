# M30 — QuartetFuzz 4-Principle Harness Quality Scorer

> Operationalizes the QuartetFuzz Four Principles Framework (`P1` Logic & Oracle, `P2` API Protocol & Lifecycle, `P3` Security & Resource Bounds, `P4` Coverage Adequacy) into a deterministic `0–100` `harness_quality_score` saved inside every exported bundle.

## Modules
1. `src/fuzzer_llm/verification/quality_scorer.py`:
   - `PrincipleScores` (`p1_oracle: float`, `p2_protocol: float`, `p3_bounds: float`, `p4_adequacy: float`, `total: float`, `findings: list[str]`).
   - `score_harness_quality(spec: HarnessSpec, code: str, report: StaticAuditReport, constraints: TargetConstraints | None = None) -> PrincipleScores`.
   - Checks:
     - **P1 (0–25)**: real assertion/round-trip/bounds oracle present, no empty catch/panic swallow, flags weak/tautological oracles.
     - **P2 (0–25)**: cleanup pairs honored (`cJSON_Delete` after `cJSON_Parse*`, `free(` after `malloc(`/`calloc(`), zero static protocol errors, no `t.Skip()` inside Go `f.Fuzz`.
     - **P3 (0–25)**: explicit size/length guard (`size <`, `len(data)`, `data.length`), zero forbidden constructs, safe null-termination in C.
     - **P4 (0–25)**: structured consumption (`FuzzedDataProvider`/`Arbitrary`/`Unstructured`), `>=2` diverse seeds, `>=3` dictionary tokens, multi-branch/option coverage hints.
2. Go validator upgrade (`src/fuzzer_llm/backends/go/validator.py`): warn (`go_skip_in_fuzz`) when `t.Skip(` is used inside `f.Fuzz` instead of `return`.
