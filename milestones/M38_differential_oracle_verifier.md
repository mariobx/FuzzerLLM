# M38 — Static Oracle Quality & Anti-Tautology Auditor (Local-Model-Built)

## Owner
Dispatch to **NYX** (`nyx/gemma-4-26B-A4B-it`, no-think or `coi` worker). Host does NOT write implementation code.

## Target File
- **ONLY** `src/fuzzer_llm/verification/oracle_auditor.py`

## Requirements
1. `OracleAuditResult(BaseModel)`:
   - `has_roundtrip_check: bool = False`
   - `has_bounds_check: bool = False`
   - `has_determinism_check: bool = False`
   - `has_differential_check: bool = False`
   - `tautology_hits: list[str] = Field(default_factory=list)`
   - `oracle_strength: Literal["none", "weak", "moderate", "strong"] = "none"`
2. `audit_harness_oracles(language: str, code: str, *, roundtrip_pair: str | None = None) -> OracleAuditResult`:
   - Detect round-trip invocation (when `roundtrip_pair` bare name appears alongside target call).
   - Detect bounds checks (`<=`, `>=`, `len(`, `.len()`, `bufsz`, `size` compared with trap/assert/panic/t.Fatal/throw).
   - Detect determinism checks (target called >=2 times with `==` / `assert_eq!` comparison).
   - Detect differential checks (stdlib/reference parser like `json.Unmarshal`, `json.loads`, `JSON.parse`, `serde_json` compared alongside target).
   - Flag tautologies (`assert True`, `assert!(true)`, `if (true)`, `x == x`, empty `catch {}`, empty `catch (...) {}`).
   - Score strength: `none` (0 signals or only tautologies), `weak` (1 signal), `moderate` (2 signals), `strong` (>=3 signals and 0 tautologies).
3. Pure static regex/text analysis, zero execution, ruff-clean, typed (`from __future__ import annotations`), under 150 lines.
