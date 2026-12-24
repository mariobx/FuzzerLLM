# M49 — FalseCrashReducer-Style Static False-Positive Guard

## Target File
`src/fuzzer_llm/verification/false_crash_guard.py`

## Requirements
1. `FalseCrashRisk(BaseModel)`:
   - `code: str`
   - `severity: Literal["high", "medium", "low"]`
   - `message: str`
2. `check_false_crash_risks(language: str, code: str) -> list[FalseCrashRisk]`:
   - Pure static regex checks for common LLM harness bugs that cause false-positive crashes:
     - `c`/`cpp`:
       - `unchecked_alloc`: `malloc(` or `calloc(` present without `NULL` or `if (!` check nearby -> `high`.
       - `uninitialized_struct`: `struct \w+ \w+;` without `memset` or `= {0}` or `= {}` -> `medium`.
       - `direct_data_index`: `\bdata\[\d+\]` without `size\s*[<>]=?` guard -> `high`.
       - `raw_const_char_cast`: `\(\s*const\s+char\s*\*\s*\)\s*data\b` -> `high`.
     - `rust`:
       - `unwrap_on_input`: `\.unwrap\(\)` or `\.expect\(` -> `medium`.
     - `python`:
       - `broad_except`: `except\s+(?:Exception|BaseException)\b` or bare `except:` -> `high`.
     - `go`:
       - `ignored_error`: `,\s*_\s*:?=.*\(data` -> `medium`.
     - `js`/`ts`:
       - `empty_catch`: `catch\s*(?:\([^)]*\))?\s*\{\s*\}` -> `high`.
3. `is_low_false_crash_risk(risks: list[FalseCrashRisk]) -> bool`: return `not any(r.severity == "high" for r in risks)`.
