# Candidate Finding: Unrecovered Panic in `godotenv.Unmarshal`

> **STATUS: HUMAN REVIEW REQUIRED BEFORE ANY UPSTREAM DISCLOSURE.**
> Found autonomously by `FuzzerLLM` (`go_fuzz_runner.py` in zero-network `bwrap`).

- **Target:** `github.com/joho/godotenv` HEAD (`v1.6.0-pre.4`, commit `97a2850`)
- **Location:** `parser.go:158` (`extractVarValue`)
- **Symptom:** `panic: runtime error: index out of range [-1]`
- **Minimal Input:** `a=#` (3 bytes, discovered in `0.06s` via `go test -fuzz=FuzzUnmarshal`)
- **Root Cause:** In `extractVarValue`, the loop starts at `i := 0` and checks `if line[i] == charComment && i < endOfVar { if isSpace(line[i-1]) { ... } }` without guarding `i > 0`.
- **Verification:** Reproduced deterministically (`0.001s`) in zero-network `bwrap` via `poc_test.go`.
