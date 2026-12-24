# M85 — Protobuf Mutator Scaffold (`src/fuzzer_llm/export/proto_mutator.py`)

- **Status:** `[ ]`
- **Owner:** Local `coi` Hermes worker
- **File:** `src/fuzzer_llm/export/proto_mutator.py`

## Exact Spec
Pure string generator for `libprotobuf-mutator` `.proto` scaffolds (zero execution).
- Function `render_proto_schema(spec: HarnessSpec, grammar: ExtractedGrammar | None = None) -> str`:
  - Emit valid `syntax = "proto2";`, `package fuzzer_llm;`, `message FuzzInput { ... }`.
  - Include fields based on `spec.strategy` and optional `grammar.terminals` (e.g. `enum Token`, `optional bytes payload = 1;`, `repeated string tokens = 2;`, `optional uint32 flags = 3;`).
  - Sanitize package/message names to `[A-Za-z0-9_]`.
- Function `render_lpm_harness_stub(spec: HarnessSpec) -> str`:
  - Emit a non-executing C++ comment/scaffold showing `DEFINE_PROTO_FUZZER(const fuzzer_llm::FuzzInput& input)`.

## Verification
- `ruff check src/fuzzer_llm/export/proto_mutator.py`
