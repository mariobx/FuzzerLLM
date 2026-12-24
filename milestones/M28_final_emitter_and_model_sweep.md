# M28 — Final Emitter Normalization (Python + JS/TS Duplicate Import Guard) & Final Multi-Model Sweep

> Discovered during Round 5 (`ornith` on `tomli`) and Round 6 (`cascade` on `json5`):
> 1. `src/fuzzer_llm/backends/python/{emitter,validator}.py`: bare module names in `extra_imports` (e.g. `"tomli._types"`) triggered `invalid_extra_import` instead of normalizing to `"import tomli._types"`.
> 2. `src/fuzzer_llm/backends/js_ts/emitter.py`: duplicate `import { <target_bare> } from "..."` in `extra_imports` caused `SyntaxError: Identifier 'parse' has already been declared`.
