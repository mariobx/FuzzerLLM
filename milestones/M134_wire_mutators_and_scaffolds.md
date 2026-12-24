# M134: Power-Pack Bundle Exporter (CmpLog, LibAFL, Proto, Gramatron, Build Index)

## Goal
Create `src/fuzzer_llm/export/power_pack.py` wrapping `libafl_scaffold.py`, `proto_mutator.py`, `grammar_automaton.py`, `custom_mutator.py`, and `build_indexer.py` into a single clean call that emits optional advanced fuzzing artifacts inside `<bundle_dir>/power_pack/`.

## Exact File to Create
`src/fuzzer_llm/export/power_pack.py`

## Exact Public API
```python
from __future__ import annotations

from pathlib import Path
from typing import Any


def export_power_pack(
    bundle_dir: Path,
    *,
    target_id: str,
    slug: str,
    language: str,
    engine: str,
    primary_file: str,
    source_code: str = "",
    oracle_mode: str = "auto",
) -> dict[str, str]:
    """Write optional advanced fuzzing scaffolds into bundle_dir/power_pack/.

    Returns {artifact_name: relative_path_str}.
    """
```
- Emits safely (inspect exact signatures of `libafl_scaffold`, `proto_mutator`, `grammar_automaton`, `custom_mutator`, `build_indexer` first!):
  - `manifest.json` via `render_harness_manifest(...)`
  - `afl_cmplog.sh` (for `c` / `cpp`) via `render_afl_cmplog_sh(...)`
  - `Cargo.libafl.toml` (for `rust` / `c` / `cpp`) via `render_libafl_cargo_toml(...)`
  - `grammar_automaton.json` when grammar rules are extracted from `source_code`
  - `mutator.proto` / custom mutator stub when supported for `language`
- Never executes target code, never fails hard if an optional helper returns empty.
- **Strict Ruff `E,F,I,UP,B,SIM`.**
