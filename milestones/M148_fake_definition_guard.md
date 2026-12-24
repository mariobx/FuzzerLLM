# M148: `HarnessAgent` Fake-Definition & Stub-Mock Guard

## Goal
Create `src/fuzzer_llm/verification/fake_def_guard.py` — inspired by **HarnessAgent (2025/2026)**, statically detects LLM-generated fuzz harnesses that "cheat" compilation/execution by redefining or shadowing the target callable, monkeypatching/mocking out the target symbol, or passing a hardcoded dummy literal without consuming fuzz data.

## Exact File to Create
`src/fuzzer_llm/verification/fake_def_guard.py`

## Exact Public API
```python
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class FakeDefFinding:
    rule: str
    severity: str  # "error" | "warning"
    message: str
    line: int = 0


@dataclass(frozen=True)
class FakeDefReport:
    clean: bool
    language: str
    target_name: str
    findings: list[FakeDefFinding] = field(default_factory=list)


def check_fake_definitions(
    language: str,
    harness_code: str,
    target_callable: str,
) -> FakeDefReport:
    """Detect shadowed target defs, unittest.mock/monkeypatch of target, or stub bodies (zero exec)."""
```
- Extract short `target_name = target_callable.split(".")[-1].split("::")[-1].strip()`.
- If `not target_name`: return `FakeDefReport(clean=True, ...)`.
- **Python (via `ast`):**
  - `def <target_name>(...)` or `class <target_name>` defined in harness → `error` (`"shadowed_target_def"`).
  - `unittest.mock.patch` / `MagicMock` / `MonkeyPatch` referencing `target_name` → `error` (`"mocked_target"`).
  - `harness_code` never references `target_name` → `warning` (`"target_not_referenced"`).
- **C/C++ (regex, comment-stripped):**
  - Function definition matching `(?m)^\s*(?:static\s+)?[A-Za-z_][\w\s\*]*\b<target_name>\s*\([^;]*\)\s*\{` → `error` (`"shadowed_target_def"`).
  - `#define <target_name>` macro redefining target → `error` (`"macro_shadow_target"`).
- **Rust / Go / JS / TS (regex, comment-stripped):**
  - Rust `fn <target_name>\s*\(`, Go `func <target_name>\s*\(`, JS/TS `function <target_name>\s*\(` or `jest.mock`/`vi.mock` → `error` (`"shadowed_target_def"` / `"mocked_target"`).
- `clean = not any(f.severity == "error" for f in findings)`.
- **Strict Ruff `E,F,I,UP,B,SIM`, zero exec, zero hardcoded paths.**
