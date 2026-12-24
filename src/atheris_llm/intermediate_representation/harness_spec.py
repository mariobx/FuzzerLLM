"""Declarative specification of a single atheris fuzz harness."""

from __future__ import annotations

import hashlib
import json
from typing import Literal

from pydantic import BaseModel, Field

FuzzStrategy = Literal[
    "stateless_function",
    "stateful_class",
    "file_io_sandbox",
    "async_coroutine",
    "mock_isolated",
    "custom_mutator",
]

# Exceptions a fuzz harness must never swallow via `except Exception:` style handlers.
FORBIDDEN_EXCEPTIONS: frozenset[str] = frozenset(
    {
        "Exception",
        "BaseException",
        "AssertionError",
        "MemoryError",
        "RecursionError",
        "SystemExit",
        "KeyboardInterrupt",
    }
)


class SeedInputSpec(BaseModel):
    """A named seed input for the fuzzer's corpus."""

    name: str
    content_utf8: str | None = None
    content_hex: str | None = None


class AtherisHarnessSpec(BaseModel):
    """Full declarative description of one generated fuzz harness."""

    target_id: str
    is_fuzzable: bool = True
    ineligibility_reason: str | None = None
    strategy: FuzzStrategy = "stateless_function"
    target_import_module: str
    target_callable: str
    class_name: str | None = None
    extra_imports: list[str] = Field(default_factory=list)
    mock_targets: list[str] = Field(default_factory=list)
    expected_exceptions: list[str] = Field(default_factory=list)
    helper_code: str = ""
    test_one_input_body: str = ""
    invariants: list[str] = Field(default_factory=list)
    seed_inputs: list[SeedInputSpec] = Field(default_factory=list)
    dict_tokens: list[str] = Field(default_factory=list)
    max_len: int = Field(default=4096, ge=16, le=1048576)

    def canonical_hash(self) -> str:
        """SHA-256 over the spec minus volatility (ineligibility_reason, invariants)."""
        payload = self.model_dump(exclude={"ineligibility_reason", "invariants"})
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
