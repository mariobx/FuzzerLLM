from __future__ import annotations

import hashlib
import json
from typing import Literal

from pydantic import BaseModel, Field

__all__ = [
    "FuzzStrategy",
    "HarnessSpec",
    "LanguageId",
    "SeedInputSpec",
]

LanguageId = Literal["python", "c", "cpp", "rust", "go", "js", "ts", "kotlin", "swift"]
FuzzStrategy = Literal[
    "stateless_function",
    "stateful_object",
    "file_io_sandbox",
    "async_coroutine",
    "mock_isolated",
    "custom_mutator",
]


class SeedInputSpec(BaseModel):
    name: str
    content_utf8: str | None = None
    content_hex: str | None = None


class HarnessSpec(BaseModel):
    schema_version: Literal["2.0"] = "2.0"
    target_id: str
    language: LanguageId
    engine: str = "default"
    is_fuzzable: bool = True
    ineligibility_reason: str | None = None
    strategy: FuzzStrategy = "stateless_function"
    target_import_or_header: str
    target_callable: str
    container_type: str | None = None
    extra_imports: list[str] = Field(default_factory=list)
    expected_errors: list[str] = Field(default_factory=list)
    helper_code: str = ""
    harness_body: str = ""
    invariants: list[str] = Field(default_factory=list)
    seed_inputs: list[SeedInputSpec] = Field(default_factory=list)
    dict_tokens: list[str] = Field(default_factory=list)
    max_len: int = Field(default=4096, ge=16, le=1048576)

    def canonical_hash(self) -> str:
        payload = json.dumps(
            self.model_dump(exclude={"ineligibility_reason", "invariants"}),
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()
