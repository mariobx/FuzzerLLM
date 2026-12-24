"""M5 Wave 1b: Stage 3 deterministic Atheris harness emission.

LEGACY (Python-only v1 emitter). This package is the original v1 code
generation / harness emitter and is superseded by :mod:`fuzzer_llm.export`
and :mod:`fuzzer_llm.backends`, which are the canonical emission paths for
new code. Prefer ``fuzzer_llm.export`` / ``fuzzer_llm.backends`` when
writing new code; keep this package only for compatibility with existing v1
consumers.
"""

from fuzzer_llm.code_generation.harness_emitter import (
    HarnessEmissionError,
    emit_harness_source,
    write_harness_bundle,
)

__all__ = [
    "HarnessEmissionError",
    "emit_harness_source",
    "write_harness_bundle",
]