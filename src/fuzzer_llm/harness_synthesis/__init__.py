"""Stage 2 DSPy harness synthesis with 1-shot schema self-correction.

LEGACY (Python-only v1 synthesizer). Retained only for compatibility with
existing Python-only tests; canonical multi-language synthesis lives in
:mod:`fuzzer_llm.multilang_pipeline`. Prefer ``fuzzer_llm.multilang_pipeline``
when writing new code.
"""

from fuzzer_llm.harness_synthesis.dspy_harness_synthesizer import (
    HarnessSynthesisError,
    synthesize_harness_spec,
)

__all__ = [
    "HarnessSynthesisError",
    "synthesize_harness_spec",
]