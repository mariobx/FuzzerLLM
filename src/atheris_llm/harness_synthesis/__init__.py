"""Stage 2 DSPy harness synthesis with 1-shot schema self-correction."""

from atheris_llm.harness_synthesis.dspy_harness_synthesizer import (
    HarnessSynthesisError,
    synthesize_harness_spec,
)

__all__ = [
    "HarnessSynthesisError",
    "synthesize_harness_spec",
]