"""Intermediate representation for FuzzerLLM fuzz harness generation.

LEGACY (Python-only v1 IR). This module is the original v1 intermediate
representation and is superseded by :mod:`fuzzer_llm.ir`, which is the
canonical IR for new code. Prefer ``fuzzer_llm.ir`` when writing new code;
keep this package only for compatibility with existing v1 consumers.

Public surface:
    - AtherisHarnessSpec / SeedInputSpec / FuzzStrategy: the declarative harness spec.
    - validate_harness_spec + ASTValidationResult: strict AST anti-cheat validation.
"""

from fuzzer_llm.intermediate_representation.harness_ast_validator import (
    VALID_FDP_METHODS,
    ASTValidationResult,
    ValidationIssue,
    validate_harness_spec,
)
from fuzzer_llm.intermediate_representation.harness_spec import (
    FORBIDDEN_EXCEPTIONS,
    AtherisHarnessSpec,
    FuzzStrategy,
    SeedInputSpec,
)

__all__ = [
    "FORBIDDEN_EXCEPTIONS",
    "VALID_FDP_METHODS",
    "ASTValidationResult",
    "AtherisHarnessSpec",
    "FuzzStrategy",
    "SeedInputSpec",
    "ValidationIssue",
    "validate_harness_spec",
]
