"""Target ingestion package (M3 Stage 1a).

LEGACY (Python-only v1 ingestion). This package is the original v1 target
ingestion logic and is superseded by :mod:`fuzzer_llm.ingestion`, which is
the canonical ingestion path for new code. Prefer ``fuzzer_llm.ingestion``
when writing new code; keep this package only for compatibility with existing
v1 consumers.

Submodules ``test_filter`` and ``smell_filter`` are created concurrently by
another worker, so they are intentionally NOT imported at package level here.
"""

__all__ = []
