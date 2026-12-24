"""Pure-Python BM25 knowledge base over the Atheris reference corpus.

Retrieval is plain Okapi BM25 plus exact identifier boosts: no vector
database, no embeddings, no network access.
"""

from __future__ import annotations

from pathlib import Path

from fuzzer_llm.kb._bm25 import (
    BM25Corpus,
    KBDocument,
    KBSearchResult,
    format_context,
    tokenize,
)

__all__ = [
    "KB_DIR_NAME",
    "AtherisKnowledgeBase",
    "KBDocument",
    "KBSearchResult",
    "resolve_default_kb_dir",
]

KB_DIR_NAME = "python"
_PYTHON_KB_EXTENSIONS = frozenset({".md", ".py"})

# Keep alias for any internal references.
_tokenize = tokenize


def resolve_default_kb_dir() -> Path:
    """Locate the bundled Atheris KB by walking up from this file."""
    here = Path(__file__).resolve()
    for parent in here.parents:
        candidate = parent / "references" / "kb" / KB_DIR_NAME
        if candidate.is_dir():
            return candidate
    return here.parent.parent / "_bundled_data" / "kb" / KB_DIR_NAME


class AtherisKnowledgeBase:
    """Okapi BM25 retriever over a directory of markdown/python docs."""

    k1: float = 1.5
    b: float = 0.75

    def __init__(self, kb_dir: Path | None = None) -> None:
        self.kb_dir = kb_dir if kb_dir is not None else resolve_default_kb_dir()
        self._corpus = BM25Corpus(
            self.kb_dir,
            _PYTHON_KB_EXTENSIONS,
            k1=self.k1,
            b=self.b,
        )

    @property
    def documents(self) -> list[KBDocument]:
        """All documents currently loaded in the knowledge base."""
        return self._corpus.documents

    def search(
        self,
        query: str,
        top_k: int = 4,
        category: str | None = None,
    ) -> list[KBSearchResult]:
        """Return the top-k BM25 matches for ``query``."""
        return self._corpus.search(query, top_k=top_k, category=category)

    def format_context(
        self,
        results: list[KBSearchResult],
        max_chars: int = 8000,
    ) -> str:
        """Render results as markdown context capped at ``max_chars``."""
        return format_context(results, max_chars=max_chars)
