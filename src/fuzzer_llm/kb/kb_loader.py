"""Pure-Python Okapi BM25 knowledge base loader for any language KB subdir.

Retrieval is the same BM25 logic used by ``atheris_kb.py`` — no embeddings,
no vector database, no network access.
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
    "ALLOWED_KB_EXTENSIONS",
    "KB_SUBDIR_DEFAULT",
    "KBDocument",
    "KBSearchResult",
    "KnowledgeBase",
    "load_language_kb",
    "resolve_kb_root",
]

ALLOWED_KB_EXTENSIONS = frozenset(
    {
        ".md",
        ".py",
        ".c",
        ".cc",
        ".cpp",
        ".h",
        ".hpp",
        ".rs",
        ".go",
        ".js",
        ".ts",
        ".kt",
        ".swift",
    }
)

KB_SUBDIR_DEFAULT = "python"

# Keep alias for any internal references.
_tokenize = tokenize


def resolve_kb_root(kb_root: Path | None = None) -> Path:
    """Resolve the knowledge base root directory."""
    if kb_root is not None:
        return kb_root
    here = Path(__file__).resolve()
    for parent in here.parents:
        candidate = parent / "references" / "kb"
        if candidate.is_dir():
            return candidate
    return here.parent.parent / "_bundled_data" / "kb"


class KnowledgeBase:
    """Okapi BM25 retriever over a language-specific KB directory."""

    k1: float = 1.5
    b: float = 0.75

    def __init__(self, kb_dir: Path | None = None, *, kb_subdir: str = KB_SUBDIR_DEFAULT) -> None:
        self.kb_dir = kb_dir if kb_dir is not None else (resolve_kb_root() / kb_subdir)
        self._corpus = BM25Corpus(
            self.kb_dir,
            ALLOWED_KB_EXTENSIONS,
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
        top_k: int = 3,
        category: str | None = None,
    ) -> list[KBSearchResult]:
        """Return the top-k BM25 matches for ``query``."""
        return self._corpus.search(query, top_k=top_k, category=category)

    def format_context(self, results: list[KBSearchResult], max_chars: int = 4000) -> str:
        """Render results as markdown context capped at ``max_chars``."""
        return format_context(results, max_chars=max_chars)


def load_language_kb(kb_subdir: str, kb_root: Path | None = None) -> KnowledgeBase:
    """Load the bundled knowledge base for a single language subdir."""
    return KnowledgeBase(resolve_kb_root(kb_root) / kb_subdir, kb_subdir=kb_subdir)
