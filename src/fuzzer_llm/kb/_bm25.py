"""Shared pure-Python Okapi BM25 indexing and identifier-boost retrieval core."""

from __future__ import annotations

import ast
import math
import re
from collections import Counter
from pathlib import Path
from typing import Protocol

from pydantic import BaseModel, Field

WORD_RE = re.compile(r"[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*")
_CAMEL_LOWER_UPPER_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_CAMEL_ACRONYM_RE = re.compile(r"(?<=[A-Z])(?=[A-Z][a-z])")


class KBDocument(BaseModel):
    """A single document loaded from a knowledge base directory."""

    doc_id: str
    title: str
    category: str
    path: str
    content: str


class KBSearchResult(BaseModel):
    """A knowledge base document paired with its retrieval score."""

    doc: KBDocument
    score: float
    matched_terms: list[str] = Field(default_factory=list)


class _HasDocAndScore(Protocol):
    doc: KBDocument
    score: float


def split_camel(word: str) -> list[str]:
    """Split one CamelCase word into lowercased sub-tokens."""
    spaced = _CAMEL_ACRONYM_RE.sub(" ", word)
    spaced = _CAMEL_LOWER_UPPER_RE.sub(" ", spaced)
    return [chunk.lower() for chunk in re.findall(r"[A-Za-z0-9]+", spaced)]


def tokenize(text: str) -> list[str]:
    """Tokenize text for BM25 while preserving identifier spellings.

    Dotted, snake_case and CamelCase identifiers are kept whole and
    lowercased; each identifier is additionally split into sub-tokens on
    '_', '.', non-alphanumeric characters and CamelCase boundaries.
    Term frequencies are preserved (no deduplication).
    """
    tokens: list[str] = []
    for match in WORD_RE.finditer(text):
        raw = match.group(0)
        tokens.append(raw.lower())
        for segment in raw.replace(".", "_").split("_"):
            tokens.extend(split_camel(segment))
    return tokens


def identifier_tokens(query: str) -> list[str]:
    """Return identifier-like query tokens eligible for verbatim boosts.

    Avoids boosting plain words or stop-words: only tokens of length >= 5 that
    contain '_', '.', or mixed CamelCase qualify.
    """
    tokens: list[str] = []
    for match in WORD_RE.finditer(query):
        raw = match.group(0)
        if len(raw) < 5:
            continue
        is_identifier_like = (
            "_" in raw
            or "." in raw
            or (re.search(r"[A-Z]", raw) and re.search(r"[a-z0-9]", raw))
        )
        if is_identifier_like:
            tokens.append(raw)
    return tokens


def extract_title(file_path: Path, content: str) -> str:
    """Extract a readable title from markdown headings or Python docstrings."""
    if file_path.suffix == ".md":
        for line in content.splitlines():
            if line.startswith("# "):
                title = line[2:].strip()
                if title:
                    return title
    elif file_path.suffix == ".py":
        try:
            module = ast.parse(content)
        except SyntaxError:
            module = None
        if module is not None:
            docstring = ast.get_docstring(module)
            if docstring:
                for line in docstring.splitlines():
                    stripped = line.strip()
                    if stripped:
                        return stripped
    return file_path.stem


class BM25Corpus:
    """In-memory Okapi BM25 index with identifier-only exact-match boosts."""

    def __init__(
        self,
        kb_dir: Path,
        allowed_extensions: frozenset[str],
        *,
        k1: float = 1.5,
        b: float = 0.75,
    ) -> None:
        self.kb_dir = kb_dir
        self.k1 = k1
        self.b = b
        self._documents: list[KBDocument] = []
        self._term_freqs: list[Counter[str]] = []
        self._doc_lengths: list[int] = []
        self._df: Counter[str] = Counter()
        self._avgdl = 0.0

        if kb_dir.exists():
            paths = sorted(
                path
                for path in kb_dir.rglob("*")
                if path.is_file() and path.suffix in allowed_extensions
            )
            for path in paths:
                content = path.read_text(encoding="utf-8", errors="replace")
                doc = KBDocument(
                    doc_id=path.relative_to(kb_dir).with_suffix("").as_posix(),
                    title=extract_title(path, content),
                    category=path.parent.name,
                    path=str(path),
                    content=content,
                )
                freqs = Counter(tokenize(doc.content))
                self._documents.append(doc)
                self._term_freqs.append(freqs)
                self._doc_lengths.append(sum(freqs.values()))
                self._df.update(freqs.keys())
            if self._doc_lengths:
                self._avgdl = sum(self._doc_lengths) / len(self._doc_lengths)

    @property
    def documents(self) -> list[KBDocument]:
        """Return a shallow copy of all indexed documents."""
        return list(self._documents)

    def _idf(self, term: str) -> float:
        df = self._df.get(term, 0)
        n_docs = len(self._documents)
        return math.log((n_docs - df + 0.5) / (df + 0.5) + 1.0)

    def _bm25_score(self, index: int, query_terms: list[str]) -> float:
        doc_tf = self._term_freqs[index]
        doc_len = self._doc_lengths[index]
        score = 0.0
        for term in query_terms:
            tf = doc_tf.get(term, 0)
            if tf == 0:
                continue
            if self._avgdl > 0.0:
                norm = self.k1 * (1.0 - self.b + self.b * doc_len / self._avgdl)
            else:
                norm = self.k1
            score += self._idf(term) * (tf * (self.k1 + 1.0)) / (tf + norm)
        return score

    def search(
        self,
        query: str,
        top_k: int = 4,
        category: str | None = None,
    ) -> list[KBSearchResult]:
        """Return the top-k BM25 matches for ``query`` with identifier boosts."""
        query_tokens = tokenize(query)
        unique_terms = list(dict.fromkeys(query_tokens))
        lowered_query = query.strip().lower()
        id_tokens = identifier_tokens(query)
        results: list[KBSearchResult] = []
        for index, doc in enumerate(self._documents):
            if category is not None and doc.category != category:
                continue
            score = self._bm25_score(index, unique_terms)
            doc_tf = self._term_freqs[index]
            matched_terms = [term for term in unique_terms if term in doc_tf]
            title_lower = doc.title.lower()
            content_lower = doc.content.lower()
            if len(lowered_query) >= 4:
                if lowered_query in title_lower:
                    score += 4.0
                if lowered_query in content_lower:
                    score += 2.5
            for token in id_tokens:
                lowered = token.lower()
                in_title = lowered in title_lower
                in_content = lowered in content_lower
                if in_title or in_content:
                    score += 1.5
                    if in_title:
                        score += 1.5
                    matched_terms.append(token)
            if score <= 0.0:
                continue
            results.append(
                KBSearchResult(doc=doc, score=score, matched_terms=matched_terms)
            )
        results.sort(key=lambda result: result.score, reverse=True)
        return results[:top_k]


def format_context(results: list[_HasDocAndScore], max_chars: int = 8000) -> str:
    """Render retrieval results as markdown context capped at ``max_chars``."""
    if not results:
        return ""
    parts: list[str] = []
    total = 0
    for result in results:
        header = (
            f"### [{result.doc.doc_id}] {result.doc.title} "
            f"(score={result.score:.2f})\n"
        )
        section = header + result.doc.content + "\n"
        if total + len(section) <= max_chars:
            parts.append(section)
            total += len(section)
            continue
        remaining = max_chars - total
        if remaining > len(header):
            body = result.doc.content[: remaining - len(header) - 1].rstrip()
            parts.append(header + body + "\n")
        break
    return "".join(parts)
