"""Pure-Python Okapi BM25 knowledge base loader for any language KB subdir.

Retrieval is the same BM25 logic used by ``atheris_kb.py`` — no embeddings,
no vector database, no network access.
"""

from __future__ import annotations

import ast
import math
import re
from collections import Counter
from pathlib import Path

from pydantic import BaseModel

ALLOWED_KB_EXTENSIONS = frozenset(
    {".md", ".py", ".c", ".cc", ".cpp", ".h", ".hpp", ".rs", ".go", ".js", ".ts"}
)

KB_SUBDIR_DEFAULT = "python"


_WORD_RE = re.compile(r"[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*")
_CAMEL_LOWER_UPPER_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_CAMEL_ACRONYM_RE = re.compile(r"(?<=[A-Z])(?=[A-Z][a-z])")


class KBDocument(BaseModel):
    """A single document loaded from the knowledge base directory."""

    doc_id: str
    title: str
    category: str
    path: str
    content: str


class KBSearchResult(BaseModel):
    """A knowledge base document paired with its retrieval score."""

    doc: KBDocument
    score: float


def resolve_kb_root(kb_root: Path | None = None) -> Path:
    """Resolve the knowledge base root for a given language subdir."""
    if kb_root is not None:
        return kb_root
    here = Path(__file__).resolve()
    for parent in here.parents:
        candidate = parent / "references" / "kb"
        if candidate.is_dir():
            return candidate
    return here.parent.parent / "_bundled_data" / "kb"


def _split_camel(word: str) -> list[str]:
    """Split one CamelCase word into lowercased sub-tokens."""
    spaced = _CAMEL_ACRONYM_RE.sub(" ", word)
    spaced = _CAMEL_LOWER_UPPER_RE.sub(" ", spaced)
    return [chunk.lower() for chunk in re.findall(r"[A-Za-z0-9]+", spaced)]


def _tokenize(text: str) -> list[str]:
    """Tokenize text for BM25 while preserving identifier spellings.

    Dotted, snake_case and CamelCase identifiers are kept whole and
    lowercased; each identifier is additionally split into sub-tokens on
    '_', '.', non-alphanumeric characters and CamelCase boundaries.
    Term frequencies are preserved (no deduplication).
    """
    tokens: list[str] = []
    for match in _WORD_RE.finditer(text):
        raw = match.group(0)
        tokens.append(raw.lower())
        for segment in raw.replace(".", "_").split("_"):
            tokens.extend(_split_camel(segment))
    return tokens


def _extract_title(file_path: Path, content: str) -> str:
    if file_path.suffix == ".md":
        for line in content.splitlines():
            if line.startswith("# "):
                title = line[2:].strip()
                if title:
                    return title
    else:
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


class KnowledgeBase:
    """Okapi BM25 retriever over a language-specific KB directory."""

    k1: float = 1.5
    b: float = 0.75

    def __init__(self, kb_dir: Path | None = None, *, kb_subdir: str = KB_SUBDIR_DEFAULT) -> None:
        self.kb_dir = kb_dir if kb_dir is not None else resolve_kb_root()
        self._documents: list[KBDocument] = []
        self._term_freqs: list[Counter[str]] = []
        self._doc_lengths: list[int] = []
        self._df: Counter[str] = Counter()
        self._avgdl = 0.0
        if self.kb_dir.exists():
            paths = sorted(
                path
                for path in self.kb_dir.rglob("*")
                if path.is_file() and path.suffix in ALLOWED_KB_EXTENSIONS
            )
            for path in paths:
                doc = self._load_document(path)
                freqs = Counter(_tokenize(doc.content))
                self._documents.append(doc)
                self._term_freqs.append(freqs)
                self._doc_lengths.append(sum(freqs.values()))
                self._df.update(freqs.keys())
            if self._doc_lengths:
                self._avgdl = sum(self._doc_lengths) / len(self._doc_lengths)

    @property
    def documents(self) -> list[KBDocument]:
        """All documents currently loaded in the knowledge base."""
        return list(self._documents)

    def _load_document(self, file_path: Path) -> KBDocument:
        content = file_path.read_text(encoding="utf-8", errors="replace")
        return KBDocument(
            doc_id=file_path.relative_to(self.kb_dir).with_suffix("").as_posix(),
            title=_extract_title(file_path, content),
            category=file_path.parent.name,
            path=str(file_path),
            content=content,
        )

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

    def search(self, query: str, top_k: int = 3) -> list[KBSearchResult]:
        """Return the top-k BM25 matches for ``query``."""
        query_tokens = _tokenize(query)
        unique_terms = list(dict.fromkeys(query_tokens))
        lowered_query = query.strip().lower()
        results: list[KBSearchResult] = []
        for index, doc in enumerate(self._documents):
            score = self._bm25_score(index, unique_terms)
            doc_tf = self._term_freqs[index]
            matched_terms = [term for term in unique_terms if term in doc_tf]
            if len(lowered_query) >= 4:
                if lowered_query in doc.title.lower():
                    score += 4.0
                if lowered_query in doc.content.lower():
                    score += 2.5
            for token in matched_terms:
                lowered = token.lower()
                in_title = lowered in doc.title.lower()
                in_content = lowered in doc.content.lower()
                if in_title or in_content:
                    score += 1.5
                    if in_title:
                        score += 1.5
            if score <= 0.0:
                continue
            results.append(KBSearchResult(doc=doc, score=score))
        results.sort(key=lambda result: result.score, reverse=True)
        return results[:top_k]

    def format_context(self, results: list[KBSearchResult], max_chars: int = 4000) -> str:
        """Render results as markdown context capped at ``max_chars``."""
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


def load_language_kb(kb_subdir: str, kb_root: Path | None = None) -> KnowledgeBase:
    """Load the bundled knowledge base for a single language subdir."""
    return KnowledgeBase(resolve_kb_root(kb_root) / kb_subdir, kb_subdir=kb_subdir)
