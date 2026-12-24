"""M2 offline pytest suite for the Atheris knowledge base."""

import py_compile
import subprocess
import sys
from pathlib import Path

import pytest

from fuzzer_llm.kb.atheris_kb import AtherisKnowledgeBase

KB_DIR = Path(__file__).resolve().parents[1] / "references" / "kb" / "python"
EXAMPLES_DIR = KB_DIR / "02_examples"


@pytest.fixture(scope="module")
def kb() -> AtherisKnowledgeBase:
    return AtherisKnowledgeBase()


def test_default_kb_loads_expected_counts(kb) -> None:
    core = [d for d in kb.documents if d.category == "01_core_rules"]
    examples = [d for d in kb.documents if d.category == "02_examples"]
    assert len(core) >= 5
    assert len(examples) >= 6
    assert len(kb.documents) == 11


@pytest.mark.parametrize(
    "query",
    [
        "ConsumeUnicodeNoSurrogates",
        "asyncio.new_event_loop",
        "custom_mutator",
        "except Exception",
        "instrument_imports",
    ],
)
def test_queries_return_top_result_with_term(kb, query: str) -> None:
    results = kb.search(query, top_k=4)
    assert results, f"no results for query {query!r}"
    top = results[0]
    haystack = f"{top.doc.title} {top.doc.content}".lower()
    assert query.lower() in haystack


def test_category_filter_core_rules(kb) -> None:
    results = kb.search("rules", top_k=10, category="01_core_rules")
    assert results
    for r in results:
        assert r.doc.category == "01_core_rules"


def test_category_filter_examples(kb) -> None:
    results = kb.search("TestOneInput", top_k=10, category="02_examples")
    assert results
    for r in results:
        assert r.doc.category == "02_examples"


def test_search_result_fields(kb) -> None:
    results = kb.search("ConsumeUnicodeNoSurrogates", top_k=2)
    assert results
    r = results[0]
    doc = r.doc
    assert doc.doc_id
    assert doc.title
    assert doc.category
    assert doc.path
    assert doc.content
    assert isinstance(r.score, (int, float))
    assert isinstance(r.matched_terms, (list, tuple, set, str))


def test_format_context_respects_max_chars(kb) -> None:
    results = kb.search("fuzz", top_k=4)
    assert results
    ctx = kb.format_context(results, max_chars=500)
    assert len(ctx) <= 500


def test_format_context_empty_results(kb) -> None:
    assert kb.format_context([]) == ""


def test_examples_compile_and_run() -> None:
    examples = sorted(EXAMPLES_DIR.glob("*.py"))
    assert examples, f"no examples found under {EXAMPLES_DIR}"
    for ex in examples:
        py_compile.compile(str(ex), doraise=True)
        subprocess.run(
            [sys.executable, str(ex), "-runs=20"],
            timeout=15,
            check=True,
            capture_output=True,
        )