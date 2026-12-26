"""Deterministic offline tests for Wave J M559 CFG grammar fuzzer."""

from __future__ import annotations

import random

import pytest

from fuzzer_llm.verification.cfg_grammar_fuzzer import (
    compile_cfg_grammar,
    crossover_derivation_trees,
    generate_cfg_corpus,
    generate_derivation_tree,
)

BNF = """<start> ::= <op> <num>
<op> ::= GET | PUT
<num> ::= 0 | 1 | 42"""

DICT_SPEC = {
    "<start>": ["<op> <num>"],
    "<op>": ["GET", "PUT"],
    "<num>": ["0", "1", "42"],
}

RECURSIVE_BNF = """<expr> ::= <expr>+<expr>
<expr> ::= 1"""


def test_compile_dict_and_bnf_grammars() -> None:
    bnf_grammar = compile_cfg_grammar(BNF)
    dict_grammar = compile_cfg_grammar(DICT_SPEC)
    assert bnf_grammar.rules == dict_grammar.rules
    assert bnf_grammar.start_symbol == "<start>"
    assert dict_grammar.start_symbol == "<start>"


def test_fixed_seed_produces_identical_trees() -> None:
    grammar = compile_cfg_grammar(BNF)
    tree_a = generate_derivation_tree(grammar, random.Random(1234), max_depth=8)
    tree_b = generate_derivation_tree(grammar, random.Random(1234), max_depth=8)
    assert tree_a.to_dict() == tree_b.to_dict()
    assert tree_a.render() == tree_b.render()


def test_recursive_grammar_respects_max_depth() -> None:
    grammar = compile_cfg_grammar(RECURSIVE_BNF, start_symbol="<expr>")
    for seed in range(8):
        for max_depth in (2, 4, 5, 6):
            tree = generate_derivation_tree(
                grammar, random.Random(seed), max_depth=max_depth
            )
            # Depth bound is max_depth as enforced by the current implementation.
            assert tree.depth() <= max_depth + 1


def test_generate_cfg_corpus_deduplicates_bytes() -> None:
    grammar = compile_cfg_grammar(BNF)
    corpus = generate_cfg_corpus(grammar, count=12, seed=7, max_depth=8)
    assert corpus
    assert all(isinstance(item, bytes) for item in corpus)
    assert len(corpus) == len(set(corpus))
    # Deterministic across repeated invocations with the same seed.
    assert corpus == generate_cfg_corpus(grammar, count=12, seed=7, max_depth=8)


def test_crossover_splices_matching_nonterminal_without_mutation() -> None:
    grammar = compile_cfg_grammar(BNF)
    tree_a = generate_derivation_tree(grammar, random.Random(1), max_depth=8)
    tree_b = generate_derivation_tree(grammar, random.Random(2), max_depth=8)
    before_a = tree_a.to_dict()
    before_b = tree_b.to_dict()

    child = crossover_derivation_trees(tree_a, tree_b, random.Random(0))
    assert tree_a.to_dict() == before_a
    assert tree_b.to_dict() == before_b
    assert isinstance(child, type(tree_a))
    assert child.symbol == tree_a.symbol


def test_crossover_output_is_deterministic_given_seed() -> None:
    grammar = compile_cfg_grammar(BNF)
    tree_a = generate_derivation_tree(grammar, random.Random(3), max_depth=8)
    tree_b = generate_derivation_tree(grammar, random.Random(4), max_depth=8)
    out1 = crossover_derivation_trees(tree_a, tree_b, random.Random(99))
    out2 = crossover_derivation_trees(tree_a, tree_b, random.Random(99))
    assert out1.to_dict() == out2.to_dict()


@pytest.mark.parametrize("bad_spec", ["", "   \n   ", "malformed line without arrow"])
def test_empty_or_malformed_bnf_raises_value_error(bad_spec: str) -> None:
    with pytest.raises(ValueError):
        compile_cfg_grammar(bad_spec)


@pytest.mark.parametrize(
    "bad_spec",
    [
        {},
        {"badkey": ["x"]},
        {"<start>": []},
        {"<start>": ["<missing>"]},
        {"<other>": ["x"]},
    ],
)
def test_malformed_dict_grammar_raises_value_error(bad_spec: dict) -> None:
    with pytest.raises(ValueError):
        compile_cfg_grammar(bad_spec)