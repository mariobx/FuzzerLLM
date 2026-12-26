"""CFG Grammar Automaton Generator and Subtree Crossover (Wave J M559)."""

from __future__ import annotations

import copy
import random
from dataclasses import dataclass, field
from typing import Any


@dataclass
class DerivationNode:
    """A node in a derivation tree."""

    symbol: str
    children: list[DerivationNode] = field(default_factory=list)
    terminal: str | None = None

    def render(self) -> str:
        if self.terminal is not None:
            return self.terminal
        parts: list[str] = []
        for child in self.children:
            parts.append(child.render())
        return " ".join(parts)

    def render_bytes(self) -> bytes:
        return self.render().encode("utf-8")

    def depth(self) -> int:
        if not self.children:
            return 1
        return 1 + max(child.depth() for child in self.children)

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {"symbol": self.symbol}
        if self.terminal is not None:
            result["terminal"] = self.terminal
        if self.children:
            result["children"] = [child.to_dict() for child in self.children]
        return result


@dataclass
class CfgGrammar:
    """A context-free grammar."""

    start_symbol: str
    rules: dict[str, list[list[str]]]


def _is_nonterminal(symbol: str) -> bool:
    return symbol.startswith("<") and symbol.endswith(">")


def _collect_symbols(productions: list[list[str]]) -> set[str]:
    symbols: set[str] = set()
    for prod in productions:
        for tok in prod:
            if tok == "":
                continue
            symbols.add(tok)
    return symbols


def compile_cfg_grammar(
    spec: dict[str, list[str]] | str,
    *,
    start_symbol: str = "<start>",
) -> CfgGrammar:
    """Compile a CFG grammar from a dict or BNF string specification."""
    rules: dict[str, list[list[str]]] = {}

    if isinstance(spec, dict):
        for nonterminal, prod_strs in spec.items():
            prods: list[list[str]] = []
            for pstr in prod_strs:
                tokens = pstr.split()
                if not tokens:
                    tokens = [""]
                prods.append(tokens)
            rules[nonterminal] = prods
    elif isinstance(spec, str):
        # BNF lines
        bnf_lines = [line for line in spec.strip().splitlines() if line.strip()]
        if not bnf_lines:
            raise ValueError("Empty BNF specification")
        for line in bnf_lines:
            if "::=" not in line:
                raise ValueError(f"Malformed BNF line (missing '::='): {line!r}")
            lhs_str, rhs_part = line.split("::=", 1)
            lhs = lhs_str.strip()
            if not _is_nonterminal(lhs):
                raise ValueError(f"LHS is not a nonterminal: {lhs!r}")
            alternatives = [alt.strip() for alt in rhs_part.split("|")]
            prods = []
            for alt in alternatives:
                tokens = alt.split() if alt else [""]
                prods.append(tokens)
            rules[lhs] = prods
    else:
        raise ValueError(f"Unsupported spec type: {type(spec).__name__}")

    if not rules:
        raise ValueError("Grammar has no rules")
    for nt, prods in rules.items():
        if not _is_nonterminal(nt):
            raise ValueError(f"Nonterminal key is malformed: {nt!r}")
        if not prods:
            raise ValueError(f"No productions for nonterminal {nt!r}")

    # Collect all referenced nonterminals and verify they exist
    all_referenced: set[str] = set()
    for prods in rules.values():
        all_referenced |= _collect_symbols(prods)
    for ref in all_referenced:
        if _is_nonterminal(ref) and ref not in rules:
            raise ValueError(f"Nonterminal {ref!r} referenced but has no rules")

    if start_symbol not in rules:
        raise ValueError(f"Start symbol {start_symbol!r} not found in grammar rules")

    return CfgGrammar(start_symbol=start_symbol, rules=rules)


def _shortest_terminal_production(
    grammar: CfgGrammar, nonterminal: str
) -> list[str] | None:
    """Find the production with fewest nonterminals (preferring terminal-only)."""
    prods = grammar.rules.get(nonterminal, [])
    if not prods:
        return None
    best: list[str] | None = None
    best_count = float("inf")
    for prod in prods:
        count = sum(1 for tok in prod if _is_nonterminal(tok))
        if count < best_count:
            best_count = count
            best = prod
    return best


def _expand_node(
    grammar: CfgGrammar,
    symbol: str,
    rng: random.Random,
    depth: int,
    max_depth: int,
) -> DerivationNode:
    """Recursively expand a nonterminal into a derivation tree."""
    if not _is_nonterminal(symbol):
        return DerivationNode(symbol=symbol, terminal=symbol)

    prods = grammar.rules.get(symbol, [])
    if not prods:
        return DerivationNode(symbol=symbol, terminal=symbol)

    # At max depth boundary, force the shortest/terminal-only production
    if depth >= max_depth - 1:
        chosen = _shortest_terminal_production(grammar, symbol)
        if chosen is None:
            chosen = prods[0]
    else:
        chosen = rng.choice(prods)

    node = DerivationNode(symbol=symbol)
    for tok in chosen:
        if tok == "":
            continue
        child = _expand_node(grammar, tok, rng, depth + 1, max_depth)
        node.children.append(child)

    # If no children were produced (e.g. empty production), mark as terminal
    if not node.children and chosen == [""]:
        node.terminal = ""

    return node


def generate_derivation_tree(
    grammar: CfgGrammar,
    rng: random.Random,
    *,
    max_depth: int = 8,
) -> DerivationNode:
    """Deterministically expand the start symbol into a derivation tree."""
    return _expand_node(grammar, grammar.start_symbol, rng, 0, max_depth)


def _find_shared_symbols(
    node_a: DerivationNode, node_b: DerivationNode
) -> set[str]:
    """Collect nonterminal symbols present in both trees."""
    syms_a: set[str] = set()
    stack: list[DerivationNode] = [node_a]
    while stack:
        cur = stack.pop()
        if _is_nonterminal(cur.symbol):
            syms_a.add(cur.symbol)
        stack.extend(cur.children)

    syms_b: set[str] = set()
    stack = [node_b]
    while stack:
        cur = stack.pop()
        if _is_nonterminal(cur.symbol):
            syms_b.add(cur.symbol)
        stack.extend(cur.children)

    return syms_a & syms_b


def _find_nodes_with_symbol(
    node: DerivationNode, symbol: str
) -> list[DerivationNode]:
    """Find all nodes matching a given nonterminal symbol."""
    results: list[DerivationNode] = []
    stack: list[DerivationNode] = [node]
    while stack:
        cur = stack.pop()
        if cur.symbol == symbol:
            results.append(cur)
        stack.extend(cur.children)
    return results


def crossover_derivation_trees(
    tree_a: DerivationNode,
    tree_b: DerivationNode,
    rng: random.Random,
) -> DerivationNode:
    """Subtree crossover: splice a matching subtree from tree_b into a copy of tree_a."""
    shared = _find_shared_symbols(tree_a, tree_b)
    result = copy.deepcopy(tree_a)

    if not shared:
        return result

    chosen_symbol = rng.choice(sorted(shared))
    targets = _find_nodes_with_symbol(result, chosen_symbol)
    sources = _find_nodes_with_symbol(tree_b, chosen_symbol)

    if not targets or not sources:
        return result

    target_node = rng.choice(targets)
    source_node = rng.choice(sources)
    replacement = copy.deepcopy(source_node)

    # Replace target_node in-place within the copied tree
    def _replace_in_tree(
        root: DerivationNode, old: DerivationNode, new: DerivationNode
    ) -> bool:
        for i, child in enumerate(root.children):
            if child is old:
                root.children[i] = new
                return True
            if _replace_in_tree(child, old, new):
                return True
        return False

    _replace_in_tree(result, target_node, replacement)
    return result


def generate_cfg_corpus(
    grammar: CfgGrammar,
    count: int = 16,
    *,
    seed: int = 42,
    max_depth: int = 8,
) -> list[bytes]:
    """Generate a deduplicated corpus of derivation tree byte strings."""
    rng = random.Random(seed)
    seen: set[bytes] = set()
    results: list[bytes] = []

    attempts = 0
    max_attempts = count * 10

    while len(results) < count and attempts < max_attempts:
        tree = generate_derivation_tree(grammar, rng, max_depth=max_depth)
        data = tree.render_bytes()
        if data not in seen:
            seen.add(data)
            results.append(data)
        attempts += 1

    return results