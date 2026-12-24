from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fuzzer_llm.ingestion.grammar_extractor import ExtractedGrammar

__all__ = ["build_grammar_automaton", "write_grammar_automaton"]


def build_grammar_automaton(grammar: ExtractedGrammar) -> dict[str, Any]:
    states: list[int] = [0, 1]
    final_states: list[int] = [1]
    transitions: list[dict[str, Any]] = []

    for production in grammar.productions:
        symbols = list(production.symbols)
        if not symbols:
            continue

        current = 0
        for index, symbol in enumerate(symbols):
            if index == len(symbols) - 1:
                target = 1
            else:
                target = len(states) + 1
                states.append(target)

            transitions.append(
                {"from": current, "symbol": symbol, "to": target}
            )
            current = target

    return {
        "format": "gramatron-lite-v1",
        "start_state": 0,
        "states": sorted(set(states)),
        "final_states": final_states,
        "transitions": transitions,
    }


def write_grammar_automaton(grammar: ExtractedGrammar, out_path: Path) -> Path:
    automaton = build_grammar_automaton(grammar)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(automaton, indent=2, sort_keys=True))
    return out_path
