from __future__ import annotations

from typing import Any

from fuzzer_llm.ingestion.stateful_graph import (
    ApiSequence,
    build_stateful_sequences,
    render_sequence_hint,
)


def build_sequence_index(symbols: list[Any]) -> dict[str, ApiSequence]:
    """Return {container_name: ApiSequence} for all containers with >= 2 methods."""
    sequences = build_stateful_sequences(symbols)
    index: dict[str, ApiSequence] = {}
    for seq in sequences:
        if len(seq.init_methods) + len(seq.mutator_methods) + len(seq.query_methods) + len(seq.cleanup_methods) >= 2:
            index[seq.container] = seq
    return index


def sequence_hint_for_symbol(
    symbol: Any,
    index: dict[str, ApiSequence],
) -> str:
    """Return a concise stateful lifecycle hint string for `symbol`, or ''."""
    qualname = getattr(symbol, "qualname", "")
    if not qualname or "." not in qualname:
        return ""
    container = qualname.split(".", 1)[0]
    seq = index.get(container)
    if seq is None:
        return ""
    hint = render_sequence_hint(seq)
    return hint[:500]
