from __future__ import annotations

import re
from dataclasses import dataclass, field

from fuzzer_llm.verification.smoke_runner import SmokeResult

_DICT_BEGIN = "Recommended dictionary."
_DICT_END = "End of recommended dictionary."
_LIM_RE = re.compile(r"lim:\s*([0-9,]+)")
_QUOTED_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
_JUNK_BYTES = frozenset({"\x00", "\x01", "\xff"})

_PROMPT_MAX_CHARS = 1200


@dataclass(frozen=True)
class CoverageMutationPlan:
    strategy: str  # "fix_instrumentation" | "add_structural_seeds" | "widen_input_len" | "deepen_api_sequence" | "harvest_dict" | "hold"
    priority: int  # 1 (highest) .. 5 (lowest)
    recommended_dict_tokens: list[str] = field(default_factory=list)
    suggestions: list[str] = field(default_factory=list)
    prompt_block: str = ""


def _is_junk_token(token: str) -> bool:
    """True when every byte of the token is null/0x01/0xFF filler (raw or octal-escaped)."""
    if not token:
        return True
    if all(ch in _JUNK_BYTES for ch in token):
        return True
    stripped = re.sub(r"\\(?:000|001|377)|\\x(?:00|01|ff|FF)", "", token)
    return not stripped


def extract_recommended_dict_tokens(log_text: str, *, max_tokens: int = 24) -> list[str]:
    """Extract deduplicated quoted dictionary tokens from a libFuzzer log.

    Only tokens between ``Recommended dictionary.`` and
    ``End of recommended dictionary.`` are considered. Pure
    null/0x01/0xFF junk tokens are skipped. Order is preserved and at
    most ``max_tokens`` tokens are returned.
    """
    if max_tokens <= 0:
        return []
    begin = log_text.find(_DICT_BEGIN)
    if begin < 0:
        return []
    end = log_text.find(_DICT_END, begin + len(_DICT_BEGIN))
    section = log_text[begin:] if end < 0 else log_text[begin:end]

    tokens: list[str] = []
    seen: set[str] = set()
    for match in _QUOTED_RE.finditer(section):
        token = match.group(1)
        if not token or token in seen or _is_junk_token(token):
            continue
        seen.add(token)
        tokens.append(token)
        if len(tokens) >= max_tokens:
            break
    return tokens


def _parse_final_input_length(raw_log: str) -> int | None:
    """Return the last reported ``lim:`` value, or None if absent."""
    matches = _LIM_RE.findall(raw_log)
    if not matches:
        return None
    try:
        return int(matches[-1].replace(",", ""))
    except ValueError:
        return None


def _build_prompt_block(
    strategy: str,
    *,
    suggestions: list[str],
    tokens: list[str],
    cov_edges: int,
    execs: int,
) -> str:
    lines = [
        "[coverage-feedback] mutation strategy: "
        f"{strategy} (cov_edges={cov_edges}, execs={execs})",
    ]
    if suggestions:
        lines.append("Required changes:")
        lines.extend(f"- {suggestion}" for suggestion in suggestions)
    if tokens:
        preview = ", ".join(f'"{token}"' for token in tokens[:12])
        lines.append(f"Harvest these dictionary tokens verbatim: {preview}")
        if len(tokens) > 12:
            lines.append(f"... plus {len(tokens) - 12} more tokens.")
    block = "\n".join(lines)
    if len(block) > _PROMPT_MAX_CHARS:
        block = block[: _PROMPT_MAX_CHARS - 3] + "..."
    return block


def build_coverage_mutation_plan(
    result: SmokeResult,
    *,
    raw_log: str = "",
    min_cov_edges: int = 20,
    target_is_stateful: bool = False,
) -> CoverageMutationPlan:
    """Derive a mutation plan from a smoke result and raw libFuzzer log.

    Branch priority (first match wins):

    1. ``fix_instrumentation`` — blind harness / no coverage signal.
    2. ``add_structural_seeds`` — very low edge coverage despite execs.
    3. ``widen_input_len`` — final ``lim:`` stuck at/below 64 with many execs.
    4. ``deepen_api_sequence`` — stateful target with shallow coverage.
    5. ``harvest_dict`` — libFuzzer recommended dictionary available.
    6. ``hold`` — nothing actionable.
    """
    tokens = extract_recommended_dict_tokens(raw_log)

    strategy: str
    priority: int
    suggestions: list[str] = []

    if result.blind_warning or result.status == "passed_blind":
        strategy = "fix_instrumentation"
        priority = 1
        suggestions = [
            "Compile the harness with coverage instrumentation "
            "(e.g. -fsanitize=fuzzer,address plus coverage flags).",
            "Verify the target source is linked into the harness and the "
            "FuzzedDataProvider is consumed by the actual API under test.",
            "Regenerate the harness so coverage edges are visible before "
            "attempting any further mutation.",
        ]
    elif result.cov_edges < min_cov_edges and result.execs > 100:
        strategy = "add_structural_seeds"
        priority = 2
        suggestions = [
            "Seed inputs with boundary values (min/max ints, empty and "
            "max-length buffers, 0 and 1 element containers).",
            "Include malformed inputs (truncated headers, invalid magic "
            "bytes, corrupted length prefixes).",
            "Include nested structures (lists of dicts of lists, deeply "
            "parenthesized expressions).",
            "Include unicode edge cases (NUL bytes, combining characters, "
            "surrogate pairs, overlong encodings).",
            "Include format-specific seeds matching the target's expected "
            "wire/serialization format (magic headers, valid TLV records).",
        ]
    else:
        final_lim = _parse_final_input_length(raw_log)
        if final_lim is not None and final_lim <= 64 and result.execs > 1000:
            strategy = "widen_input_len"
            priority = 2
            suggestions = [
                "Add -len_control=0 to the fuzzer flags so input length can "
                "grow beyond the current limit.",
                "Provide larger initial structural seeds (multi-kilobyte "
                "valid inputs) to escape the small-input coverage plateau.",
                "Ensure ConsumeBytes/ConsumeRandomLengthString calls are not "
                "artificially capped in the harness.",
            ]
        elif target_is_stateful and result.cov_edges < min_cov_edges * 3:
            strategy = "deepen_api_sequence"
            priority = 3
            suggestions = [
                "Drive multi-step state transitions: init -> configure -> "
                "operate -> teardown, consuming each step from "
                "FuzzedDataProvider.",
                "Model state in the harness (e.g. an enum of operation "
                "kinds consumed per iteration) so sequences beyond a single "
                "call are explored.",
                "Reuse earlier outputs (handles, ids, digests) as inputs to "
                "later calls to reach deeper states.",
            ]
        elif tokens:
            strategy = "harvest_dict"
            priority = 4
            suggestions = [
                "Inject the harvested dictionary tokens into the fuzzer "
                "dictionary (-dict=...) or as literal constants in the harness.",
                "Bias input generation so these tokens are emitted with high "
                "probability by the LLM synthesizer.",
            ]
        else:
            strategy = "hold"
            priority = 5
            suggestions = [
                "Coverage signal is healthy; keep the current harness and "
                "let the campaign run longer before further mutation.",
            ]

    prompt_block = _build_prompt_block(
        strategy,
        suggestions=suggestions,
        tokens=tokens if strategy == "harvest_dict" else [],
        cov_edges=result.cov_edges,
        execs=result.execs,
    )
    return CoverageMutationPlan(
        strategy=strategy,
        priority=priority,
        recommended_dict_tokens=tokens if strategy == "harvest_dict" else [],
        suggestions=suggestions,
        prompt_block=prompt_block,
    )


def compute_coverage_efficiency(result: SmokeResult) -> float:
    """Coverage edges discovered per second of fuzzing time.

    Returns ``0.0`` when no edges were covered; otherwise rounds to two
    decimal places.
    """
    if result.cov_edges == 0:
        return 0.0
    return round(result.cov_edges / max(1.0, result.duration_seconds), 2)
