"""M732: Deterministic in-process adversarial self-fuzzer for FuzzerLLM's own
offline parsers and Murmur-style JSONL framing edge cases.

Pure Python stdlib. Cycles through six mutation kinds across all registered
parsers, catching unexpected exceptions as SelfFuzzFindings.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from fuzzer_llm.benchmarks.release_gate import (
    evaluate_release_gate,
    render_release_gate_markdown,
)
from fuzzer_llm.ingestion.introspector_blocker import score_introspector_blockers
from fuzzer_llm.verification.format_profiler import format_profile_to_afl_dict
from fuzzer_llm.verification.harness_grader_v2 import grade_harness_v2
from fuzzer_llm.verification.sanitizer_log_parser import parse_sanitizer_log

MUTATION_KINDS: tuple[str, ...] = (
    "truncated_utf8",
    "nested_json",
    "extreme_int",
    "nan_inf",
    "nul_byte",
    "path_traversal",
)


@dataclass(frozen=True)
class SelfFuzzFinding:
    """A single unhandled exception discovered during self-fuzzing."""

    parser: str
    mutation: str
    iteration: int
    exception_type: str
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "parser": self.parser,
            "mutation": self.mutation,
            "iteration": self.iteration,
            "exception_type": self.exception_type,
            "message": self.message,
        }


@dataclass(frozen=True)
class SelfFuzzScorecard:
    """Aggregate results from a self-fuzz campaign."""

    iterations: int
    parsers_tested: tuple[str, ...]
    total_executions: int
    unhandled_crashes: int
    findings: list[SelfFuzzFinding]

    def to_dict(self) -> dict[str, Any]:
        return {
            "iterations": self.iterations,
            "parsers_tested": list(self.parsers_tested),
            "total_executions": self.total_executions,
            "unhandled_crashes": self.unhandled_crashes,
            "findings": [f.to_dict() for f in self.findings],
        }


def mutate_payload(seed: int, kind: str) -> str:
    """Deterministically generate an adversarial string for *kind* using *seed*.

    Each mutation kind produces a distinct class of hostile input designed to
    probe parser robustness.  The *seed* value varies the payload so that
    repeated iterations exercise different edge-case boundaries.
    """
    if kind == "truncated_utf8":
        # Lone surrogates and truncated multi-byte sequences encoded as
        # surrogateescape, plus Murmur-style truncated JSONL records.
        parts = [
            "\ud800",  # lone high surrogate
            "\udc00",  # lone low surrogate
            "\ud800\ud800",  # double high surrogate pair
            '{"key": "val',  # truncated JSONL record (Murmur framing)
            '{"bytes": "\\xed\\xa0\\x80"}',  # CESU-8 encoded U+D800
        ]
        return parts[seed % len(parts)]

    if kind == "nested_json":
        # Deeply nested JSON: {"a": {"a": ... }} repeated *depth* times.
        depth = (seed % 256) + 1
        payload = '{"a":' * depth
        return payload

    if kind == "extreme_int":
        # Enormous integer literal that overflows any native int type.
        magnitude = ((seed % 500) + 100) * 8
        digits = "9" * magnitude
        return f'{{"value": {digits}}}'

    if kind == "nan_inf":
        # IEEE special float literals — not valid JSON but parsers may choke.
        tokens = ["NaN", "-NaN", "Infinity", "-Infinity", "+Infinity"]
        token = tokens[seed % len(tokens)]
        return f'{{"value": {token}}}'

    if kind == "nul_byte":
        # Embedded NUL bytes interleaved with printable content.
        filler = "A" * ((seed % 64) + 1)
        return filler + "\x00" + filler + "\x00" + filler

    if kind == "path_traversal":
        # Directory traversal sequences targeting sensitive system paths.
        depth = (seed % 32) + 1
        segments = "../" * depth
        targets = ["etc/passwd", "etc/shadow", "proc/self/environ"]
        target = targets[seed % len(targets)]
        return f"{segments}{target}"

    # Fallback for unknown mutation kind — return empty string.
    return ""


def _safe_murmur_jsonl_line(line: str) -> dict[str, Any] | None:
    """Murmur-style JSONL line parser wrapper with defensive edge-case handling.

    Attempts to parse *line* as a single JSON object.  Returns ``None`` for
    blank, non-object, or malformed payloads rather than raising.
    """
    stripped = line.strip()
    if not stripped:
        return None
    try:
        parsed = json.loads(stripped)
    except (json.JSONDecodeError, ValueError, TypeError, RecursionError):
        return None
    if not isinstance(parsed, dict):
        return None
    return parsed


def _parsers_tested() -> tuple[str, ...]:
    """Return the canonical ordered list of parser identifiers under test."""
    return (
        "parse_sanitizer_log",
        "score_introspector_blockers",
        "format_profile_to_afl_dict",
        "evaluate_release_gate",
        "render_release_gate_markdown",
        "grade_harness_v2",
        "safe_murmur_jsonl_line",
    )


def _invoke_parser(name: str, payload: str) -> None:
    """Dispatch *payload* to the named parser.  May raise on malformed input."""
    if name == "parse_sanitizer_log":
        parse_sanitizer_log(payload)

    elif name == "score_introspector_blockers":
        try:
            obj = json.loads(payload)
        except (json.JSONDecodeError, ValueError):
            obj = {}
        score_introspector_blockers(obj)  # type: ignore[arg-type]

    elif name == "format_profile_to_afl_dict":
        try:
            obj = json.loads(payload)
        except (json.JSONDecodeError, ValueError):
            obj = {}
        if not isinstance(obj, dict):
            obj = {}
        format_profile_to_afl_dict(obj)

    elif name == "evaluate_release_gate":
        try:
            obj = json.loads(payload)
        except (json.JSONDecodeError, ValueError):
            obj = {}
        if not isinstance(obj, dict):
            obj = {}
        evaluate_release_gate({}, obj)

    elif name == "render_release_gate_markdown":
        # Build a minimal valid report so render always has structure to work with.
        gate_report = evaluate_release_gate({}, {})
        # Inject adversarial payload into a field that gets rendered.
        gate_report["verdict"] = payload[:256]  # type: ignore[assignment]
        render_release_gate_markdown(gate_report)

    elif name == "grade_harness_v2":
        grade_harness_v2(payload, language="c")

    elif name == "safe_murmur_jsonl_line":
        _safe_murmur_jsonl_line(payload)


def run_parser_self_fuzz(iterations: int = 200) -> SelfFuzzScorecard:
    """Run a deterministic adversarial self-fuzz campaign.

    Clamps *iterations* to ``1..=2000``.  Each iteration cycles through all
    six :data:`MUTATION_KINDS` and invokes every registered parser plus the
    safe Murmur-style JSONL line parser wrapper.  Any unexpected ``Exception``
    is recorded as a :class:`SelfFuzzFinding`.

    Returns:
        A :class:`SelfFuzzScorecard` summarising the campaign results.
    """
    clamped = max(1, min(iterations, 2000))
    parser_names = _parsers_tested()
    findings: list[SelfFuzzFinding] = []
    total_executions = 0

    for iteration in range(clamped):
        for kind in MUTATION_KINDS:
            payload = mutate_payload(iteration, kind)
            for parser_name in parser_names:
                total_executions += 1
                try:
                    _invoke_parser(parser_name, payload)
                except Exception as exc:
                    findings.append(
                        SelfFuzzFinding(
                            parser=parser_name,
                            mutation=kind,
                            iteration=iteration,
                            exception_type=type(exc).__name__,
                            message=str(exc)[:256],
                        )
                    )

    return SelfFuzzScorecard(
        iterations=clamped,
        parsers_tested=parser_names,
        total_executions=total_executions,
        unhandled_crashes=len(findings),
        findings=findings,
    )