"""HarnessAgent multi-agent synthesis loop (M477).

Coordinates three roles over a bounded number of rounds:

* Planner: produces a ``HarnessPlan`` once, before any code is written.
* Coder: synthesizes or repairs harness code given the plan and the last triage.
* Compiler-triage: classifies verifier diagnostics into a ``TriageSummary``.

All roles are injectable. The default planner and triage are deterministic and
make no LLM or network calls.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from typing import Any

from pydantic import BaseModel, Field

try:  # Optional: reuse the project triage helper when it is available.
    from fuzzer_llm.harness_synthesis.compiler_triage import (
        triage_compiler_stderr as _external_triage,
    )
except ImportError:  # pragma: no cover - depends on package layout
    _external_triage = None


class HarnessPlan(BaseModel):
    """Structured plan produced by the planner role."""

    setup_invariants: list[str] = Field(default_factory=list)
    api_sequence: list[str] = Field(default_factory=list)
    edge_cases: list[str] = Field(default_factory=list)
    notes: str = ""


class TriageSummary(BaseModel):
    """Compact classification of a compiler or verifier failure."""

    error_kind: str = "unknown"
    missing_symbol: str = ""
    minimal_context: str = ""
    suggested_fix: str = ""


class MultiAgentRound(BaseModel):
    """Record of a single coder/verify iteration."""

    round_index: int
    code: str
    passed: bool
    diagnostics: str = ""
    triage: TriageSummary | None = None


class MultiAgentResult(BaseModel):
    """Final outcome of a multi-agent synthesis run."""

    target_id: str
    plan: HarnessPlan
    final_code: str
    passed: bool
    rounds: list[MultiAgentRound] = Field(default_factory=list)
    exhausted: bool = False


PlannerFn = Callable[[Any], HarnessPlan]
CoderFn = Callable[[Any, HarnessPlan, TriageSummary | None, str], str]
TriageFn = Callable[[Any, str, str], TriageSummary]
VerifyFn = Callable[[str], tuple[bool, str]]


_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_QUOTED_RE = re.compile(r"[`'\"]([A-Za-z_][A-Za-z0-9_]*)[`'\"]")


def _field(obj: Any, key: str, default: Any = None) -> Any:
    """Read ``key`` from a mapping or an attribute-bearing object."""
    if isinstance(obj, Mapping):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _symbol_name(symbol: Any) -> str:
    name = _field(symbol, "name", None) or _field(symbol, "qualified_name", None)
    return str(name) if name else "unknown_symbol"


def _symbol_params(symbol: Any) -> list[tuple[str, str]]:
    raw = _field(symbol, "params", None)
    if raw is None:
        raw = _field(symbol, "parameters", None)
    if not raw:
        return []
    out: list[tuple[str, str]] = []
    for idx, param in enumerate(raw):
        if isinstance(param, str):
            out.append((param, "unknown"))
            continue
        pname = _field(param, "name", None) or f"arg{idx}"
        ptype = _field(param, "type", None) or _field(param, "type_name", None) or "unknown"
        out.append((str(pname), str(ptype)))
    return out


def default_heuristic_planner(symbol: Any) -> HarnessPlan:
    """Build a deterministic plan from a ``SymbolNode`` or dict without any LLM."""
    name = _symbol_name(symbol)
    params = _symbol_params(symbol)

    invariants: list[str] = []
    args: list[str] = []
    edge_cases: list[str] = []

    for pname, ptype in params:
        args.append(pname)
        lowered = ptype.lower()
        invariants.append(f"`{pname}` has declared type `{ptype}` and is initialized")
        if "*" in ptype or "ptr" in lowered or "pointer" in lowered:
            invariants.append(f"`{pname}` is NULL-checked or points to valid storage")
            edge_cases.append(f"`{pname}` is NULL")
        if "size" in lowered or "len" in lowered or "count" in lowered:
            edge_cases.append(f"`{pname}` is zero (empty input boundary)")
            edge_cases.append(f"`{pname}` is oversized (exceeds expected maximum)")
        elif "char" in lowered or "byte" in lowered or "str" in lowered or "buf" in lowered:
            edge_cases.append(f"`{pname}` is empty")
            edge_cases.append(f"`{pname}` is oversized (beyond fixed buffer bounds)")
        else:
            edge_cases.append(f"`{pname}` at boundary value (0 or type minimum/maximum)")

    if not params:
        edge_cases.append("no parameters: call with no inputs and repeated invocation")

    call = f"{name}({', '.join(args)})"
    api_sequence = [f"invoke target `{call}` with fuzzer-provided inputs"]

    return HarnessPlan(
        setup_invariants=invariants,
        api_sequence=api_sequence,
        edge_cases=edge_cases,
        notes=f"heuristic plan for {name}",
    )


def _inline_triage(diagnostics: str) -> TriageSummary:
    """Safe, dependency-free classification of verifier diagnostics."""
    text = diagnostics or ""
    lowered = text.lower()

    if not text.strip():
        return TriageSummary(error_kind="unknown", minimal_context="", suggested_fix="")

    if "undefined reference" in lowered or "unresolved external" in lowered:
        kind = "link_error"
        fix = "link against the library providing the missing symbol"
    elif "implicit declaration" in lowered or "was not declared" in lowered or (
        "undeclared" in lowered
    ):
        kind = "missing_symbol"
        fix = "include the header declaring the symbol or correct its spelling"
    elif "no such file" in lowered:
        kind = "missing_include"
        fix = "add the missing include path or header"
    elif ("syntax error" in lowered) or ("expected" in lowered and "before" in lowered):
        kind = "syntax_error"
        fix = "fix the syntax at the reported location"
    elif "error:" in lowered:
        kind = "compile_error"
        fix = "resolve the first reported compiler error"
    else:
        kind = "runtime_failure"
        fix = "inspect the sanitizer or runtime report"

    missing = ""
    match = _QUOTED_RE.search(text)
    if match:
        missing = match.group(1)
    elif kind in ("missing_symbol", "link_error"):
        ident = _IDENT_RE.search(text)
        if ident:
            missing = ident.group(0)

    first_line = next((ln.strip() for ln in text.splitlines() if ln.strip()), "")
    return TriageSummary(
        error_kind=kind,
        missing_symbol=missing,
        minimal_context=first_line[:300],
        suggested_fix=fix,
    )


def default_rule_triage(symbol: Any, code: str, diagnostics: str) -> TriageSummary:
    """Deterministic triage using ``triage_compiler_stderr`` when importable."""
    if _external_triage is not None:
        try:
            result = _external_triage(diagnostics)
        except (TypeError, ValueError, AttributeError):
            result = None
        if isinstance(result, TriageSummary):
            return result
        if isinstance(result, Mapping):
            allowed = set(TriageSummary.model_fields)
            filtered = {k: v for k, v in result.items() if k in allowed}
            try:
                return TriageSummary(**filtered)
            except (TypeError, ValueError):
                pass
    return _inline_triage(diagnostics)


def run_multi_agent_synthesis(
    symbol: Any,
    *,
    planner_fn: PlannerFn | None = None,
    coder_fn: CoderFn,
    triage_fn: TriageFn | None = None,
    verify_fn: VerifyFn,
    max_rounds: int = 3,
) -> MultiAgentResult:
    """Run planner once, then coder/verify/triage rounds until success or exhaustion."""
    rounds_limit = max(1, max_rounds)
    plan = (planner_fn or default_heuristic_planner)(symbol)
    triage_impl: TriageFn = triage_fn or default_rule_triage

    target_id = _symbol_name(symbol)
    rounds: list[MultiAgentRound] = []
    last_triage: TriageSummary | None = None
    last_code = ""

    for round_index in range(1, rounds_limit + 1):
        code = coder_fn(symbol, plan, last_triage, last_code)
        passed, diagnostics = verify_fn(code)

        if passed:
            rounds.append(
                MultiAgentRound(
                    round_index=round_index,
                    code=code,
                    passed=True,
                    diagnostics=diagnostics,
                )
            )
            return MultiAgentResult(
                target_id=target_id,
                plan=plan,
                final_code=code,
                passed=True,
                rounds=rounds,
                exhausted=False,
            )

        last_triage = triage_impl(symbol, code, diagnostics)
        rounds.append(
            MultiAgentRound(
                round_index=round_index,
                code=code,
                passed=False,
                diagnostics=diagnostics,
                triage=last_triage,
            )
        )
        last_code = code

    return MultiAgentResult(
        target_id=target_id,
        plan=plan,
        final_code=last_code,
        passed=False,
        rounds=rounds,
        exhausted=True,
    )


__all__ = [
    "CoderFn",
    "HarnessPlan",
    "MultiAgentResult",
    "MultiAgentRound",
    "PlannerFn",
    "TriageFn",
    "TriageSummary",
    "VerifyFn",
    "default_heuristic_planner",
    "default_rule_triage",
    "run_multi_agent_synthesis",
]