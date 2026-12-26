"""Static analysis of fuzz entry points for FuzzIntrospector-style blocker detection."""
from __future__ import annotations

import json
import re
from collections.abc import Callable
from typing import Any, Literal

from pydantic import BaseModel, Field

Category = Literal[
    "magic_check",
    "checksum",
    "length_gate",
    "state_precondition",
    "callback_or_thread",
]

_MAGIC_CHECK_RE = re.compile(
    r"0x[0-9A-Fa-f]{4,}"
    r"|memcmp\("
    r"|startsWith\("
    r"|HasPrefix\("
)
_CHECKSUM_RE = re.compile(
    r"crc32|adler32|sha256|md5|checksum|hmac",
    re.IGNORECASE,
)
_LENGTH_GATE_RE = re.compile(
    r"\b(?:size|len\([^)]*\)|length)\s*<\s*(\d+)",
    re.IGNORECASE,
)
_STATE_PRECONDITION_RE = re.compile(
    r"initialized|is_ready|state\s*!=|magic\s*!=|ctx\s*==\s*NULL",
    re.IGNORECASE,
)
_CALLBACK_THREAD_RE = re.compile(
    r"pthread_|std::thread|mutex|callback|threading\.Lock|sync\.Mutex",
    re.IGNORECASE,
)

_BLOCKER_HINTS: dict[str, str] = {
    "magic_check": "Avoid hard-coded magic-value comparisons; use a stable protocol field.",
    "checksum": "Do not gate execution on checksums; treat the input as untrusted.",
    "length_gate": "Prefer a symmetric bounds check instead of a strict lower bound.",
    "state_precondition": "Remove stateful preconditions so the fuzzer can reach the target.",
    "callback_or_thread": "Drop threading or callback indirection to keep the corpus deterministic.",
}

_MAX_BLOCKERS = 8


class FuzzBlocker(BaseModel):
    category: Category
    evidence: str
    recommendation: str


class BlockerReport(BaseModel):
    blockers: list[FuzzBlocker] = Field(default_factory=list)
    difficulty: Literal["low", "medium", "high"] = "low"

    def format_prompt_block(self) -> str:
        if not self.blockers:
            return ""
        lines = [f"- [{b.category}] {b.evidence} ({b.recommendation})" for b in self.blockers]
        return "\n".join(lines)


def _detect(source: str) -> list[tuple[str, str]]:
    findings: list[tuple[str, str]] = []
    for pattern, category in (
        (_MAGIC_CHECK_RE, "magic_check"),
        (_CHECKSUM_RE, "checksum"),
        (_LENGTH_GATE_RE, "length_gate"),
        (_STATE_PRECONDITION_RE, "state_precondition"),
        (_CALLBACK_THREAD_RE, "callback_or_thread"),
    ):
        for match in pattern.finditer(source):
            if category == "length_gate":
                value = int(match.group(1))
                if value < 8:
                    continue
                evidence = match.group(0)
            else:
                evidence = match.group(0)
            findings.append((category, evidence.strip()))
    return findings


def analyze_fuzz_blockers(symbol: Any) -> BlockerReport:
    source = getattr(symbol, "source_code", "") or ""
    raw = _detect(source)

    seen: set[tuple[str, str]] = set()
    blockers: list[FuzzBlocker] = []
    for category, evidence in raw:
        key = (category, evidence.lower())
        if key in seen:
            continue
        seen.add(key)
        blockers.append(
            FuzzBlocker(
                category=category,
                evidence=evidence,
                recommendation=_BLOCKER_HINTS[category],
            )
        )
        if len(blockers) >= _MAX_BLOCKERS:
            break

    count = len(blockers)
    difficulty: Literal["low", "medium", "high"] = (
        "low" if count == 0 else "medium" if count <= 2 else "high"
    )
    return BlockerReport(blockers=blockers, difficulty=difficulty)


def _truncate(text: str, limit: int) -> str:
    text = text or ""
    if len(text) <= limit:
        return text
    return text[:limit] + "…[truncated]"


def _preview_bytes(payload: bytes, limit: int = 200) -> str:
    safe = bytes(0x20 if 0x20 <= byte < 0x7F else 0x2E for byte in payload)
    text = safe.decode("utf-8", errors="replace")
    text = _truncate(text, limit)
    return text.replace("\n", "\\n").replace("\r", "\\r")


def _extract_candidate_bytes(raw_response: str) -> bytes:
    """Best-effort extraction of candidate bytes from an LLM response.

    Tries a JSON object with ``"payload_hex"`` (hex decoded) or ``"payload"``
    (UTF-8 encoded), then the body of the first fenced code block, and finally
    the stripped raw response encoded as UTF-8.
    """
    if raw_response is None:
        return b""

    stripped = raw_response.strip()

    # 1. JSON object with payload_hex or payload.
    json_text = stripped
    if not json_text.startswith("{"):
        brace_start = json_text.find("{")
        if brace_start != -1:
            json_text = json_text[brace_start:]
    if json_text.startswith("{"):
        try:
            data = json.loads(json_text)
        except (json.JSONDecodeError, ValueError):
            data = None
        if isinstance(data, dict):
            if isinstance(data.get("payload_hex"), str):
                try:
                    return bytes.fromhex(data["payload_hex"].strip().replace(" ", "").replace(":", ""))
                except ValueError:
                    pass
            if data.get("payload") is not None:
                payload = data["payload"]
                if isinstance(payload, str):
                    return payload.encode("utf-8")
                if isinstance(payload, list):
                    return bytes(int(v) & 0xFF for v in payload if str(v).strip().isdigit())

    # 2. First fenced code block body.
    match = re.search(r"```(?:\w+)?\s*(.*?)```", stripped, re.DOTALL)
    if match:
        body = match.group(1).strip("\n").strip()
        if body:
            return body.encode("utf-8")

    # 3. Fall back to the stripped raw response.
    return stripped.encode("utf-8")


def _render_failing_witnesses(failing_witnesses: list[bytes], limit: int = 5) -> str:
    if not failing_witnesses:
        return "(none)"
    rendered = []
    for index, payload in enumerate(failing_witnesses[:limit], start=1):
        hex_repr = payload.hex()
        preview = _preview_bytes(payload)
        rendered.append(f"    {index}. hex={hex_repr} preview={preview!r}")
    if len(failing_witnesses) > limit:
        rendered.append(f"    … and {len(failing_witnesses) - limit} more")
    return "\n".join(rendered)


def solve_semantic_blocker_iteratively(
    blocker: FuzzBlocker | str,
    code_slice: str,
    failing_witnesses: list[bytes],
    llm_call: Callable[[str], str],
    *,
    validator_fn: Callable[[bytes], bool] | None = None,
    max_iterations: int = 3,
) -> SemanticSolveResult:
    """Iteratively drive an LLM to synthesize a payload that satisfies a blocker."""
    if isinstance(blocker, FuzzBlocker):
        blocker_summary = f"[{blocker.category}] {blocker.evidence} ({blocker.recommendation})"
    else:
        blocker_summary = str(blocker)

    bounded_code = _truncate(code_slice, 4000)
    bounded_witnesses = failing_witnesses[:5]

    iterations_used = 0
    history: list[SemanticSolveIteration] = []

    for i in range(1, max(1, max_iterations) + 1):
        failing_block = _render_failing_witnesses(bounded_witnesses)
        prior_feedback = "\n".join(f"- Iteration {it.iteration}: {it.feedback}" for it in history)

        prompt = (
            "You are helping a fuzzer escape a semantic constraint.\n"
            f"BLOCKER: {blocker_summary}\n"
            f"CODE SLICE:\n```\n{bounded_code}\n```\n"
            f"RECOMMENDATION: {blocker.recommendation if isinstance(blocker, FuzzBlocker) else ''}\n"
            f"FAILING WITNESSES (must NOT satisfy the constraint):\n{failing_block}\n"
        )
        if prior_feedback:
            prompt += f"\nPRIOR FAILED ATTEMPTS:\n{prior_feedback}\n"
        prompt += (
            "\nReturn a single byte payload (as hex, or inside a fenced code block) that is "
            "likely to satisfy the constraint. Keep the payload minimal."
        )

        try:
            raw = llm_call(prompt)
        except Exception as exc:  # noqa: BLE001 - treat any failure as a failed iteration
            history.append(
                SemanticSolveIteration(
                    iteration=i,
                    prompt_excerpt=_truncate(prompt, 500),
                    raw_response=_truncate(str(exc), 500),
                    satisfied=False,
                    feedback=f"llm_call raised: {exc}",
                )
            )
            iterations_used = i
            continue

        candidate = _extract_candidate_bytes(raw)
        ok = bool(validator_fn(candidate)) if validator_fn is not None else bool(candidate)

        if ok:
            return SemanticSolveResult(
                blocker_summary=blocker_summary,
                solved=True,
                iterations_used=i,
                winning_payload_hex=candidate.hex(),
                iterations=history,
            )

        history.append(
            SemanticSolveIteration(
                iteration=i,
                prompt_excerpt=_truncate(prompt, 500),
                raw_response=_truncate(raw, 500),
                candidate_bytes_hex=candidate.hex(),
                satisfied=False,
                feedback="Validator rejected candidate.",
            )
        )
        bounded_witnesses.append(candidate)
        iterations_used = i

    return SemanticSolveResult(
        blocker_summary=blocker_summary,
        solved=False,
        iterations_used=iterations_used if iterations_used else len(history),
        iterations=history,
    )


class SemanticSolveIteration(BaseModel):
    iteration: int
    prompt_excerpt: str
    raw_response: str
    candidate_bytes_hex: str = ""
    satisfied: bool = False
    feedback: str = ""


class SemanticSolveResult(BaseModel):
    blocker_summary: str
    solved: bool
    iterations_used: int
    winning_payload_hex: str = ""
    iterations: list[SemanticSolveIteration] = Field(default_factory=list)