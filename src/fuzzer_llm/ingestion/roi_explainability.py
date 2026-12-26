"""ROI Explainability and Parameter-to-Sink Taint Reachability.

Pure stdlib, fully offline, ReDoS-safe (linear scanning only) analysis that
explains why a target received its ROI score and tracks whether function
parameters can reach dangerous sinks (directly or via 1-hop assignment).
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

__all__ = [
    "RoiFactor",
    "TaintReachabilityReport",
    "RoiExplanation",
    "score_taint_reachability",
    "explain_target_roi",
    "explain_repository_roi",
]

_MAX_SOURCE_CHARS = 200_000
_MAX_FUNCS = 400
_MAX_BODY_LINES = 400

_SINKS = (
    "memcpy", "strcpy", "sprintf", "eval", "exec", "pickle.loads",
    "yaml.load", "subprocess", "unsafe", "slice", "unwrap",
    "from_raw_parts", "json.loads", "xml", "sql", "open", "system",
    "read", "decode", "parse",
)

_SINK_RE = re.compile(
    r"\b(?:{})\b".format("|".join(re.escape(s) for s in _SINKS)),
    re.IGNORECASE,
)

_FUNC_RE = re.compile(
    r"\b(?:func\s+(\w+)\s*\(([^)]*)"
    r"|fn\s+(\w+)\s*(?:<[^>]*>)?\s*\(([^)]*)"
    r"|def\s+(\w+)\s*\(([^)]*)"
    r"|(?:function\s+)?(\w+)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*=>"
    r"|(?:function\s+)?(\w+)\s*=\s*(?:async\s*)?function\s*\(([^)]*)"
    r"|(\w+)\s*\(([^)]*)\)\s*\{)",
    re.MULTILINE,
)

_ASSIGN_RE = re.compile(r"^\s*([A-Za-z_$][\w$]*)\s*=\s*(.+)$")
_LITERAL_RE = re.compile(r"^\s*(?:[-+]?\d+(?:\.\d+)?|'[^']*'|\"[^\"]*\"|true|false|null|None)\s*$")
_IDENT_RE = re.compile(r"[A-Za-z_$][\w$]*")


@dataclass
class RoiFactor:
    name: str
    contribution: float
    evidence: str


@dataclass
class TaintReachabilityReport:
    reachability_score: float = 0.0
    reachable_sink_details: list[dict[str, Any]] = field(default_factory=list)
    dead_sink_count: int = 0
    function_count: int = 0
    total_sinks: int = 0


@dataclass
class RoiExplanation:
    file_path: str
    language: str
    roi_score: float
    tier: str
    factors: list[RoiFactor] = field(default_factory=list)
    taint_report: TaintReachabilityReport | None = None
    summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_path": self.file_path,
            "language": self.language,
            "roi_score": self.roi_score,
            "tier": self.tier,
            "factors": [
                {"name": f.name, "contribution": f.contribution, "evidence": f.evidence}
                for f in self.factors
            ],
            "taint_report": (
                {
                    "reachability_score": self.taint_report.reachability_score,
                    "reachable_sink_details": list(self.taint_report.reachable_sink_details),
                    "dead_sink_count": self.taint_report.dead_sink_count,
                    "function_count": self.taint_report.function_count,
                    "total_sinks": self.taint_report.total_sinks,
                }
                if self.taint_report is not None
                else None
            ),
            "summary": self.summary,
        }


def _cap(source: str) -> str:
    if not isinstance(source, str):
        return ""
    return source[:_MAX_SOURCE_CHARS]


def _parse_params(raw: str) -> list[str]:
    params: list[str] = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        # Strip leading pointer/reference characters, then take the trailing
        # identifier so that e.g. "const char *buf" yields "buf".
        cleaned = part.lstrip("*&")
        tokens = _IDENT_RE.findall(cleaned)
        # Filter out type keywords to find the actual parameter name
        _TYPE_KEYWORDS = {"self", "cls", "void", "const", "mut", "let",
                          "unsigned", "signed", "long", "short", "int",
                          "char", "float", "double", "bool", "auto",
                          "register", "volatile", "static", "extern",
                          "inline", "size_t", "uint8_t", "uint16_t",
                          "uint32_t", "uint64_t", "int8_t", "int16_t",
                          "int32_t", "int64_t", "ssize_t"}
        name = ""
        for token in tokens:
            if token not in _TYPE_KEYWORDS:
                name = token
                break
        # Fallback: if all tokens are keywords, take the last one
        if not name and tokens:
            name = tokens[-1]
        if name:
            params.append(name)
    return params


def _python_functions(source: str) -> list[tuple[str, list[str], str]]:
    results: list[tuple[str, list[str], str]] = []
    try:
        tree = ast.parse(source)
    except Exception:
        return results
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            params = [a.arg for a in node.args.args if a.arg not in {"self", "cls"}]
            try:
                body = ast.get_source_segment(source, node) or ""
            except Exception:
                body = ""
            results.append((node.name, params, body))
            if len(results) >= _MAX_FUNCS:
                break
    return results


def _regex_functions(source: str) -> list[tuple[str, list[str], str]]:
    results: list[tuple[str, list[str], str]] = []
    for match in _FUNC_RE.finditer(source):
        groups = match.groups()
        name = ""
        raw_params = ""
        for idx in range(0, len(groups), 2):
            if groups[idx]:
                name, raw_params = groups[idx], groups[idx + 1] or ""
                break
        if not name:
            continue
        start = match.end()
        body = source[start:start + 4000]
        results.append((name, _parse_params(raw_params), body))
        if len(results) >= _MAX_FUNCS:
            break
    return results


def _analyze_function(name: str, params: list[str], body: str) -> tuple[list[dict[str, Any]], int]:
    tainted: set[str] = set(params)
    reachable: list[dict[str, Any]] = []
    dead = 0
    lines = body.splitlines()[:_MAX_BODY_LINES]
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        assign = _ASSIGN_RE.match(line)
        if assign:
            lhs, rhs = assign.group(1), assign.group(2)
            idents = _IDENT_RE.findall(rhs)
            if any(v in tainted for v in idents):
                tainted.add(lhs)
        sink_match = _SINK_RE.search(line)
        if sink_match and not _LITERAL_RE.match(stripped):
            sink = sink_match.group(0).lower()
            if tainted and any(re.search(r"\b" + re.escape(v) + r"\b", line) for v in tainted):
                reachable.append(
                    {"function": name, "sink": sink, "params": sorted(tainted & set(params))}
                )
            elif not params or not _LITERAL_RE.match(stripped.split(sink_match.group(0))[1].strip()):
                dead += 1
    return reachable, dead


def score_taint_reachability(source: str, language: str = "python") -> TaintReachabilityReport:
    report = TaintReachabilityReport()
    try:
        text = _cap(source)
        if not text.strip():
            return report
        lang = (language or "python").strip().lower()
        funcs = _python_functions(text) if lang == "python" else _regex_functions(text)
        if not funcs:
            funcs = _regex_functions(text)
        report.function_count = len(funcs)
        total_sinks = len(_SINK_RE.findall(text))
        report.total_sinks = total_sinks
        for name, params, body in funcs:
            reachable, dead = _analyze_function(name, params, body)
            report.reachable_sink_details.extend(reachable)
            report.dead_sink_count += dead
        reachable_count = len(report.reachable_sink_details)
        if reachable_count == 0:
            report.reachability_score = 0.0
        else:
            denom = reachable_count + report.dead_sink_count
            dominance = reachable_count / denom if denom else 0.0
            report.reachability_score = round(dominance, 4)
    except Exception:
        report.reachability_score = 0.0
    return report


def _tier_for(score: float) -> str:
    if score >= 75.0:
        return "CRITICAL"
    if score >= 50.0:
        return "HIGH"
    if score >= 25.0:
        return "MEDIUM"
    return "LOW"


def explain_target_roi(target: Any, source: str | None = None) -> RoiExplanation:
    file_path = getattr(target, "file_path", "") or ""
    language = (getattr(target, "language", "unknown") or "unknown").lower()
    roi_score = float(getattr(target, "roi_score", 0.0) or 0.0)
    tier = getattr(target, "tier", _tier_for(roi_score))
    parser_signals = list(getattr(target, "parser_signals", []) or [])
    sinks = list(getattr(target, "dangerous_sinks", []) or [])
    branches = int(getattr(target, "branch_complexity", 0) or 0)
    contracts = int(getattr(target, "contract_count", 0) or 0)

    factors: list[RoiFactor] = [
        RoiFactor("parser_exposure", min(35.0, len(parser_signals) * 8.0),
                  f"{len(parser_signals)} signal(s): {', '.join(parser_signals[:8])}"),
        RoiFactor("dangerous_sinks", min(35.0, len(sinks) * 12.0),
                  f"{len(sinks)} sink(s): {', '.join(sinks[:8])}"),
        RoiFactor("branch_complexity", min(20.0, branches * 1.5),
                  f"{branches} branch token(s)"),
        RoiFactor("api_contracts", min(10.0, contracts * 4.0),
                  f"{contracts} API contract(s)"),
    ]

    taint_report: TaintReachabilityReport | None = None

    # If source is not provided directly, try to read from file_path
    if source is None and file_path:
        fp = Path(file_path)
        if fp.is_file():
            try:
                file_text = fp.read_text(encoding="utf-8", errors="replace")[:_MAX_SOURCE_CHARS]
                taint_report = score_taint_reachability(file_text, language)
            except Exception:
                pass

    if source is not None:
        taint_report = score_taint_reachability(source, language)

    if taint_report is not None:
        factors.append(
            RoiFactor(
                "taint_reachability",
                round(taint_report.reachability_score * 15.0, 2),
                f"{len(taint_report.reachable_sink_details)} reachable vs "
                f"{taint_report.dead_sink_count} dead sink(s)",
            )
        )

    summary = (
        f"{file_path or '<target>'}: ROI {roi_score:.1f}/100 ({tier}); "
        f"{len(parser_signals)} parser signal(s), {len(sinks)} sink(s), "
        f"{branches} branch token(s), {contracts} contract(s)"
    )
    if taint_report is not None:
        summary += f"; taint reachability {taint_report.reachability_score:.2f}"

    return RoiExplanation(
        file_path=file_path,
        language=language,
        roi_score=roi_score,
        tier=tier if isinstance(tier, str) else _tier_for(roi_score),
        factors=factors,
        taint_report=taint_report,
        summary=summary,
    )


def explain_repository_roi(report: Any) -> list[RoiExplanation]:
    explanations: list[RoiExplanation] = []
    targets = getattr(report, "targets", []) or []
    for target in targets:
        try:
            explanations.append(explain_target_roi(target))
        except Exception:
            continue
    return explanations