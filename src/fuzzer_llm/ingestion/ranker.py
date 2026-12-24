"""Fuzzer target ranking.

Score candidate symbols for fuzzing priority, order them, and emit JSON +
Markdown ranking outputs. Symbols and usage snippets are arbitrary attrs-like
objects accessed defensively via ``getattr`` so this module stays decoupled
from the concrete ``SymbolNode`` / ``UsageSnippet`` shapes.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

from pydantic import BaseModel

try:  # PyYAML is optional; JSON always works.
    import yaml
except ImportError:  # pragma: no cover - depends on environment
    yaml = None


__all__ = [
    "RankedTarget",
    "RankingWeights",
    "load_ranking_weights",
    "rank_symbols",
    "render_target_report_md",
    "score_symbol",
    "write_ranking_outputs",
]


# Tokens that mark a symbol as a parser / crypto / codec entry point.
_PARSER_CRYPTO_TOKENS = (
    "parse",
    "decode",
    "deserialize",
    "unmarshal",
    "read",
    "inflate",
    "verify",
    "lex",
    "tokenize",
    "compile",
    "regex",
    "json",
    "yaml",
    "xml",
    "toml",
    "asn1",
    "proto",
    "tar",
    "zip",
    "png",
    "url",
    "http",
    "sql",
)
_PARSER_CRYPTO_REGEX = re.compile(
    "|".join(_PARSER_CRYPTO_TOKENS), re.IGNORECASE
)

# Source markers that indicate IO / network work worth down-weighting.
_IO_NETWORK_REGEX = re.compile(
    r"subprocess|socket|urllib|requests|http\.Get|sqlite3|psycopg|time\.sleep"
)

# Attribute names that may hold a symbol's parameters, in priority order.
_PARAM_ATTRS = ("parameters", "params", "arguments", "args")


class RankingWeights(BaseModel):
    """Relative weights for each ranking signal."""

    untrusted_input: float = 25.0
    parser_crypto_codec: float = 25.0
    unsafe_or_memory_ops: float = 15.0
    complexity: float = 15.0
    exported_public_api: float = 20.0
    has_test_or_caller_usage: float = 10.0
    io_network_penalty: float = -15.0
    private_internal_penalty: float = -15.0


class RankedTarget(BaseModel):
    """A symbol after scoring, with its ranking metadata."""

    rank: int
    target_id: str
    language: str
    file_path: str
    qualname: str
    signature: str
    priority_score: float
    score_breakdown: dict[str, float]
    usage_snippet_count: int = 0
    has_test_usage: bool = False
    is_exported: bool = True
    has_unsafe: bool = False
    complexity_proxy: int = 1


def load_ranking_weights(path: Path | None) -> RankingWeights:
    """Load weights from a ``.yaml``/``.yml``/``.json`` file.

    Returns default :class:`RankingWeights` when ``path`` is ``None`` or the
    file is empty/absent of usable keys.
    """
    if path is None:
        return RankingWeights()

    path = Path(path)
    text = path.read_text(encoding="utf-8")
    suffix = path.suffix.lower()

    if suffix in (".yaml", ".yml"):
        if yaml is None:  # pragma: no cover - depends on environment
            raise RuntimeError(
                "PyYAML is required to load .yaml/.yml ranking weight files"
            )
        data = yaml.safe_load(text)
    elif suffix == ".json":
        data = json.loads(text)
    else:
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError:
            data = json.loads(text)

    if not data:
        return RankingWeights()
    return RankingWeights(**data)


def score_symbol(
    symbol: Any,
    usage_snippets: list[Any],
    weights: RankingWeights,
) -> tuple[float, dict[str, float]]:
    """Score a single symbol, returning ``(priority_score, breakdown)``."""
    breakdown: dict[str, float] = {
        "untrusted_input": 0.0,
        "parser_crypto_codec": 0.0,
        "unsafe_or_memory_ops": 0.0,
        "complexity": 0.0,
        "exported_public_api": 0.0,
        "has_test_or_caller_usage": 0.0,
        "io_network_penalty": 0.0,
        "private_internal_penalty": 0.0,
    }
    total = 0.0

    # 1. Untrusted input parameters.
    if any(
        getattr(param, "has_untrusted_shape", False)
        for param in _symbol_parameters(symbol)
    ):
        breakdown["untrusted_input"] = weights.untrusted_input
        total += weights.untrusted_input

    # 2. Parser / crypto / codec entry points.
    name = str(getattr(symbol, "name", "") or "")
    signature = str(getattr(symbol, "signature", "") or "")
    haystack = f"{name} {signature}".lower()
    if _PARSER_CRYPTO_REGEX.search(haystack):
        breakdown["parser_crypto_codec"] = weights.parser_crypto_codec
        total += weights.parser_crypto_codec

    # 3. Unsafe / memory operations.
    if getattr(symbol, "has_unsafe", False) is True:
        breakdown["unsafe_or_memory_ops"] = weights.unsafe_or_memory_ops
        total += weights.unsafe_or_memory_ops

    # 4. Complexity proxy (scaled, capped).
    complexity_proxy = getattr(symbol, "complexity_proxy", 1) or 1
    complexity_score = weights.complexity * min(
        max(complexity_proxy, 1) / 15.0, 1.0
    )
    breakdown["complexity"] = round(complexity_score, 4)
    total += complexity_score

    # 5. Exported public API vs internal static/private helper.
    if getattr(symbol, "is_exported", False) is True:
        breakdown["exported_public_api"] = weights.exported_public_api
        total += weights.exported_public_api
    else:
        breakdown["private_internal_penalty"] = weights.private_internal_penalty
        total += weights.private_internal_penalty

    # 6. Test / caller usage.
    if len(usage_snippets) > 0:
        breakdown["has_test_or_caller_usage"] = weights.has_test_or_caller_usage
        total += weights.has_test_or_caller_usage

    # 7. IO / network penalty.
    source_code = str(getattr(symbol, "source_code", "") or "")
    if _IO_NETWORK_REGEX.search(source_code):
        breakdown["io_network_penalty"] = weights.io_network_penalty
        total += weights.io_network_penalty

    total = max(0.0, min(100.0, total))
    return round(total, 1), breakdown


def rank_symbols(
    symbols: list[Any],
    usage_map: dict[str, list[Any]],
    weights: RankingWeights | None = None,
    *,
    min_score: float = 0.0,
    limit: int | None = None,
    all_targets: bool = False,
) -> list[RankedTarget]:
    """Score every symbol, order, filter, limit, and assign ranks."""
    weights = weights or RankingWeights()

    scored: list[tuple[int, RankedTarget]] = []
    for symbol in symbols:
        target_id = str(getattr(symbol, "target_id", "") or "")
        qualname = str(getattr(symbol, "qualname", "") or "")
        usage_snippets = usage_map.get(target_id, []) or []

        priority_score, breakdown = score_symbol(symbol, usage_snippets, weights)

        ranked = RankedTarget(
            rank=0,
            target_id=target_id,
            language=str(getattr(symbol, "language", "") or ""),
            file_path=str(getattr(symbol, "file_path", "") or ""),
            qualname=qualname,
            signature=str(getattr(symbol, "signature", "") or ""),
            priority_score=priority_score,
            score_breakdown=breakdown,
            usage_snippet_count=len(usage_snippets),
            has_test_usage=any(
                getattr(s, "has_test", False) for s in usage_snippets
            ),
            is_exported=bool(getattr(symbol, "is_exported", True)),
            has_unsafe=bool(getattr(symbol, "has_unsafe", False)),
            complexity_proxy=int(getattr(symbol, "complexity_proxy", 1) or 1),
        )
        start_line = int(getattr(symbol, "start_line", 0) or 0)
        scored.append((start_line, ranked))

    # Sort by descending score, then stable secondary keys for determinism.
    scored.sort(
        key=lambda pair: (
            -pair[1].priority_score,
            pair[1].language,
            pair[1].file_path,
            pair[0],
            pair[1].target_id,
        )
    )

    filtered = [rt for _, rt in scored if rt.priority_score >= min_score]

    if not all_targets and limit is not None:
        filtered = filtered[:limit]

    for index, ranked in enumerate(filtered, start=1):
        ranked.rank = index

    return filtered


def render_target_report_md(
    ranked: list[RankedTarget],
    rejected: list[Any],
    weights: RankingWeights,
    src_dir: str,
) -> str:
    """Render a Markdown report of ranked targets and rejections."""
    lines: list[str] = []
    lines.append("# Fuzzer Target Ranking Report")
    lines.append("")
    lines.append(f"Source directory: `{src_dir}`")
    lines.append("")
    lines.append(
        "Weights: "
        + ", ".join(f"{name}={weight}" for name, weight in weights.model_dump().items())
        + "."
    )
    lines.append("")

    # Top ranked targets table.
    lines.append("## Top Ranked Targets")
    lines.append("")
    if ranked:
        lines.append(
            "| Rank | Target | Language | File | Score | Breakdown |"
        )
        lines.append(
            "|-----:|--------|----------|------|------:|-----------|"
        )
        for target in ranked:
            lines.append(
                f"| {target.rank} | `{target.qualname}` | {target.language} "
                f"| {target.file_path} | {target.priority_score} "
                f"| {_format_breakdown(target.score_breakdown)} |"
            )
    else:
        lines.append("_No targets ranked._")
    lines.append("")

    # Rejection counts by reason.
    lines.append("## Rejections")
    lines.append("")
    reasons = Counter(_rejection_reason(item) for item in rejected)
    if reasons:
        lines.append("| Reason | Count |")
        lines.append("|--------|------:|")
        for reason, count in sorted(reasons.items(), key=lambda kv: (-kv[1], str(kv[0]))):
            lines.append(f"| {reason} | {count} |")
    else:
        lines.append("_No rejections._")
    lines.append("")

    # Per-language summary.
    lines.append("## Per-Language Summary")
    lines.append("")
    lines.append("| Language | Targets | Mean Score |")
    lines.append("|----------|--------:|-----------:|")
    by_language: dict[str, list[float]] = {}
    for target in ranked:
        by_language.setdefault(target.language, []).append(target.priority_score)
    if by_language:
        for language in sorted(by_language):
            scores = by_language[language]
            mean_score = sum(scores) / len(scores)
            lines.append(
                f"| {language} | {len(scores)} | {mean_score:.1f} |"
            )
    else:
        lines.append("| _none_ | 0 | - |")
    lines.append("")

    # Fuzzer CLI hints.
    lines.append("## Fuzzer CLI Hints")
    lines.append("")
    lines.append("Rank targets and fuzz with the fuzzerllm CLI:")
    lines.append("")
    lines.append("```shell")
    lines.append("# Fuzz the top-ranked target(s) from the ranking report")
    lines.append("fuzzerllm fuzz --report target_report.md")
    lines.append("")
    lines.append("# Fuzz by a specific target qualname")
    lines.append(f"fuzzerllm fuzz --target <qualname> --src-dir {src_dir}")
    lines.append("")
    lines.append("# Fuzz the top N ranked targets from the JSON ranking")
    lines.append("fuzzerllm fuzz --ranked target_ranking.json --limit <N>")
    lines.append("")
    lines.append("# List ranked targets without fuzzing")
    lines.append("fuzzerllm fuzz --list target_ranking.json")
    lines.append("```")
    lines.append("")

    return "\n".join(lines)


def write_ranking_outputs(
    output_dir: Path,
    ranked: list[RankedTarget],
    rejected: list[Any],
    weights: RankingWeights,
    src_dir: str,
) -> tuple[Path, Path]:
    """Write ``target_ranking.json`` and ``target_report.md``.

    Returns the ``(targets_path, report_path)`` that were written.
    """
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    targets_path = output_dir / "target_ranking.json"
    report_path = output_dir / "target_report.md"

    payload = [target.model_dump() for target in ranked]
    targets_path.write_text(
        json.dumps(payload, indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
    )

    report = render_target_report_md(ranked, rejected, weights, src_dir)
    report_path.write_text(report, encoding="utf-8")

    return targets_path, report_path


def _symbol_parameters(symbol: Any) -> list[Any]:
    """Return a symbol's parameters, trying common attribute names."""
    for attr in _PARAM_ATTRS:
        value = getattr(symbol, attr, None)
        if value:
            return value
    return []


def _format_breakdown(breakdown: dict[str, float]) -> str:
    """Compact single-line breakdown for a Markdown table cell."""
    parts = [
        f"{name}={value}"
        for name, value in breakdown.items()
        if value != 0.0
    ]
    return ", ".join(parts) if parts else "-"


def _rejection_reason(item: Any) -> str:
    """Extract a human-readable rejection reason from an arbitrary item."""
    if isinstance(item, dict):
        return str(item.get("reason") or "unknown")
    reason = getattr(item, "reason", None)
    if reason:
        return str(reason)
    if isinstance(item, (tuple, list)) and len(item) >= 2:
        return str(item[1] or "unknown")
    return "unknown"
