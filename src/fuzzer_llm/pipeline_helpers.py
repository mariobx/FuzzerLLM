"""Pure, stateless formatting and helper functions for the multi-language pipeline.

Extracted from ``multilang_pipeline`` so the shared helpers can be reused and
unit-tested independently. Everything here is import-safe (no DSPy/backend
imports at module load) and preserves the original signatures, docstrings, and
behavior.
"""

from __future__ import annotations

import re
from pathlib import Path

from fuzzer_llm.ingestion.ckg_builder import SymbolNode, UsageSnippet
from fuzzer_llm.ingestion.scanner import LanguageId
from fuzzer_llm.ir.harness_spec import HarnessSpec
from fuzzer_llm.ir.static_checks import StaticAuditReport

__all__ = [
    "_slugify",
    "parse_languages",
    "_default_import_or_header",
    "_extract_cpp_class_header_context",
    "_strip_outer_entrypoint",
    "_format_usage_snippets",
    "_format_diagnostics",
    "_grade_quality_tier",
    "_format_oracle_note",
]

_SLUG_RE = re.compile(r"[^A-Za-z0-9._-]+")
_VALID_LANGS: frozenset[str] = frozenset({"python", "c", "cpp", "rust", "go", "js", "ts", "kotlin", "swift"})


def _slugify(target_id: str) -> str:
    return _SLUG_RE.sub("_", target_id).strip("_")[:120] or "target"


def parse_languages(raw_langs: list[str] | None) -> list[LanguageId] | None:
    if not raw_langs:
        return None
    parsed: list[LanguageId] = []
    for item in raw_langs:
        for part in item.split(","):
            lang = part.strip().lower()
            if not lang:
                continue
            if lang not in _VALID_LANGS:
                raise ValueError(f"Unsupported language {lang!r}; choose from {sorted(_VALID_LANGS)}")
            parsed.append(lang)  # type: ignore[arg-type]
    return parsed or None


def _default_import_or_header(symbol: SymbolNode, src_dir: Path) -> str:
    rel = Path(symbol.file_path)
    if symbol.language == "python":
        parts = list(rel.with_suffix("").parts)
        if parts and parts[0] == "src" and len(parts) > 1:
            parts = parts[1:]
        if parts and parts[-1] == "__init__":
            parts = parts[:-1]
        return ".".join(parts) or rel.stem
    if symbol.language in ("c", "cpp"):
        hdr = rel.with_suffix(".h")
        hpp = rel.with_suffix(".hpp")
        if (src_dir / hdr).is_file():
            return hdr.as_posix()
        if (src_dir / hpp).is_file():
            return hpp.as_posix()
        return rel.as_posix()
    if symbol.language == "go":
        parent = rel.parent.as_posix()
        return "." if parent in ("", ".") else f"./{parent}"
    if symbol.language in ("js", "ts"):
        return f"./{rel.with_suffix('').as_posix()}"
    if symbol.language == "kotlin":
        return rel.stem
    if symbol.language == "swift":
        return rel.parts[0] if len(rel.parts) > 1 else rel.stem
    return rel.stem


def _extract_cpp_class_header_context(symbol: SymbolNode, src_dir: Path, default_header: str) -> str:
    if symbol.language != "cpp" or "." not in symbol.qualname:
        return ""
    class_name = symbol.qualname.split(".")[0]
    contents: str | None = None
    for candidate in (
        src_dir / default_header,
        Path(symbol.abs_path).with_suffix(".h"),
        Path(symbol.abs_path).with_suffix(".hpp"),
    ):
        try:
            if candidate.is_file():
                contents = candidate.read_text(encoding="utf-8")
                break
        except OSError:
            continue
    if not contents:
        return ""
    matched = [line for line in contents.splitlines() if f"class {class_name}" in line or f"{class_name}(" in line]
    if not matched:
        return ""
    body = "\n".join(matched)[:1200]
    return f"Class {class_name} header declarations:\n{body}"


def _strip_outer_entrypoint(language: str, body: str) -> str:
    if language not in ("c", "cpp"):
        return body
    stripped = body.lstrip()
    if not stripped.startswith(('extern "C" int LLVMFuzzerTestOneInput', "int LLVMFuzzerTestOneInput")):
        return body
    if "{" not in body or not body.rstrip().endswith("}"):
        return body
    start = body.index("{")
    end = body.rindex("}")
    return body[start + 1 : end]


def _format_usage_snippets(snippets: list[UsageSnippet], max_chars: int = 1800) -> str:
    if not snippets:
        return "(none found)"
    parts: list[str] = []
    total = 0
    for snip in snippets:
        tag = "TEST" if snip.is_from_test else "CALLER"
        block = f"[{tag}] {snip.source_file}:{snip.line} ({snip.caller_name}):\n{snip.snippet}\n"
        if total + len(block) > max_chars:
            break
        parts.append(block)
        total += len(block)
    return "\n".join(parts) if parts else "(none found)"


def _format_diagnostics(report: StaticAuditReport) -> str:
    lines = [f"overall_status={report.overall_status} errors={report.error_count} warnings={report.warning_count}"]
    for step in report.steps:
        if step.status in ("failed", "warning"):
            lines.append(f"- step={step.name} status={step.status} tool={step.tool_used}")
            for issue in step.issues:
                loc = f" (line {issue.line})" if issue.line else ""
                lines.append(f"  * [{issue.severity}:{issue.code}]{loc} {issue.message}")
    return "\n".join(lines)


def _grade_quality_tier(spec: HarnessSpec | None, report: StaticAuditReport | None) -> tuple[str, list[str]]:
    if spec is None or report is None:
        return "REJECTED", ["synthesis failed"]
    reasons: list[str] = []
    if report.error_count > 0:
        reasons.append(f"{report.error_count} static error(s) remain")
        return "REJECTED", reasons
    if not report.calls_target:
        reasons.append("target callable not invoked")
        return "BRONZE", reasons
    if report.warning_count > 0:
        reasons.append(f"{report.warning_count} warning(s)")
    if not spec.invariants:
        reasons.append("no invariants declared")
    if not spec.seed_inputs:
        reasons.append("no seed_inputs generated")
    if report.warning_count == 0 and spec.invariants and spec.seed_inputs:
        return "GOLD", ["static clean", "calls target", "has invariants and seeds"]
    return "SILVER", reasons or ["static clean with minor omissions"]


def _format_oracle_note(oracle_mode: str, roundtrip_pair: str | None) -> str:
    if oracle_mode == "roundtrip":
        if roundtrip_pair:
            return (
                f"Oracle mode: roundtrip. Verify round-trip consistency using `{roundtrip_pair}` "
                "on valid parsed outputs (never swallow mismatches)."
            )
        return "Oracle mode: roundtrip. Assert a deterministic round-trip or idempotence invariant on valid inputs."
    if oracle_mode == "differential":
        return (
            "Oracle mode: differential. Compare two valid API paths or representations on the same input "
            "and assert agreement without tautologies."
        )
    if oracle_mode == "crash-only":
        return "Oracle mode: crash-only. Focus on memory safety, bounds checks, cleanup, and narrow error handling."
    if roundtrip_pair:
        return (
            f"Oracle mode: auto. Round-trip inverse `{roundtrip_pair}` detected — "
            "when valid, verify round-trip consistency and free any allocated result."
        )
    return "Oracle mode: auto. Include a concrete postcondition/bounds assertion (no tautologies)."
