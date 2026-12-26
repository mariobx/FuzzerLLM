"""Rule-based compiler error triage with optional LSP context enrichment.

This module provides a lightweight, fully offline (stdlib + pydantic only)
compiler/typechecker stderr triage helper. It parses raw stderr from a variety
of toolchains (C/C++ clang/gcc/ld, Rust rustc/cargo, Go, TypeScript tsc, Python,
Kotlin kotlinc, Swift swiftc), filters out noisy cascades, and classifies the
root-cause error into a small set of categories.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from pydantic import BaseModel

# TRIAGE_REDOS_PATCHED: cap raw stderr and per-line lengths to avoid ReDoS
_STDERR_RAW_MAX = 200_000
_LINE_MAX = 4096


def _cap_stderr_lines(stderr: str) -> list[str]:
    """Split stderr into lines, capping total raw size and per-line length."""
    if len(stderr) > _STDERR_RAW_MAX:
        stderr = stderr[:_STDERR_RAW_MAX]
    return [line[:_LINE_MAX] for line in stderr.splitlines()]


__all__ = [
    "CompilerErrorTriage",
    "triage_compiler_stderr",
    "enrich_with_lsp_context",
]

_MAX_EXCERPT_CHARS = 1200
_MAX_LSP_CONTEXT_CHARS = 400


class CompilerErrorTriage(BaseModel):
    """Structured triage of a compiler/typechecker error."""

    category: str = "unknown"
    symbol: str = ""
    header_hint: str = ""
    root_cause_excerpt: str = ""
    language: str = ""
    file_path: str = ""
    line: int = 0


# ---------------------------------------------------------------------------
# Regex patterns
# ---------------------------------------------------------------------------

# Noise / cascade lines that should be filtered out of the root-cause excerpt.
_RE_SUMMARY_NOTE = re.compile(
    r"(?P<summary>\b\d+\s+errors?\b"
    r"|\b\d+\s+warnings?\b"
    r"|\bnote:\b"
    r"|\bhelp:\b"
    r"|\bcandidate\b"
    r"|\bcompilation\b.{0,80}\bcould not\b"
    r"|\bexit\s+code\b)",
    re.IGNORECASE | re.VERBOSE,
)
# Macro expansion tails, e.g. "note: expanded from macro 'FOO'" or "in expansion of macro".
_RE_MACRO_TAIL = re.compile(
    r"""
    (?:expanded\s+from\s+macro
      |in\s+expansion\s+of\s+macro
      |macro\s+expansion
      |instantiated\s+from
      |required\s+from
      |in\s+instantiation\s+of\s+template
    )
    """,
    re.IGNORECASE | re.VERBOSE,
)

# Cargo build summary lines, e.g. "error: could not compile `foo` ...".
_RE_CARGO_SUMMARY = re.compile(
    r"^\s*error:\s+could\s+not\s+compile\b", re.IGNORECASE
)

# A generic "file:line:col: ..." locator (gcc/clang/rustc/tsc/go).
_RE_LOCATOR = re.compile(
    r"(?P<path>[^\s:]{1,256}\.(?:c|cc|cpp|cxx|h|hpp|hh|rs|go|ts|tsx|js|jsx|py|kt|swift)):(?P<line>\d+)",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# Category-specific symbol / header extraction patterns
# ---------------------------------------------------------------------------

_RE_SYM_UNDECLARED_ID = re.compile(
    r"undeclared\s+identifier\s+['\"`]([^'\"`]+)['\"`]", re.IGNORECASE
)
_RE_SYM_IMPLICIT_DECL = re.compile(
    r"implicit\s+declaration\s+of\s+function\s+['\"`]([^'\"`]+)['\"`]", re.IGNORECASE
)
_RE_SYM_UNDEF_REF = re.compile(
    r"undefined\s+reference\s+to\s+['\"`]([^'\"`]+)['\"`]", re.IGNORECASE
)
_RE_SYM_CANNOT_FIND_FN = re.compile(
    r"cannot\s+find\s+function\s+['\"`]([^'\"`]+)['\"`]\s+in\s+this\s+scope",
    re.IGNORECASE,
)
_RE_SYM_UNRESOLVED_REF = re.compile(
    r"unresolved\s+reference:\s*([^\s]+)", re.IGNORECASE
)
_RE_SYM_CANNOT_FIND_SCOPE = re.compile(
    r"cannot\s+find\s+['\"`]([^'\"`]+)['\"`]\s+in\s+scope", re.IGNORECASE
)
_RE_SYM_UNDEFINED_GO = re.compile(r"undefined:\s*([^\s]+)", re.IGNORECASE)
_RE_SYM_CANNOT_FIND_NAME = re.compile(
    r"Cannot\s+find\s+name\s+['\"`]([^'\"`]+)['\"`]", re.IGNORECASE
)
_RE_SYM_NAMEERROR = re.compile(
    r"NameError:\s*name\s+['\"`]([^'\"`]+)['\"`]\s+is\s+not\s+defined",
    re.IGNORECASE,
)

# Header / module hints.
_RE_HDR_FILE_NOT_FOUND = re.compile(
    r"['\"`]([^'\"`]+\.(?:h|hpp|hh))['\"`]\s+file\s+not\s+found", re.IGNORECASE
)
_RE_HDR_INCLUDE = re.compile(
    r"fatal\s+error:\s*([^:\s]+\.(?:h|hpp|hh)):\s*No\s+such\s+file\s+or\s+directory",
    re.IGNORECASE,
)
_RE_PY_NO_MODULE = re.compile(
    r"No\s+module\s+named\s+['\"`]([^'\"`]+)['\"`]", re.IGNORECASE
)
_RE_UNRESOLVED_IMPORT = re.compile(
    r"unresolved\s+import\s+['\"`]?([^\s'\"`]+)['\"`]?", re.IGNORECASE
)

# Category signatures.
_RE_TYPE_MISMATCH = re.compile(
    r"""
    (?:incompatible\s+types
      |cannot\s+convert
      |mismatched\s+types
      |type\s+mismatch
      |cannot\s+assign\b.*\bto\b
      |expected\s+['\"`][^'\"`]+['\"`]\s*(?:,|found)
      |no\s+matching\s+function\s+for\s+call
    )
    """,
    re.IGNORECASE | re.VERBOSE,
)
_RE_SIGNATURE_MISMATCH = re.compile(
    r"""
    (?:too\s+few\s+arguments
      |too\s+many\s+arguments
      |no\s+matching\s+function\s+for\s+call
      |candidate\s+function\s+not\s+viable
      |incompatible\s+function\s+call
      |wrong\s+number\s+of\s+(?:arguments|parameters|type\s+arguments)
      |this\s+function\s+takes\b
    )
    """,
    re.IGNORECASE | re.VERBOSE,
)
_RE_BORROW_LIFETIME = re.compile(
    r"""
    (?:cannot\s+borrow
      |borrowed\s+value
      |does\s+not\s+live\s+long\s+enough
      |lifetime\s+
      |move\s+out\s+of
      |use\s+of\s+moved\s+value
    )
    """,
    re.IGNORECASE | re.VERBOSE,
)
_RE_SYNTAX_ERROR = re.compile(
    r"""
    (?:SyntaxError
      |expected\s+['\"`]?;['\"`]?
      |expected\s+[a-z]+\s+before
      |unexpected\s+(?:token|end\s+of\s+input|EOF)
      |parse\s+error
      |syntax\s+error
    )
    """,
    re.IGNORECASE | re.VERBOSE,
)
_RE_IMPORT_ERROR = re.compile(
    r"(?:ImportError|ModuleNotFoundError|unresolved\s+import)", re.IGNORECASE
)


def _classify(line_text: str, whole_text: str) -> str:
    """Classify a single root-cause line into a category."""
    low = line_text.lower()

    # Missing header / module checks take priority.
    if _RE_HDR_FILE_NOT_FOUND.search(line_text) or _RE_HDR_INCLUDE.search(line_text):
        return "missing_header"
    if _RE_PY_NO_MODULE.search(line_text):
        return "import_error"
    if _RE_IMPORT_ERROR.search(line_text):
        return "import_error"

    # Missing symbols.
    if _RE_SYM_UNDECLARED_ID.search(line_text):
        return "missing_symbol"
    if _RE_SYM_IMPLICIT_DECL.search(line_text):
        return "missing_symbol"
    if _RE_SYM_CANNOT_FIND_FN.search(line_text):
        return "missing_symbol"
    if _RE_SYM_UNRESOLVED_REF.search(line_text):
        return "missing_symbol"
    if _RE_SYM_CANNOT_FIND_SCOPE.search(line_text):
        return "missing_symbol"
    if _RE_SYM_UNDEFINED_GO.search(line_text):
        return "missing_symbol"
    if _RE_SYM_CANNOT_FIND_NAME.search(line_text):
        return "missing_symbol"
    if _RE_SYM_NAMEERROR.search(line_text):
        return "missing_symbol"

    # Undefined reference (linker).
    if _RE_SYM_UNDEF_REF.search(line_text):
        return "undefined_reference"
    if "undefined reference" in low or "unresolved external" in low:
        return "undefined_reference"

    # Borrow / lifetime (Rust).
    if _RE_BORROW_LIFETIME.search(line_text):
        return "borrow_or_lifetime"

    # Signature mismatch before generic type mismatch (both overlap).
    if _RE_SIGNATURE_MISMATCH.search(line_text):
        return "signature_mismatch"
    if _RE_TYPE_MISMATCH.search(line_text):
        return "type_mismatch"

    # Syntax errors.
    if _RE_SYNTAX_ERROR.search(line_text):
        return "syntax_error"

    # Fall back to whole-text weak signals.
    if _RE_IMPORT_ERROR.search(whole_text):
        return "import_error"
    if _RE_PY_NO_MODULE.search(whole_text):
        return "import_error"

    return "unknown"


def _extract_symbol(line_text: str) -> str:
    """Extract a missing/undefined symbol name from a root-cause line."""
    for pattern in (
        _RE_SYM_UNDECLARED_ID,
        _RE_SYM_IMPLICIT_DECL,
        _RE_SYM_UNDEF_REF,
        _RE_SYM_CANNOT_FIND_FN,
        _RE_SYM_UNRESOLVED_REF,
        _RE_SYM_CANNOT_FIND_SCOPE,
        _RE_SYM_UNDEFINED_GO,
        _RE_SYM_CANNOT_FIND_NAME,
        _RE_SYM_NAMEERROR,
    ):
        match = pattern.search(line_text)
        if match:
            return match.group(1).strip()
    return ""


def _extract_header_hint(line_text: str, whole_text: str) -> str:
    """Extract a missing header / module hint."""
    match = _RE_HDR_FILE_NOT_FOUND.search(line_text)
    if match:
        return match.group(1).strip()
    match = _RE_HDR_INCLUDE.search(line_text)
    if match:
        return match.group(1).strip()
    match = _RE_PY_NO_MODULE.search(line_text)
    if match:
        return match.group(1).strip()
    match = _RE_UNRESOLVED_IMPORT.search(line_text)
    if match:
        return match.group(1).strip()

    # Fall back to scanning whole text for header hints.
    match = _RE_HDR_FILE_NOT_FOUND.search(whole_text)
    if match:
        return match.group(1).strip()
    match = _RE_PY_NO_MODULE.search(whole_text)
    if match:
        return match.group(1).strip()
    return ""


def _extract_location(line_text: str, whole_text: str) -> tuple[str, int]:
    """Extract the first file path and line number from error text."""
    match = _RE_LOCATOR.search(line_text)
    if not match:
        match = _RE_LOCATOR.search(whole_text)
    if match:
        try:
            line_no = int(match.group("line"))
        except (TypeError, ValueError):
            line_no = 0
        return match.group("path").strip(), line_no
    return "", 0


def _is_noise_line(stripped: str) -> bool:
    """Return True if a line is compiler noise / cascade chatter."""
    if not stripped:
        return True
    if _RE_SUMMARY_NOTE.search(stripped):
        return True
    if _RE_MACRO_TAIL.search(stripped):
        return True
    if _RE_CARGO_SUMMARY.search(stripped):
        return True
    return bool(stripped.startswith("^") or stripped.startswith("~"))


def _looks_like_error_line(stripped: str) -> bool:
    """Return True if the line appears to be an actual root-cause error."""
    low = stripped.lower()
    return bool(
        "error" in low
        or "fatal" in low
        or "undefined" in low
        or "unresolved" in low
        or "undeclared" in low
        or "cannot find" in low
        or "no module named" in low
        or "syntaxerror" in low
        or "nameerror" in low
        or "importerror" in low
        or "modulenotfound" in low
    )


def _collect_root_cause_lines(stderr: str) -> list[str]:
    """Filter stderr down to root-cause error lines."""
    collected: list[str] = []
    for raw in stderr.splitlines():
        stripped = raw.strip()
        if _is_noise_line(stripped):
            continue
        if _looks_like_error_line(stripped):
            collected.append(stripped)
    return collected


def triage_compiler_stderr(stderr: str, language: str = "c") -> CompilerErrorTriage:
    """Parse raw compiler/typechecker stderr into a structured triage.

    Args:
        stderr: Raw stderr output from a compiler or typechecker.
        language: Language hint (defaults to "c").

    Returns:
        A :class:`CompilerErrorTriage` describing the root-cause error.
    """
    text = "\n".join(ln[:2048] for ln in (stderr or "")[:65536].splitlines())
    lines = _collect_root_cause_lines(text)

    if lines:
        # Choose the first root-cause line as primary sample.
        primary = lines[0]
        category = _classify(primary, text)
        symbol = _extract_symbol(primary)
        header_hint = _extract_header_hint(primary, text)
        if not symbol and not header_hint:
            # Scan remaining lines for symbol / hint.
            for candidate in lines[1:]:
                if not symbol:
                    symbol = _extract_symbol(candidate)
                if not header_hint:
                    header_hint = _extract_header_hint(candidate, text)
                if symbol and header_hint:
                    break
    else:
        # No obvious error lines; fall back to whole-text classification.
        primary = ""
        category = _classify("", text)
        symbol = _extract_symbol(text)
        header_hint = _extract_header_hint("", text)

    # Build the capped root-cause excerpt from filtered lines.
    excerpt_lines = lines if lines else [ln.strip() for ln in text.splitlines() if ln.strip()]
    excerpt = "\n".join(excerpt_lines)
    if len(excerpt) > _MAX_EXCERPT_CHARS:
        excerpt = excerpt[: _MAX_EXCERPT_CHARS - 3].rstrip() + "..."

    file_path, line_no = _extract_location(primary, text)

    return CompilerErrorTriage(
        category=category,
        symbol=symbol,
        header_hint=header_hint,
        root_cause_excerpt=excerpt,
        language=language or "",
        file_path=file_path,
        line=line_no,
    )


def _normalize_lsp_path(
    file_path: str, src_dir: Path | str | None
) -> str:
    """Resolve a file path against an optional source directory."""
    if not src_dir:
        return file_path
    try:
        base = Path(src_dir)
        candidate = Path(file_path)
        if not candidate.is_absolute():
            candidate = base / candidate
        return str(candidate)
    except Exception:
        return file_path


def _format_lsp_payload(payload: Any) -> str:
    """Compact an LSP hover/definition payload into a short string."""
    if payload is None:
        return ""
    if isinstance(payload, str):
        return payload.strip()
    if isinstance(payload, dict):
        contents = payload.get("contents")
        if contents is not None:
            if isinstance(contents, dict):
                value = contents.get("value", "")
                return str(value).strip()
            if isinstance(contents, list):
                parts: list[str] = []
                for item in contents:
                    if isinstance(item, dict):
                        parts.append(str(item.get("value", "")).strip())
                    elif isinstance(item, str):
                        parts.append(item.strip())
                return " ".join(p for p in parts if p).strip()
            return str(contents).strip()
        # Definition-style payloads.
        for key in ("uri", "path", "targetUri", "name"):
            if key in payload and payload[key]:
                return str(payload[key]).strip()
    if isinstance(payload, list) and payload:
        first = payload[0]
        if isinstance(first, dict):
            for key in ("uri", "path", "targetUri", "name"):
                if first.get(key):
                    return str(first[key]).strip()
        return str(first).strip()
    return str(payload).strip()


def enrich_with_lsp_context(
    triage: CompilerErrorTriage,
    lsp_client: Any | None,
    src_dir: Path | str | None = None,
) -> str:
    """Build a compact diagnostic summary, optionally enriched via LSP.

    Args:
        triage: The triage result to summarize.
        lsp_client: An object exposing ``hover`` and/or ``definition`` methods,
            or ``None`` to skip enrichment.
        src_dir: Optional source directory used to resolve relative paths.

    Returns:
        A compact summary string combining the category, symbol, header hint,
        and root-cause excerpt, plus capped LSP context when available.
    """
    parts: list[str] = [f"[{triage.category}]"]
    if triage.symbol:
        parts.append(f"symbol={triage.symbol}")
    if triage.header_hint:
        parts.append(f"header_hint={triage.header_hint}")
    if triage.root_cause_excerpt:
        parts.append(f"detail={triage.root_cause_excerpt}")
    summary = " ".join(parts)

    # Optional best-effort LSP enrichment.
    if (
        lsp_client is not None
        and triage.file_path
        and triage.line > 0
    ):
        lsp_path = _normalize_lsp_path(triage.file_path, src_dir)
        zero_based_line = max(0, triage.line - 1)
        collected: list[str] = []

        hover_fn = getattr(lsp_client, "hover", None)
        if callable(hover_fn):
            try:
                hover_result = hover_fn(lsp_path, zero_based_line, 0)
                formatted = _format_lsp_payload(hover_result)
                if formatted:
                    collected.append(f"hover={formatted}")
            except Exception:
                pass

        definition_fn = getattr(lsp_client, "definition", None)
        if callable(definition_fn):
            try:
                definition_result = definition_fn(lsp_path, zero_based_line, 0)
                formatted = _format_lsp_payload(definition_result)
                if formatted:
                    collected.append(f"definition={formatted}")
            except Exception:
                pass

        if collected:
            lsp_context = " | ".join(collected)
            if len(lsp_context) > _MAX_LSP_CONTEXT_CHARS:
                lsp_context = lsp_context[: _MAX_LSP_CONTEXT_CHARS - 3].rstrip() + "..."
            summary = f"{summary} lsp={{ {lsp_context} }}"

    return summary