"""Wave H M541: Auto-Dictionary Artifact Emitter for Harness Bundles."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from fuzzer_llm.verification.auto_dict_extractor import (
    extract_dict_tokens,
    render_libfuzzer_dict,
)

_LANGUAGE_SUFFIXES: dict[str, str] = {
    ".py": "python",
    ".c": "c",
    ".h": "c",
    ".cc": "c",
    ".cpp": "c",
    ".hpp": "c",
    ".rs": "rust",
    ".go": "go",
    ".js": "javascript",
    ".ts": "typescript",
    ".kt": "kotlin",
    ".swift": "swift",
}

_MAX_CHARS = 200_000
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


@dataclass
class DictArtifactResult:
    """Outcome of an auto-dictionary emission run."""

    dict_path: Path | None
    token_count: int
    languages_scanned: list[str] = field(default_factory=list)
    files_scanned: int = 0

    def to_dict(self) -> dict:
        """Return a JSON-serialisable representation of the result."""
        return {
            "dict_path": str(self.dict_path) if self.dict_path else None,
            "token_count": self.token_count,
            "languages_scanned": list(self.languages_scanned),
            "files_scanned": self.files_scanned,
        }


def format_libfuzzer_dict(tokens: list[str | bytes]) -> str:
    """Render tokens into a valid libFuzzer/AFL++ ``.dict`` string."""
    return render_libfuzzer_dict(tokens)


def _safe_target_name(target_name: str) -> str:
    """Strip path-traversal characters, keeping only ``[A-Za-z0-9._-]``.

    This guarantees the emitted ``<safe_target>.dict`` file can never escape
    ``out_dir`` through the target name.
    """
    stripped = target_name.replace("\\", "/")
    cleaned = _SAFE_NAME_RE.sub("", stripped)
    if not cleaned or set(cleaned) <= {"."} or cleaned in {"..", "."}:
        cleaned = "artifact"
    return cleaned


def emit_auto_dict_artifact(
    source_paths: list[Path | str],
    out_dir: Path | str,
    target_name: str,
    *,
    max_tokens: int = 128,
    filename: str | None = None,
) -> DictArtifactResult:
    """Extract dictionary tokens from *source_paths* and emit a ``.dict`` file.

    The emitted file is always written inside *out_dir* under a sanitized
    target name derived from *target_name* (falling back to *filename*).
    """
    languages_scanned: list[str] = []
    files_scanned = 0
    merged_tokens: list[str] = []

    for raw_path in source_paths:
        path = Path(raw_path)
        suffix = path.suffix.lower()
        language = _LANGUAGE_SUFFIXES.get(suffix)

        if not suffix:
            continue
        if language not in languages_scanned:
            languages_scanned.append(language)

        if not path.is_file():
            continue

        files_scanned += 1
        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except (OSError, UnicodeError):
            continue
        if not content:
            continue
        tokens = extract_dict_tokens(
            content, language, max_tokens=max_tokens
        )
        merged_tokens.extend(tokens)

    seen: set[str] = set()
    deduped: list[str] = []
    for tok in merged_tokens:
        if tok not in seen:
            seen.add(tok)
            deduped.append(tok)
        if len(deduped) >= max_tokens:
            deduped = deduped[:max_tokens]
            break

    if not deduped:
        return DictArtifactResult(
            dict_path=None,
            token_count=0,
            languages_scanned=languages_scanned,
            files_scanned=files_scanned,
        )

    safe_name = _safe_target_name(target_name)
    if filename:
        safe_name = _safe_target_name(filename) or safe_name
    dict_filename = f"{safe_name}.dict"

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    dict_path = out / dict_filename

    dict_path.write_text(
        render_libfuzzer_dict(deduped), encoding="utf-8"
    )

    return DictArtifactResult(
        dict_path=dict_path,
        token_count=len(deduped),
        languages_scanned=languages_scanned,
        files_scanned=files_scanned,
    )