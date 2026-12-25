"""Static anti-slop and writing-style gates for Arena v2."""

import re
from collections.abc import Iterator
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
WEB_SRC = REPO_ROOT / "arena/web/src"
INDEX_HTML = REPO_ROOT / "arena/web/index.html"
GLOSSARY = WEB_SRC / "lib/glossary.ts"

WEB_SUFFIXES = {".ts", ".tsx", ".css", ".html"}
FORBIDDEN_WEB_TOKENS = (
    "dangerouslySetInnerHTML",
    "fonts.googleapis.com",
    "cdn.jsdelivr.net",
    "unpkg.com",
    "cdnjs.cloudflare.com",
)

GLOSSARY_BANNED_LABELS = (
    "war room",
    "command center",
    "ai boost",
    "boost this blocker",
    "mission control",
    "sweaty",
)
VIEW_BANNED_LABELS = (
    "war room",
    "command center",
    "ai boost",
    "boost this blocker",
)
BANNED_AI_HYPE_WORDS = (
    "delve",
    "tapestry",
    "leverage",
    "utilize",
    "robust",
    "seamless",
    "pivotal",
    "crucial",
    "vital",
    "landscape",
    "ecosystem",
    "realm",
    "multifaceted",
    "intricate",
    "nuanced",
    "foster",
    "cultivate",
    "bolster",
    "underscore",
    "showcase",
    "streamline",
    "embark",
    "journey",
    "testament",
    "meticulous",
    "moreover",
    "furthermore",
    "additionally",
)

AI_HYPE_RE = re.compile(
    r"\b(?:" + "|".join(BANNED_AI_HYPE_WORDS) + r")\b",
    re.IGNORECASE,
)
HEX_COLOR_RE = re.compile(r"#[0-9a-fA-F]{3,8}\b")
CSS_VAR_FUNCTION_RE = re.compile(
    r"var\(\s*--[A-Za-z0-9_-]+(?:\s*,\s*[^()]*)?\s*\)"
)
CSS_CUSTOM_PROPERTY_RE = re.compile(r"--[A-Za-z0-9_-]+")

EXCLUDED_COMPONENT_FILES = frozenset({"AnsiLine.tsx"})
MIN_SCANNED_COMPONENT_FILES = 14


def _find_emoji(text: str) -> str | None:
    """Return the first emoji in the specified ranges, if present."""
    for char in text:
        codepoint = ord(char)
        if 0x1F300 <= codepoint <= 0x1FAFF or 0x2600 <= codepoint <= 0x27BF:
            return char
    return None


def _is_import_path_literal(source: str, start: int) -> bool:
    """Return whether a literal is part of an import or require statement."""
    line_start = source.rfind("\n", 0, start) + 1
    line_prefix = source[line_start:start]
    context = source[max(0, start - 1000) : start]

    return bool(
        re.match(r"\s*import\b", line_prefix)
        or re.search(r"\bfrom\s*$", context)
        or re.search(r"\bimport\s*$", context)
        or re.search(r"\b(?:import|require)\s*\(\s*$", context)
    )


def _iter_string_literals(source: str) -> Iterator[str]:
    """Yield single and double quoted literals, skipping comments and templates."""
    index = 0
    length = len(source)

    while index < length:
        char = source[index]
        following = source[index + 1] if index + 1 < length else ""

        if char == "/" and following == "/":
            newline = source.find("\n", index + 2)
            index = length if newline == -1 else newline + 1
            continue

        if char == "/" and following == "*":
            comment_end = source.find("*/", index + 2)
            index = length if comment_end == -1 else comment_end + 2
            continue

        if char == "`":
            index += 1
            while index < length:
                if source[index] == "\\":
                    index += 2
                    continue
                if source[index] == "`":
                    index += 1
                    break
                index += 1
            continue

        if char not in {"'", '"'}:
            index += 1
            continue

        quote = char
        literal_start = index
        index += 1
        parts: list[str] = []
        closed = False

        while index < length:
            current = source[index]
            if current == "\\" and index + 1 < length:
                parts.append(source[index : index + 2])
                index += 2
                continue
            if current == quote:
                index += 1
                closed = True
                break
            parts.append(current)
            index += 1

        if not closed:
            break

        if not _is_import_path_literal(source, literal_start):
            yield "".join(parts)


def _remove_css_var_tokens(value: str) -> str:
    """Remove CSS variable tokens from a literal before copy checks."""
    cleaned = CSS_VAR_FUNCTION_RE.sub("", value)
    if CSS_CUSTOM_PROPERTY_RE.fullmatch(cleaned.strip()):
        return ""
    return cleaned


def _relative_path(path: Path) -> str:
    """Format a repository file path for assertion messages."""
    return path.relative_to(REPO_ROOT).as_posix()


def _scanned_component_files() -> list[Path]:
    """Return every v2 component or view .tsx file under the web source tree."""
    return [
        path
        for path in sorted(WEB_SRC.rglob("*.tsx"))
        if path.name not in EXCLUDED_COMPONENT_FILES
    ]


def test_no_dangerously_set_inner_html_or_external_cdns() -> None:
    """Reject unsafe HTML injection and external CDN references."""
    files = {
        path
        for path in WEB_SRC.rglob("*")
        if path.is_file() and path.suffix in WEB_SUFFIXES
    }
    if INDEX_HTML.is_file():
        files.add(INDEX_HTML)

    for path in sorted(files, key=lambda item: item.as_posix()):
        text = path.read_text(encoding="utf-8")
        relative = _relative_path(path)
        for token in FORBIDDEN_WEB_TOKENS:
            assert token not in text, f"{token!r} found in {relative}"


def test_glossary_matches_writing_style_zero_dashes_emojis_or_ai_slop() -> None:
    """Enforce the copy rules on all glossary string literals."""
    assert GLOSSARY.is_file(), f"Missing glossary file: {_relative_path(GLOSSARY)}"

    source = GLOSSARY.read_text(encoding="utf-8")
    violations: list[str] = []

    for literal in _iter_string_literals(source):
        checked = _remove_css_var_tokens(literal)
        lowered = checked.lower()

        for dash_name, dash in (
            ("em dash", "\u2014"),
            ("en dash", "\u2013"),
            ("double hyphen", "--"),
            ("spaced hyphen", " - "),
        ):
            if dash in checked:
                violations.append(f"{dash_name} in {literal!r}")

        emoji = _find_emoji(checked)
        if emoji is not None:
            violations.append(f"emoji {emoji!r} in {literal!r}")

        for label in GLOSSARY_BANNED_LABELS:
            if label in lowered:
                violations.append(f"banned label {label!r} in {literal!r}")

        hype_match = AI_HYPE_RE.search(checked)
        if hype_match is not None:
            violations.append(
                f"banned AI hype word {hype_match.group(0)!r} in {literal!r}"
            )

    assert not violations, (
        "Glossary violates the writing style guide:\n" + "\n".join(violations)
    )


def test_v2_views_and_components_clean_copy_and_tokens() -> None:
    """Enforce clean copy and token-only colors in every scanned v2 .tsx file."""
    scanned = _scanned_component_files()
    assert len(scanned) >= MIN_SCANNED_COMPONENT_FILES, (
        f"Expected at least {MIN_SCANNED_COMPONENT_FILES} .tsx files under "
        f"{_relative_path(WEB_SRC)}, found {len(scanned)}"
    )

    violations: list[str] = []

    for path in scanned:
        relative = _relative_path(path)
        text = path.read_text(encoding="utf-8")
        lowered = text.lower()

        hex_matches = sorted(set(HEX_COLOR_RE.findall(text)))
        if hex_matches:
            violations.append(
                f"{relative}: hardcoded hex colors {', '.join(hex_matches)}"
            )

        for label in VIEW_BANNED_LABELS:
            if label in lowered:
                violations.append(f"{relative}: banned label {label!r}")

        emoji = _find_emoji(text)
        if emoji is not None:
            violations.append(f"{relative}: emoji {emoji!r}")

        if "\u2014" in text:
            violations.append(f"{relative}: em dash found")
        if "\u2013" in text:
            violations.append(f"{relative}: en dash found")

    assert not violations, (
        "Arena v2 files violate copy or token rules:\n" + "\n".join(violations)
    )
