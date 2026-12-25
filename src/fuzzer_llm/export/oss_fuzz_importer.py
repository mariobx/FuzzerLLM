"""OSS-Fuzz project importer for FuzzerLLM Arena.

Pure-stdlib, fully offline, deterministic importer that parses a standard
Google OSS-Fuzz project directory and translates it into a valid FuzzerLLM
Arena manifest v1 plus a sanitizer lane plan.
"""

from __future__ import annotations

import dataclasses
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

__all__ = [
    "OssFuzzProjectConfig",
    "parse_oss_fuzz_project_yaml",
    "parse_libfuzzer_options",
    "discover_targets_from_build_sh",
    "import_oss_fuzz_project",
    "render_import_report_markdown",
]

# Normalized language aliases accepted from OSS-Fuzz project.yaml.
_LANGUAGE_ALIASES: dict[str, str] = {
    "c++": "cpp",
    "c++11": "cpp",
    "c++14": "cpp",
    "c++17": "cpp",
    "c++20": "cpp",
    "cpp": "cpp",
    "python": "python",
    "rust": "rust",
    "go": "go",
    "javascript": "js",
    "js": "js",
    "java": "jvm",
    "jvm": "jvm",
    "kotlin": "jvm",
    "swift": "swift",
}

# Sanitizer -> FuzzerLLM lane name mapping.
_SANITIZER_LANES: dict[str, str] = {
    "address": "asan",
    "undefined": "ubsan",
    "memory": "msan",
    "thread": "tsan",
    "coverage": "coverage",
    "none": "none",
}

# Maximum length of a single build.sh line we are willing to scan.
_MAX_BUILD_SH_LINE = 4096

# Suffixes that must never be treated as fuzzer target names.
_FORBIDDEN_SUFFIXES = (".dict", ".options", ".zip", ".so", ".a")


def _normalize_language(value: str) -> str:
    """Normalize a raw language string to one of the canonical values."""

    if not isinstance(value, str):
        return "cpp"
    key = value.strip().lower()
    return _LANGUAGE_ALIASES.get(key, key)


def _normalize_sanitizers(values: list[str]) -> list[str]:
    """Normalize sanitizer names, dropping unknown entries."""

    result: list[str] = []
    for value in values:
        if not isinstance(value, str):
            continue
        key = value.strip().lower()
        if key in _SANITIZER_LANES:
            result.append(key)
    return result


def _normalize_engines(values: list[str]) -> list[str]:
    """Normalize fuzzing engine names, dropping unknown entries."""

    known = {"libfuzzer", "afl", "honggfuzz", "libfuzzer-dev", "afl-dev"}
    result: list[str] = []
    for value in values:
        if not isinstance(value, str):
            continue
        key = value.strip().lower()
        if key in known:
            result.append(key)
    return result


def parse_oss_fuzz_project_yaml(yaml_text: str) -> dict[str, Any]:
    """Parse the minimal YAML subset used by OSS-Fuzz ``project.yaml``.

    Supports scalar ``key: value`` pairs, single/double-quoted values, block
    lists (``- item``), inline lists (``[a, b]``), comments (``# ...``) and
    empty lines. Parsing is strictly linear and never invokes a real YAML
    engine.
    """

    result: dict[str, Any] = {}
    current_key: str | None = None

    for raw_line in yaml_text.splitlines():
        line = raw_line.split("#", 1)[0].rstrip()
        if not line.strip():
            continue

        stripped = line.lstrip()

        if stripped.startswith("- "):
            if current_key is None:
                current_key = ""
                result[current_key] = []
            if not isinstance(result.get(current_key), list):
                result[current_key] = []
            result[current_key].append(_unquote(stripped[2:].strip()))
            continue

        if ":" not in line:
            continue

        key, _, value_part = line.partition(":")
        key = key.strip()
        value_part = value_part.strip()

        if value_part == "":
            # Nested block (list or map) follows on subsequent lines.
            current_key = key
            result[key] = []
            continue

        result[key] = _parse_scalar_value(value_part)
        current_key = key

    return result


def _unquote(value: str) -> str:
    """Strip surrounding matching quotes from a scalar value."""

    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


def _parse_scalar_value(value: str) -> Any:
    """Convert a scalar token into a Python value."""

    value = value.strip()
    if not value:
        return ""

    if value[0] in ("'", '"'):
        return _unquote(value)

    if len(value) >= 2 and value[0] == "[" and value[-1] == "]":
        inner = value[1:-1].strip()
        if not inner:
            return []
        return [_unquote(part.strip()) for part in inner.split(",")]

    lowered = value.lower()
    if lowered in ("true", "yes"):
        return True
    if lowered in ("false", "no"):
        return False
    if lowered in ("null", "~", "none"):
        return None

    return value


def parse_libfuzzer_options(options_text: str) -> dict[str, str]:
    """Parse an OSS-Fuzz ``.options`` INI file into a mapping.

    Example::

        [libfuzzer]
        max_len = 4096
        dict = foo.dict
    """

    result: dict[str, str] = {}
    for raw_line in options_text.splitlines():
        line = raw_line.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        if line.lstrip().startswith("["):
            continue
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = _unquote(value.strip())
        if key:
            result[key] = value
    return result


def discover_targets_from_build_sh(build_sh_text: str) -> list[str]:
    """Linearly scan ``build.sh`` text for fuzzer target names.

    Recognizes ``-o $OUT/<target>`` / ``cp ... $OUT/<target>``,
    ``compile_python_fuzzer <path>``, and ``compile_go_fuzzer <pkg> <func>
    <target>`` invocations. Results are deduplicated while preserving order
    and filtered to exclude common non-binary suffixes.
    """

    targets: list[str] = []
    seen: set[str] = set()

    def _add(candidate: str) -> None:
        if not candidate:
            return
        if candidate.startswith("-"):
            return
        if candidate.endswith(_FORBIDDEN_SUFFIXES):
            return
        if candidate in seen:
            return
        seen.add(candidate)
        targets.append(candidate)

    for raw_line in build_sh_text.splitlines():
        if len(raw_line) > _MAX_BUILD_SH_LINE:
            raw_line = raw_line[:_MAX_BUILD_SH_LINE]
        line = raw_line.split("#", 1)[0]

        for match in re.finditer(r"\$OUT/([A-Za-z0-9_.\-]+)", line):
            _add(match.group(1))

        for match in re.finditer(r'"\$OUT/([A-Za-z0-9_.\-]+)"', line):
            _add(match.group(1))

        match = re.search(r"\bcompile_python_fuzzer\b\s+(\S+)", line)
        if match:
            path = match.group(1)
            base = Path(path).stem
            _add(base)

        match = re.search(r"\bcompile_go_fuzzer\b\s+(\S+)\s+(\S+)\s+(\S+)", line)
        if match:
            _add(match.group(3))

    return targets


def _read_text(path: Path) -> str:
    """Read a text file, returning an empty string on any failure."""

    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _split_quoted(value: str) -> list[str]:
    """Split a shell-style argument list honoring single/double quotes."""

    tokens: list[str] = []
    current = ""
    quote: str | None = None
    for char in value:
        if quote is not None:
            if char == quote:
                quote = None
            else:
                current += char
        elif char in ("'", '"'):
            quote = char
        elif char.isspace():
            if current:
                tokens.append(current)
                current = ""
        else:
            current += char
    if current:
        tokens.append(current)
    return tokens


def import_oss_fuzz_project(
    project_dir: Path,
    *,
    out_bin_dir: Path | None = None,
    corpus_root: Path | None = None,
) -> tuple[OssFuzzProjectConfig, dict[str, Any]]:
    """Import an OSS-Fuzz project directory into a FuzzerLLM Arena manifest."""

    project_dir = Path(project_dir)
    warnings: list[str] = []

    yaml_path = project_dir / "project.yaml"
    yaml_text = _read_text(yaml_path)
    if not yaml_path.exists():
        warnings.append("project.yaml not found; using defaults")
    parsed_yaml = parse_oss_fuzz_project_yaml(yaml_text)

    project_name = str(parsed_yaml.get("project", ""))
    if not project_name:
        warnings.append("project name missing; defaulting to 'unknown'")
        project_name = "unknown"

    homepage = str(parsed_yaml.get("homepage", ""))
    main_repo = str(parsed_yaml.get("main_repo", ""))
    primary_contact = str(parsed_yaml.get("primary_contact", ""))

    language_raw = str(parsed_yaml.get("language", "c"))
    language = _normalize_language(language_raw)

    sanitizers = _normalize_sanitizers(
        parsed_yaml.get("sanitizers", []) or []
    )
    if not sanitizers:
        sanitizers = ["none"]
    engines = _normalize_engines(parsed_yaml.get("fuzzing_engines", []) or [])

    build_sh_path = project_dir / "build.sh"
    build_sh_text = _read_text(build_sh_path)
    if not build_sh_path.exists():
        warnings.append("build.sh not found; target discovery limited")

    discovered_targets = discover_targets_from_build_sh(build_sh_text)

    options_by_target: dict[str, dict[str, str]] = {}
    for options_file in sorted(project_dir.glob("*.options")):
        stem = options_file.stem
        options_text = _read_text(options_file)
        parsed = parse_libfuzzer_options(options_text)
        if parsed:
            options_by_target[stem] = parsed
        if stem not in discovered_targets:
            discovered_targets.append(stem)

    dict_targets: set[str] = set()
    for dict_file in sorted(project_dir.glob("*.dict")):
        stem = dict_file.stem
        dict_targets.add(stem)
        if stem not in discovered_targets:
            discovered_targets.append(stem)

    out_bin_dir = out_bin_dir or (project_dir / "out")
    corpus_root = corpus_root or (project_dir / "corpus")

    targets: list[dict[str, Any]] = []
    for target in discovered_targets:
        binary_path = out_bin_dir / target
        corpus_dir = corpus_root / target
        dict_path: Path | None = None
        if target in dict_targets:
            dict_path = project_dir / f"{target}.dict"

        lanes: list[dict[str, str]] = []
        for sanitizer in sanitizers:
            lane = _SANITIZER_LANES.get(sanitizer, "none")
            lanes.append({"sanitizer": sanitizer, "lane": lane})

        entry: dict[str, Any] = {
            "id": f"{project_name}-{target}",
            "name": target,
            "language": language,
            "engine": engines[0] if engines else "libfuzzer",
            "binary_path": str(binary_path),
            "corpus_dir": str(corpus_dir),
            "lanes": lanes,
        }
        if dict_path is not None:
            entry["dict_path"] = str(dict_path)
        targets.append(entry)

    manifest: dict[str, Any] = {
        "schema_version": 1,
        "campaign_name": f"ossfuzz-{project_name}",
        "source_root": str(project_dir),
        "targets": targets,
    }

    config = OssFuzzProjectConfig(
        project_name=project_name,
        homepage=homepage,
        main_repo=main_repo,
        language=language,
        primary_contact=primary_contact,
        sanitizers=sanitizers,
        fuzzing_engines=engines,
        discovered_targets=discovered_targets,
        options_by_target=options_by_target,
        warnings=warnings,
    )

    return config, manifest


def render_import_report_markdown(
    config: OssFuzzProjectConfig, manifest: dict[str, Any]
) -> str:
    """Render a human-readable Markdown import report."""

    lines: list[str] = []
    lines.append(f"# OSS-Fuzz Import Report: {config.project_name}")
    lines.append("")
    lines.append(f"- **Campaign**: {manifest.get('campaign_name', '')}")
    lines.append(f"- **Source root**: {manifest.get('source_root', '')}")
    lines.append(f"- **Language**: {config.language}")
    lines.append(f"- **Homepage**: {config.homepage or 'n/a'}")
    lines.append(f"- **Main repo**: {config.main_repo or 'n/a'}")
    lines.append(f"- **Primary contact**: {config.primary_contact or 'n/a'}")
    lines.append(f"- **Sanitizers**: {', '.join(config.sanitizers)}")
    lines.append(
        f"- **Fuzzing engines**: {', '.join(config.fuzzing_engines) or 'n/a'}"
    )
    lines.append(
        f"- **Discovered targets**: {len(config.discovered_targets)}"
    )
    lines.append("")

    lines.append("## Targets")
    lines.append("")
    lines.append("| ID | Name | Language | Engine | Sanitizers |")
    lines.append("| --- | --- | --- | --- | --- |")
    for target in manifest.get("targets", []):
        lanes = target.get("lanes", [])
        sanitizer_names = ", ".join(
            lane.get("sanitizer", "none") for lane in lanes
        )
        lines.append(
            f"| {target.get('id', '')} | {target.get('name', '')} | "
            f"{target.get('language', '')} | {target.get('engine', '')} | "
            f"{sanitizer_names} |"
        )
    lines.append("")

    if config.warnings:
        lines.append("## Warnings")
        lines.append("")
        for warning in config.warnings:
            lines.append(f"- {warning}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


@dataclass(frozen=True)
class OssFuzzProjectConfig:
    """Immutable snapshot of an imported OSS-Fuzz project."""

    project_name: str
    homepage: str
    main_repo: str
    language: str
    primary_contact: str
    sanitizers: list[str] = field(default_factory=list)
    fuzzing_engines: list[str] = field(default_factory=list)
    discovered_targets: list[str] = field(default_factory=list)
    options_by_target: dict[str, dict[str, str]] = field(
        default_factory=dict
    )
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""

        return dataclasses.asdict(self)
