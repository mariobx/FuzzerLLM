"""Arena manifest builder and writer.

Emits ``arena_manifest.json`` documents that are byte-compatible with the
Rust ``arena_core::manifest::ArenaManifest`` schema.  The emitted ``engine``
values use the canonical ``snake_case`` identifiers defined by
``arena_core::manifest::EngineKind`` (``lib_fuzzer``, ``afl_pp``,
``atheris``, ``go_fuzz``, ``cargo_fuzz``, ``jazzer_js``,
``kotlin_jazzer``, ``swift_lib_fuzzer``).
"""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Any, Final, TypeAlias

# ---------------------------------------------------------------------------
# Type aliases
# ---------------------------------------------------------------------------
ManifestDict: TypeAlias = dict[str, Any]
LaneSpec: TypeAlias = dict[str, Any]
TargetSpec: TypeAlias = dict[str, Any]

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
SCHEMA_VERSION: Final[int] = 1
MANIFEST_FILENAME: Final[str] = "arena_manifest.json"
METADATA_FILENAME: Final[str] = "run_metadata.json"
SUMMARY_FILENAME: Final[str] = "summary.json"
REPORTS_DIR: Final[str] = "reports"
EXCLUDED_DIRS: Final[set[str]] = {
    "__pycache__",
    "reports",
    "corpus",
    "crashes",
    "arena_campaign.sqlite3",
}

# ---------------------------------------------------------------------------
# Language mapping (extension -> canonical lowercase language name)
# ---------------------------------------------------------------------------
LANG_EXT_MAP: Final[dict[str, set[str]]] = {
    "c": {".c"},
    "cpp": {".cc", ".cpp", ".cxx"},
    "python": {".py"},
    "go": {".go"},
    "rust": {".rs"},
    "js": {".js", ".mjs", ".cjs"},
    "ts": {".ts"},
    "kotlin": {".kt"},
    "swift": {".swift"},
}

# ---------------------------------------------------------------------------
# Engine mapping (language -> canonical EngineKind snake_case string)
# ---------------------------------------------------------------------------
ENGINE_DEFAULTS: Final[dict[str, str]] = {
    "c": "lib_fuzzer",
    "cpp": "lib_fuzzer",
    "python": "atheris",
    "go": "go_fuzz",
    "rust": "cargo_fuzz",
    "js": "jazzer_js",
    "ts": "jazzer_js",
    "kotlin": "kotlin_jazzer",
    "swift": "swift_lib_fuzzer",
}

# ---------------------------------------------------------------------------
# Sanitizer defaults (language -> default sanitizer string)
# ---------------------------------------------------------------------------
SANITIZER_DEFAULTS: Final[dict[str, str]] = {
    "c": "asan",
    "cpp": "asan",
    "python": "none",
    "go": "none",
    "rust": "asan",
    "js": "none",
    "ts": "none",
    "kotlin": "none",
    "swift": "asan",
}

# ---------------------------------------------------------------------------
# Sanitizer suffixes used to discover pre-built binaries
# ---------------------------------------------------------------------------
SANITIZER_SUFFIXES: Final[list[str]] = ["_asan", "_ubsan", "_afl", "_aflpp"]

# ---------------------------------------------------------------------------
# Source file extensions that are not compiled binaries
# ---------------------------------------------------------------------------
_SOURCE_EXTENSIONS: Final[set[str]] = {
    ".py",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".go",
    ".rs",
    ".c",
    ".cpp",
    ".cc",
    ".cxx",
}


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------
def _get_git_rev(source_root: Path) -> str | None:
    """Return the current git HEAD revision, or ``None`` if unavailable."""
    if not (source_root / ".git").exists():
        return None
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=source_root,
            capture_output=True,
            text=True,
            check=True,
            timeout=2,
        )
        return result.stdout.strip()
    except (subprocess.SubprocessError, OSError):
        return None


def _sanitize_id(name: str) -> str:
    """Generate a safe unique ID using only ``[a-zA-Z0-9_-]``."""
    return re.sub(r"[^a-zA-Z0-9_-]", "_", name)


def _detect_language(file_path: Path) -> str | None:
    """Return the canonical language name for *file_path*, or ``None``."""
    ext = file_path.suffix.lower()
    for lang, extensions in LANG_EXT_MAP.items():
        if ext in extensions:
            return lang
    return None


def _is_binary(path: Path) -> bool:
    """Return ``True`` if *path* is a compiled binary (not a source file)."""
    if path.suffix.lower() in _SOURCE_EXTENSIONS:
        return False
    return path.is_file() and (path.stat().st_mode & 0o111) != 0


def _get_static_analysis(
    run_dir: Path, target_id: str
) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    """Read static-analysis reports from the ``reports/`` directory.

    Returns a ``(static_reachability, static_blockers)`` tuple where
    ``static_reachability`` is a dict matching the Rust
    ``StaticReachability`` struct (or ``None``) and ``static_blockers`` is a
    list of dicts matching the Rust ``StaticBlockerInput`` struct.
    """
    reachability: dict[str, Any] | None = None
    blockers: list[dict[str, Any]] = []

    report_path = run_dir / REPORTS_DIR / f"{target_id}_static.json"
    if report_path.exists():
        try:
            with open(report_path, encoding="utf-8") as f:
                data: dict[str, Any] = json.load(f)
                raw_reach = data.get("static_reachability")
                if raw_reach is not None:
                    reachability = {
                        "reachable_functions": int(raw_reach.get("reachable_functions", 0)),
                        "cyclomatic_sum": int(raw_reach.get("cyclomatic_sum", 0)),
                        "sink_functions": list(raw_reach.get("sink_functions", [])),
                    }
                raw_blockers = data.get("static_blockers", [])
                if isinstance(raw_blockers, list):
                    blockers = [
                        {
                            "file": str(b.get("file", "")),
                            "line": int(b.get("line", 0)),
                            "function": str(b.get("function", "")),
                            "kind": str(b.get("kind", "")),
                            "reason": str(b.get("reason", "")),
                            "complexity": int(b.get("complexity", 0)),
                        }
                        for b in raw_blockers
                        if isinstance(b, dict)
                    ]
        except (json.JSONDecodeError, OSError, ValueError, TypeError):
            pass

    return reachability, blockers


def _build_lane(
    lane_id: str,
    engine: str,
    sanitizer: str,
    binary_path: str | None,
    extra_args: list[str] | None = None,
) -> LaneSpec:
    """Build a single lane dict matching the Rust ``LaneSpec`` struct."""
    lane: LaneSpec = {
        "id": lane_id,
        "engine": engine,
        "sanitizer": sanitizer,
        "binary_path": binary_path,
        "extra_args": extra_args if extra_args is not None else [],
    }
    return lane


def _build_target(
    target_id: str,
    name: str,
    language: str,
    harness_path: Path,
    binary_path: Path | None,
    corpus_dir: Path,
    dict_path: Path | None,
    source_files: list[Path],
    lanes: list[LaneSpec],
    static_reachability: dict[str, Any] | None,
    static_blockers: list[dict[str, Any]],
) -> TargetSpec:
    """Build a single target dict matching the Rust ``TargetSpec`` struct."""
    target: TargetSpec = {
        "id": target_id,
        "name": name,
        "language": language,
        "harness_path": str(harness_path.resolve()),
        "binary_path": str(binary_path.resolve()) if binary_path else None,
        "corpus_dir": str(corpus_dir.resolve()),
        "dict_path": str(dict_path.resolve()) if dict_path else None,
        "source_files": [str(p.resolve()) for p in source_files],
        "lanes": lanes,
        "static_reachability": static_reachability,
        "static_blockers": static_blockers,
    }
    return target


def _discover_targets(
    run_dir: Path, source_root: Path | None = None
) -> list[TargetSpec]:
    """Scan *run_dir* and its sub-directories for fuzzing targets."""
    targets: list[TargetSpec] = []
    seen_targets: set[str] = set()

    search_dirs = [run_dir, run_dir / "harnesses", run_dir / "bundles"]

    for s_dir in search_dirs:
        if not s_dir.is_dir():
            continue

        for item in sorted(s_dir.iterdir()):
            if item.is_dir() and item.name in EXCLUDED_DIRS:
                continue

            potential_files: list[Path] = []
            if item.is_dir():
                potential_files = sorted(item.glob("**/*"))
            else:
                potential_files = [item]

            for f in potential_files:
                if f.is_dir():
                    continue

                lang = _detect_language(f)
                if not lang:
                    continue

                target_id = _sanitize_id(f.stem if f.is_file() else item.name)
                if not target_id or target_id in seen_targets:
                    continue

                search_bin_dir = item if item.is_dir() else f.parent
                lanes: list[LaneSpec] = []
                found_sanitizers: set[str] = set()

                for suffix in SANITIZER_SUFFIXES:
                    matches = sorted(search_bin_dir.glob(f"*{suffix}"))
                    if matches:
                        lane_name = suffix.lstrip("_")
                        if lane_name not in found_sanitizers:
                            bin_path = matches[0].resolve()
                            lanes.append(
                                _build_lane(
                                    lane_id=lane_name,
                                    engine=ENGINE_DEFAULTS.get(lang, "lib_fuzzer"),
                                    sanitizer=lane_name,
                                    binary_path=str(bin_path),
                                )
                            )
                            found_sanitizers.add(lane_name)

                if not lanes:
                    bin_str = str(f.resolve())
                    for candidate in (
                        search_bin_dir / target_id,
                        search_bin_dir / f"fuzz_{target_id}",
                    ):
                        if candidate.exists() and _is_binary(candidate):
                            bin_str = str(candidate.resolve())
                            break
                    lanes.append(
                        _build_lane(
                            lane_id="default",
                            engine=ENGINE_DEFAULTS.get(lang, "lib_fuzzer"),
                            sanitizer=SANITIZER_DEFAULTS.get(lang, "none"),
                            binary_path=bin_str,
                        )
                    )

                # Check for prebuilt binaries in the source root.
                prebuilt_bin: Path | None = None
                if source_root is not None:
                    prebuilt_candidates = [
                        source_root / f"{target_id}_asan",
                        source_root / f"{target_id}_ubsan",
                        source_root / f"{target_id}_afl",
                        source_root / f"{target_id}_aflpp",
                        source_root / f"fuzz_{target_id}",
                        source_root / target_id,
                    ]
                    for candidate in prebuilt_candidates:
                        if candidate.exists() and _is_binary(candidate):
                            prebuilt_bin = candidate
                            break

                if prebuilt_bin is not None:
                    for lane in lanes:
                        lane["binary_path"] = str(prebuilt_bin.resolve())

                corpus_dir = run_dir / "corpus" / target_id
                dict_path = search_bin_dir / "fuzz.dict"
                if not dict_path.exists():
                    dict_path = None

                static_reachability, static_blockers = _get_static_analysis(
                    run_dir, target_id
                )

                binary_path: Path | None = None
                for lane in lanes:
                    candidate = Path(lane["binary_path"])
                    if candidate.exists() and _is_binary(candidate):
                        binary_path = candidate
                        break

                target_spec = _build_target(
                    target_id=target_id,
                    name=target_id,
                    language=lang,
                    harness_path=f,
                    binary_path=binary_path,
                    corpus_dir=corpus_dir,
                    dict_path=dict_path,
                    source_files=[f],
                    lanes=lanes,
                    static_reachability=static_reachability,
                    static_blockers=static_blockers,
                )

                targets.append(target_spec)
                seen_targets.add(target_id)

    return targets


def _load_existing_manifest(run_dir: Path) -> ManifestDict | None:
    """Return the existing manifest dict if it is valid, else ``None``."""
    existing_path = run_dir / MANIFEST_FILENAME
    if not existing_path.exists():
        return None
    try:
        with open(existing_path, encoding="utf-8") as f:
            data: dict[str, Any] = json.load(f)
        if data.get("schema_version") == SCHEMA_VERSION:
            return data
    except (json.JSONDecodeError, OSError):
        pass
    return None


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def build_manifest(
    run_dir: Path,
    source_root: Path | None = None,
    *,
    campaign_name: str | None = None,
) -> ManifestDict:
    """Inspect *run_dir* and emit a valid ``ArenaManifest`` dict.

    The returned dict contains every field of the Rust
    ``arena_core::manifest::ArenaManifest`` struct:

    * ``schema_version`` (int, always ``1``)
    * ``campaign_name`` (str)
    * ``source_root`` (str, absolute path)
    * ``bundle_dir`` (str, absolute path)
    * ``run_dir`` (str, absolute path)
    * ``targets`` (list of target dicts)

    Each target dict contains every field of the Rust ``TargetSpec`` struct:

    * ``id``, ``name``, ``language``, ``harness_path``, ``binary_path``,
      ``corpus_dir``, ``dict_path``, ``source_files``, ``lanes``,
      ``static_reachability``, ``static_blockers``

    Each lane dict contains every field of the Rust ``LaneSpec`` struct:

    * ``id``, ``engine``, ``sanitizer``, ``binary_path``, ``extra_args``

    The ``engine`` values use the canonical ``EngineKind`` ``snake_case``
    identifiers: ``lib_fuzzer``, ``afl_pp``, ``atheris``, ``go_fuzz``,
    ``cargo_fuzz``, ``jazzer_js``, ``kotlin_jazzer``, ``swift_lib_fuzzer``.
    """
    run_dir = run_dir.resolve()

    # 1. Detect source_root
    if source_root is None:
        for meta_file in (run_dir / METADATA_FILENAME, run_dir / SUMMARY_FILENAME):
            if meta_file.exists():
                try:
                    with open(meta_file, encoding="utf-8") as f:
                        data: dict[str, Any] = json.load(f)
                        if "source_root" in data:
                            source_root = Path(data["source_root"]).resolve()
                            break
                except (json.JSONDecodeError, OSError):
                    continue

    source_root = source_root.resolve() if source_root else run_dir
    git_rev = _get_git_rev(source_root)

    # 2. Scan for targets
    targets = _discover_targets(run_dir, source_root)

    # 3. Preserve existing manifest if no new targets were found
    if not targets:
        existing = _load_existing_manifest(run_dir)
        if existing is not None:
            return existing

    campaign = campaign_name if campaign_name is not None else ""
    campaign = campaign.strip()
    if not campaign:
        campaign = str(source_root.name) if source_root.name else "arena_campaign"

    manifest: ManifestDict = {
        "schema_version": SCHEMA_VERSION,
        "campaign_name": campaign,
        "source_root": str(source_root),
        "bundle_dir": str(run_dir),
        "run_dir": str(run_dir),
        "targets": targets,
    }

    if git_rev is not None:
        manifest["git_commit"] = git_rev

    return manifest


def write_manifest(
    run_dir: Path,
    source_root: Path | None = None,
    *,
    out_path: Path | None = None,
    campaign_name: str | None = None,
) -> Path:
    """Write the arena manifest to *out_path* (or ``run_dir/arena_manifest.json``).

    Uses an atomic write (temp file + ``os.replace``) to avoid partial files.
    Returns the final path of the written manifest.
    """
    manifest_data = build_manifest(run_dir, source_root, campaign_name=campaign_name)

    final_path = out_path if out_path is not None else (run_dir / MANIFEST_FILENAME)
    final_path = final_path.resolve()
    final_path.parent.mkdir(parents=True, exist_ok=True)

    tmp_path = final_path.with_suffix(".tmp.json")

    try:
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(manifest_data, f, indent=2, sort_keys=True)
            f.write("\n")

        tmp_path.replace(final_path)
    except Exception as exc:
        if tmp_path.exists():
            tmp_path.unlink()
        raise OSError(f"Failed to write manifest to {final_path}: {exc}") from exc

    return final_path


# ---------------------------------------------------------------------------
# Backward-compatible aliases (arena_cmd.py imports these names)
# ---------------------------------------------------------------------------
build_arena_manifest = build_manifest
write_arena_manifest = write_manifest
