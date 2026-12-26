"""M663: Cross-Language Module Import and Untrusted Boundary Blast-Radius Scorer."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

_MAX_FILE_BYTES: int = 65536

_SUPPORTED_EXTS: frozenset[str] = frozenset({
    ".py", ".rs", ".c", ".h", ".cpp", ".go", ".js", ".ts", ".tsx",
})

_SKIP_DIRS: frozenset[str] = frozenset({
    ".git", "node_modules", "target", ".venv", "dist", "build",
    "__pycache__",
})

_NETWORK_SUBSTRINGS: tuple[str, ...] = (
    "socket", "http", "axum", "tokio::net", "tcp", "udp",
    "websocket", "urllib", "requests", "fetch(", "net/http",
)

_FILESYSTEM_SUBSTRINGS: tuple[str, ...] = (
    "open(", "read_bytes", "read_text", "std::fs", "os.open",
    "fopen(", "fs::read", "os.ReadFile",
)

_CLI_STDIN_SUBSTRINGS: tuple[str, ...] = (
    "sys.argv", "argparse", "typer", "clap", "std::env::args",
    "os.Args", "stdin",
)

_PARSER_DESER_SUBSTRINGS: tuple[str, ...] = (
    "json.loads", "yaml.", "serde_json", "toml", "xml",
    "pickle", "protobuf", "parse_", "decode_",
)

_FFI_UNSAFE_SUBSTRINGS: tuple[str, ...] = (
    "unsafe ", "ctypes", "cffi", 'extern "C"', "cgo",
)

_BOUNDARY_CHECKS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("network", _NETWORK_SUBSTRINGS),
    ("filesystem", _FILESYSTEM_SUBSTRINGS),
    ("cli_stdin", _CLI_STDIN_SUBSTRINGS),
    ("parser_deser", _PARSER_DESER_SUBSTRINGS),
    ("ffi_unsafe", _FFI_UNSAFE_SUBSTRINGS),
)


@dataclass(frozen=True)
class ModuleBlastEntry:
    """Blast-radius entry for a single module."""

    module_path: str
    language: str
    import_count: int
    imported_by_count: int
    boundary_tags: tuple[str, ...]
    blast_score: float

    def to_dict(self) -> dict[str, object]:
        return {
            "module_path": self.module_path,
            "language": self.language,
            "import_count": self.import_count,
            "imported_by_count": self.imported_by_count,
            "boundary_tags": list(self.boundary_tags),
            "blast_score": self.blast_score,
        }


@dataclass(frozen=True)
class BlastRadiusReport:
    """Aggregated blast-radius report."""

    files_scanned: int
    dependency_edges: int
    boundary_modules: int
    ranked_modules: tuple[ModuleBlastEntry, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "files_scanned": self.files_scanned,
            "dependency_edges": self.dependency_edges,
            "boundary_modules": self.boundary_modules,
            "ranked_modules": [e.to_dict() for e in self.ranked_modules],
        }


def _extract_stem_from_include(raw: str) -> str | None:
    """Return stripped stem from an include directive value."""
    raw = raw.strip()
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in ('"', "'"):
        return raw[1:-1]
    return raw


def _extract_imports(content: str) -> set[str]:
    """Extract imported module stems from source content line-by-line."""
    stems: set[str] = set()
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("import "):
            token = line[7:].strip().split(".")[0].split()[0]
            if token:
                stems.add(token)
        elif line.startswith("from ") and " import " in line:
            idx = line.index(" import ")
            token = line[5:idx].strip().split(".")[0]
            if token:
                stems.add(token)
        elif line.startswith("use "):
            rest = line[4:].strip()
            if rest.startswith("crate::"):
                rest = rest[7:]
            token = rest.split("::")[0].split()[0].rstrip(";")
            if token:
                stems.add(token)
        elif line.startswith("mod ") and line.endswith(";"):
            token = line[4:-1].strip()
            if token:
                stems.add(token)
        elif line.startswith("#include "):
            stem = _extract_stem_from_include(line[9:])
            if stem:
                stems.add(stem)
        elif line.startswith("import "):
            stem = _extract_stem_from_include(line[7:])
            if stem:
                stems.add(stem)
        elif line.startswith("from "):
            rest = line[5:].strip()
            if rest and rest[0] in ("'", '"'):
                end = rest.find(rest[0], 1)
                if end > 0:
                    stems.add(rest[1:end])
    return stems


def _detect_boundary_tags(content: str) -> tuple[str, ...]:
    """Detect untrusted I/O boundary tags via simple substring matching."""
    tags: list[str] = []
    for tag, substrings in _BOUNDARY_CHECKS:
        for sub in substrings:
            if sub in content:
                tags.append(tag)
                break
    return tuple(tags)


def _ext_to_language(ext: str) -> str:
    """Map file extension to language name."""
    _MAP: dict[str, str] = {
        ".py": "python", ".rs": "rust", ".c": "c", ".h": "c_header",
        ".cpp": "cpp", ".go": "go", ".js": "javascript",
        ".ts": "typescript", ".tsx": "typescript_tsx",
    }
    return _MAP.get(ext, "unknown")


def _compute_score(
    boundary_tags: tuple[str, ...],
    imported_by_count: int,
    import_count: int,
) -> float:
    """Compute blast score clamped to [0.0, 100.0]."""
    return min(
        100.0,
        round(
            len(boundary_tags) * 18.0
            + min(30.0, imported_by_count * 6.0)
            + min(10.0, import_count * 1.0),
            2,
        ),
    )


def score_sources_blast_radius(
    sources: dict[str, str],
    *,
    top_k: int = 25,
) -> BlastRadiusReport:
    """Score blast radius across a mapping of path -> source content."""
    file_imports: dict[str, set[str]] = {}
    boundary_data: dict[str, tuple[str, ...]] = {}
    total_edges = 0
    total_imports = 0

    for file_path, content in sources.items():
        ext = Path(file_path).suffix
        if ext not in _SUPPORTED_EXTS:
            continue
        imports = _extract_imports(content)
        file_imports[file_path] = imports
        boundary_data[file_path] = _detect_boundary_tags(content)
        total_edges += len(imports)
        total_imports += 1

    fan_in: dict[str, int] = defaultdict(int)
    for _file_path, imports in file_imports.items():
        for stem in imports:
            fan_in[stem] += 1

    stem_to_paths: dict[str, list[str]] = defaultdict(list)
    for fp in file_imports:
        stem_to_paths[Path(fp).stem].append(fp)

    entries: list[ModuleBlastEntry] = []
    for file_path, imports in file_imports.items():
        ext = Path(file_path).suffix
        lang = _ext_to_language(ext)
        stem = Path(file_path).stem
        b_tags = boundary_data[file_path]
        imported_by = fan_in.get(stem, 0)
        if not b_tags and imported_by == 0:
            continue
        score = _compute_score(b_tags, imported_by, len(imports))
        entries.append(ModuleBlastEntry(
            module_path=file_path,
            language=lang,
            import_count=len(imports),
            imported_by_count=imported_by,
            boundary_tags=b_tags,
            blast_score=score,
        ))

    entries.sort(key=lambda e: (-e.blast_score, e.module_path))

    cap = max(1, min(top_k, 500))
    ranked = tuple(entries[:cap])
    boundary_modules = sum(1 for e in entries if e.boundary_tags)

    return BlastRadiusReport(
        files_scanned=total_imports,
        dependency_edges=total_edges,
        boundary_modules=boundary_modules,
        ranked_modules=ranked,
    )


def score_repo_blast_radius(
    repo_dir: Path,
    *,
    max_files: int = 200,
    top_k: int = 25,
) -> BlastRadiusReport:
    """Walk a repository directory and score blast radius of source files."""
    sources: dict[str, str] = {}

    for dirpath, dirnames, filenames in sorted(repo_dir.walk()):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for fname in filenames:
            if len(sources) >= max_files:
                break
            fpath = dirpath / fname
            ext = fpath.suffix
            if ext not in _SUPPORTED_EXTS:
                continue
            try:
                raw_bytes = fpath.read_bytes()[:_MAX_FILE_BYTES]
                sources[str(fpath)] = raw_bytes.decode("utf-8", errors="replace")
            except OSError:
                continue
        if len(sources) >= max_files:
            break

    return score_sources_blast_radius(sources, top_k=top_k)