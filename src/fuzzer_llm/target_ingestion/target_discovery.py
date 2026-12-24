"""Stage 1a target discovery: locate Python callables/classes and gather metrics.

Walks a source repository, parses each module, and produces
:class:`TargetCandidate` records enriched with Radon complexity and
maintainability metrics plus optional test-probability and smell filters.

Filter helpers (``test_filter`` / ``smell_filter``) are imported lazily inside
:func:`discover_targets` because they may be created concurrently.
"""

from __future__ import annotations

import ast
import logging
import os
import re
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

from pydantic import BaseModel

logger = logging.getLogger(__name__)

# Directories never walked during discovery.
_ALWAYS_SKIP_DIRS = {".venv", "venv", ".git", "__pycache__", "build", "dist", "node_modules"}

# Test/doc directories only skipped when test filtering is active.
_TEST_SKIP_DIRS = {"tests", "test", "docs"}

# Methods skipped during extraction.
_SKIP_METHOD_NAMES = {"__repr__", "__str__"}


class TargetCandidate(BaseModel):
    """A single discovered fuzzing target with source and metric metadata."""

    target_id: str
    slug: str
    entity_type: Literal["function", "async_function", "method", "class"]
    name: str
    class_name: str | None = None
    file_path: str
    module_import: str
    source_root: str
    signature: str
    code: str
    context_code: str
    loc: int = 0
    lloc: int = 0
    sloc: int = 0
    cyclomatic_complexity: float = 0.0
    complexity_rank: str = "A"
    maintainability_index: float = 100.0
    test_probability: float = 0.0
    is_test_code: bool = False
    is_smelly: bool = False


_ALLOWED_GIT_SCHEMES = frozenset({"http", "https", "ssh", "git"})
_SAFE_REPO_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def resolve_source_repo(src_dir: Path | None = None, url: str | None = None) -> Path:
    """Resolve a local source dir or clone a remote repository.

    When ``url`` is given, the repo name is derived from the URL stem and the
    clone target is ``src_dir / repo_name`` (or ``./workspace_targets/<repo>``
    when ``src_dir`` is not provided). Existing non-empty clones are reused.
    """
    if url is not None:
        parsed = urlparse(url)
        if parsed.scheme not in _ALLOWED_GIT_SCHEMES:
            raise ValueError(
                f"Unsupported git URL scheme {parsed.scheme!r}; allowed: {sorted(_ALLOWED_GIT_SCHEMES)}"
            )
        if parsed.params or parsed.query or parsed.fragment:
            raise ValueError(f"Refusing git URL with params/query/fragment: {url!r}")
        raw_name = parsed.path.rstrip("/").split("/")[-1].removesuffix(".git")
        repo_name = Path(raw_name).name
        if not repo_name or repo_name in (".", "..") or not _SAFE_REPO_NAME_RE.match(repo_name):
            raise ValueError(f"Cannot derive safe repo name from url: {url!r}")

        base_dir = Path(src_dir).resolve() if src_dir is not None else (Path.cwd() / "workspace_targets").resolve()
        target_path = (base_dir / repo_name).resolve()
        if not target_path.is_relative_to(base_dir):
            raise ValueError(f"Refusing to clone outside {base_dir}: {url!r}")

        if not target_path.is_dir() or not any(target_path.iterdir()):
            target_path.parent.mkdir(parents=True, exist_ok=True)
            import git  # optional heavy dependency

            git.Repo.clone_from(url, str(target_path))
        return target_path

    if src_dir is not None:
        return Path(src_dir).resolve()

    raise ValueError("Either src_dir or url must be provided")


def infer_source_root_and_module(py_file: Path, repo_root: Path) -> tuple[str, str]:
    """Infer the import root and dotted module path for a Python file.

    Handles ``src/``-layout repos (import root is ``repo_root / "src"``) and
    flat-layout repos (import root is ``repo_root``). For ``__init__.py`` the
    parent package path is used, or the file stem when directly under the root.
    """
    py_file = Path(py_file)
    repo_root = Path(repo_root)
    src_root = repo_root / "src"
    if src_root.is_dir():
        try:
            rel = py_file.resolve().relative_to(src_root.resolve())
            source_root = src_root
        except ValueError:
            rel = py_file.resolve().relative_to(repo_root.resolve())
            source_root = repo_root
    else:
        rel = py_file.resolve().relative_to(repo_root.resolve())
        source_root = repo_root

    parts = list(rel.parts)
    if parts[-1] == "__init__.py":
        parts = parts[:-1]
        if not parts:
            module_import = py_file.stem
        else:
            module_import = ".".join(parts)
    else:
        parts[-1] = parts[-1][:-3]  # strip trailing ".py"
        module_import = ".".join(parts)
    return str(source_root.resolve()), module_import


def _referenced_names(node: ast.AST) -> set[str]:
    """Collect all ``ast.Name`` load references inside a subtree."""
    names: set[str] = set()
    for child in ast.walk(node):
        if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Load):
            names.add(child.id)
    return names


def build_context_code(
    tree: ast.Module,
    source_code: str,
    target_node: ast.AST,
    max_chars: int = 12000,
) -> str:
    """Build a bounded source context for a target node.

    Concatenates module-level imports, top-level assignments/classes that
    define referenced names, helper functions called from the target, and
    finally the target's own source segment, truncated to ``max_chars``.
    """
    target_seg = ast.get_source_segment(source_code, target_node) or ""
    referenced = _referenced_names(target_node)

    chunks: list[str] = []
    imports: list[str] = []
    helper_defs: dict[str, ast.AST] = {}
    top_level_defs: dict[str, ast.AST] = {}

    for stmt in tree.body:
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            seg = ast.get_source_segment(source_code, stmt)
            if seg:
                imports.append(seg)
            continue
        if isinstance(stmt, (ast.Assign, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if isinstance(stmt, ast.Assign):
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        top_level_defs[tgt.id] = stmt
            else:
                top_level_defs[stmt.name] = stmt
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    helper_defs[stmt.name] = stmt

    import_block = "\n".join(imports)
    if import_block:
        chunks.append(import_block)

    # Top-level assignments and classes that define referenced names.
    for name, stmt in top_level_defs.items():
        if name not in referenced or stmt is target_node:
            continue
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        seg = ast.get_source_segment(source_code, stmt) or ""
        if seg:
            chunks.append(seg)

    # Helper functions called or referenced inside the target.
    for name, stmt in helper_defs.items():
        if stmt is target_node or name not in (referenced | _called_names(target_node)):
            continue
        seg = ast.get_source_segment(source_code, stmt) or ""
        if seg:
            chunks.append(seg)

    if target_seg:
        chunks.append(target_seg)

    result = "\n\n".join(chunks)
    if len(result) > max_chars:
        result = result[: max_chars - 3] + "..."
    return result


def _called_names(node: ast.AST) -> set[str]:
    """Collect names that appear as the callee of a call inside a subtree."""
    calls: set[str] = set()
    for child in ast.walk(node):
        if isinstance(child, ast.Call) and isinstance(child.func, ast.Name):
            calls.add(child.func.id)
    return calls


def _segment_of(node: ast.AST, source_lines: list[str]) -> str:
    """Reconstruct a source segment from line numbers as a fallback."""
    start = node.lineno - 1
    end = getattr(node, "end_lineno", node.lineno)
    return "\n".join(source_lines[start:end])


def _node_source(node: ast.AST, source_code: str, source_lines: list[str]) -> str:
    seg = ast.get_source_segment(source_code, node)
    if seg:
        return seg
    return _segment_of(node, source_lines)


def _signature_of(node: ast.AST, source_code: str, source_lines: list[str]) -> str:
    """Extract the def/class signature line(s) with annotations."""
    seg = _node_source(node, source_code, source_lines)
    sig_lines: list[str] = []
    seen_header = False
    decorators = getattr(node, "decorator_list", ())
    if decorators:
        first_dec = min(d.lineno for d in decorators) - 1
        dec_prefix = "\n".join(line.strip() for line in source_lines[first_dec : node.lineno - 1])
        if dec_prefix:
            seg = f"{dec_prefix}\n{seg}"

    for line in seg.splitlines():
        stripped = line.strip()
        if stripped.startswith("@"):
            sig_lines.append(line)
        elif stripped.startswith(("def ", "async def ", "class ")):
            sig_lines.append(line)
            seen_header = True
            # Single-line header ending with ":" completes the signature;
            # stop so body lines (e.g. a leading ``if ...:``) are excluded.
            if line.rstrip().endswith(":"):
                break
        elif seen_header:
            # Multi-line signature continuation; it ends when a line
            # ends with ":" (e.g. ``):`` or ``) -> T:``).
            sig_lines.append(line)
            if line.rstrip().endswith(":"):
                break
    return "\n".join(sig_lines).strip()


def _radon_metrics(source_code: str) -> dict[str, Any]:
    """Compute Radon loc/cc/mi metrics, tolerating radon import failure."""
    metrics: dict[str, Any] = {
        "loc": 0,
        "lloc": 0,
        "sloc": 0,
        "cyclomatic_complexity": 0.0,
        "complexity_rank": "A",
        "maintainability_index": 100.0,
    }
    try:
        import radon.complexity as cc_mod
        import radon.metrics as metrics_mod
        import radon.raw as raw_mod
    except ImportError as exc:
        logger.debug(f"radon unavailable, using defaults: {exc}")
        return metrics

    try:
        raw = raw_mod.analyze(source_code)
        metrics["loc"] = raw.loc
        metrics["lloc"] = raw.lloc
        metrics["sloc"] = raw.sloc
    except Exception as exc:  # noqa: BLE001 - radon internals may raise
        logger.debug(f"raw analysis failed: {exc}")

    try:
        from radon.complexity import cc_rank  # type: ignore[attr-defined]

        have_cc_rank = True
    except ImportError:
        have_cc_rank = False

    try:
        cc_results = cc_mod.cc_visit(source_code)
        total_cc = 0.0
        worst_rank = "A"
        ranks = ["A", "B", "C", "D", "E", "F"]
        for block in cc_results:
            total_cc += block.complexity
            rank = getattr(block, "letter", "A")
            if have_cc_rank:
                try:
                    rank = cc_rank(block.complexity)
                except Exception as exc:  # noqa: BLE001 - radon internals may raise
                    logger.debug(f"cc_rank failed: {exc}")
            if ranks.index(rank) > ranks.index(worst_rank):
                worst_rank = rank
        if total_cc > 0:
            metrics["cyclomatic_complexity"] = round(total_cc / len(cc_results), 2)
        metrics["complexity_rank"] = worst_rank
    except Exception as exc:  # noqa: BLE001 - radon internals may raise
        logger.debug(f"complexity analysis failed: {exc}")

    try:
        mi = metrics_mod.mi_visit(source_code, multi=True)
        metrics["maintainability_index"] = round(float(mi), 2)
    except Exception as exc:  # noqa: BLE001 - radon internals may raise
        logger.debug(f"maintainability analysis failed: {exc}")

    return metrics


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")
    return slug or "target"


def _is_private(name: str) -> bool:
    return name.startswith("_") and not (name.startswith("__") and name.endswith("__"))


def discover_targets(
    src_dir: Path,
    *,
    max_targets: int | None = None,
    test_threshold: float = 1.1,
    smell_only: bool = False,
    smell_threshold: float = 65.0,
    include_private: bool = False,
    exclude_dirs: set[str] | None = None,
) -> tuple[list[TargetCandidate], list[dict[str, Any]]]:
    """Discover fuzzing targets under ``src_dir``.

    Returns a tuple of ``(eligible_candidates, filtered_records)``. Filtering
    helpers are imported lazily from sibling modules so concurrent workers can
    create them independently.
    """
    # Lazy imports: these sibling modules may be created concurrently.
    try:
        from fuzzer_llm.target_ingestion.test_filter import compute_test_probability
    except ImportError as exc:
        logger.debug(f"test_filter unavailable: {exc}")
        compute_test_probability = None  # type: ignore[assignment]

    try:
        from fuzzer_llm.target_ingestion.smell_filter import (
            compute_maintainability_index,
            is_smelly,
        )
    except ImportError as exc:
        logger.debug(f"smell_filter unavailable: {exc}")
        compute_maintainability_index = None  # type: ignore[assignment]
        is_smelly = None  # type: ignore[assignment]

    skip_dirs = set(_ALWAYS_SKIP_DIRS)
    if exclude_dirs:
        skip_dirs |= set(exclude_dirs)
    if test_threshold <= 1.0:
        skip_dirs |= _TEST_SKIP_DIRS

    src_dir = Path(src_dir)
    candidates: list[TargetCandidate] = []
    filtered_records: list[dict[str, Any]] = []
    slug_counts: dict[str, int] = {}
    seen_ids: set[str] = set()

    def unique_slug(base: str) -> str:
        count = slug_counts.get(base, 0) + 1
        slug_counts[base] = count
        return base if count == 1 else f"{base}_{count}"

    for root, dirnames, filenames in os.walk(src_dir):
        dirnames[:] = sorted(d for d in dirnames if d not in skip_dirs)
        for filename in sorted(filenames):
            if not filename.endswith(".py"):
                continue
            py_file = (Path(root) / filename).resolve()
            try:
                source_code = py_file.read_text(encoding="utf-8")
            except UnicodeDecodeError as exc:
                filtered_records.append(
                    {
                        "target_id": str(py_file),
                        "file_path": str(py_file),
                        "reason": f"unicode_decode_error: {exc}",
                        "stage": "1a",
                    }
                )
                continue
            except OSError as exc:
                filtered_records.append(
                    {
                        "target_id": str(py_file),
                        "file_path": str(py_file),
                        "reason": f"read_error: {exc}",
                        "stage": "1a",
                    }
                )
                continue

            try:
                tree = ast.parse(source_code, filename=str(py_file))
            except SyntaxError as exc:
                filtered_records.append(
                    {
                        "target_id": str(py_file),
                        "file_path": str(py_file),
                        "reason": f"syntax_error: {exc}",
                        "stage": "1a",
                    }
                )
                continue

            try:
                source_root, module_import = infer_source_root_and_module(py_file, src_dir)
            except ValueError as exc:
                filtered_records.append(
                    {
                        "target_id": str(py_file),
                        "file_path": str(py_file),
                        "reason": f"path_resolution_error: {exc}",
                        "stage": "1a",
                    }
                )
                continue

            source_lines = source_code.splitlines()
            module_metrics = _radon_metrics(source_code)

            # Collect (node, entity_type, class_name) tuples for this module.
            module_targets: list[tuple[ast.AST, str, str | None]] = []
            for stmt in tree.body:
                if isinstance(stmt, ast.FunctionDef):
                    module_targets.append((stmt, "function", None))
                elif isinstance(stmt, ast.AsyncFunctionDef):
                    module_targets.append((stmt, "async_function", None))
                elif isinstance(stmt, ast.ClassDef) and (not _is_private(stmt.name) or include_private):
                    for member in stmt.body:
                        if isinstance(member, ast.FunctionDef):
                            module_targets.append((member, "method", stmt.name))
                        elif isinstance(member, ast.AsyncFunctionDef):
                            module_targets.append((member, "async_function", stmt.name))

            for node, entity_type, class_name in module_targets:
                name = node.name
                if name in _SKIP_METHOD_NAMES:
                    continue
                if _is_private(name) and not include_private:
                    continue

                if class_name is not None:
                    target_id = f"{module_import}:{class_name}.{name}"
                else:
                    target_id = f"{module_import}:{name}"
                if target_id in seen_ids:
                    continue
                seen_ids.add(target_id)

                code = _node_source(node, source_code, source_lines)
                signature = _signature_of(node, source_code, source_lines)
                context_code = build_context_code(tree, source_code, node)

                test_probability = 0.0
                if compute_test_probability is not None:
                    test_probability = float(compute_test_probability(code, file_path=py_file))

                maintainability = module_metrics["maintainability_index"]
                if compute_maintainability_index is not None:
                    mi_val = compute_maintainability_index(code)
                    if mi_val is not None:
                        maintainability = float(mi_val)

                smelly = False
                if is_smelly is not None:
                    smelly = bool(is_smelly(code, threshold=smell_threshold))

                is_test_code = 0.0 <= test_threshold <= 1.0 and test_probability >= test_threshold
                if is_test_code:
                    filtered_records.append(
                        {
                            "target_id": target_id,
                            "file_path": str(py_file),
                            "reason": f"test_probability {test_probability:.3f} >= {test_threshold}",
                            "stage": "1a",
                        }
                    )
                    continue

                if smell_only and not smelly:
                    filtered_records.append(
                        {
                            "target_id": target_id,
                            "file_path": str(py_file),
                            "reason": "not_smelly",
                            "stage": "1a",
                        }
                    )
                    continue

                if entity_type == "method":
                    entity_type_out: str = "method"
                else:
                    entity_type_out = entity_type

                if class_name is not None:
                    slug_base = f"{_slugify(module_import)}_{_slugify(class_name)}_{_slugify(name)}"
                else:
                    slug_base = f"{_slugify(module_import)}_{_slugify(name)}"

                candidates.append(
                    TargetCandidate(
                        target_id=target_id,
                        slug=unique_slug(slug_base),
                        entity_type=entity_type_out,  # type: ignore[arg-type]
                        name=name,
                        class_name=class_name,
                        file_path=str(py_file),
                        module_import=module_import,
                        source_root=source_root,
                        signature=signature,
                        code=code,
                        context_code=context_code,
                        loc=module_metrics["loc"],
                        lloc=module_metrics["lloc"],
                        sloc=module_metrics["sloc"],
                        cyclomatic_complexity=module_metrics["cyclomatic_complexity"],
                        complexity_rank=module_metrics["complexity_rank"],
                        maintainability_index=maintainability,
                        test_probability=test_probability,
                        is_test_code=is_test_code,
                        is_smelly=smelly,
                    )
                )

    if max_targets is not None:
        candidates = candidates[:max_targets]

    return candidates, filtered_records
