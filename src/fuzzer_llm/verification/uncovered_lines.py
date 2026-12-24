"""Uncovered branch/line coverage analysis for evolutionary harness mutation.

Executes a Python fuzz harness over its existing seeds inside a zero-network
``bwrap`` sandbox while recording executed lines with the stdlib
``sys.settrace`` hook (no extra dependencies), then reports exactly which
source lines in the target ``/src`` tree remain uncovered.
"""

from __future__ import annotations

import ast
import json
import shutil
import string
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fuzzer_llm.verification.sandbox import (
    SandboxPolicy,
    build_bwrap_cmd,
    build_scrubbed_env,
)

_MAX_SNIPPETS_PER_FILE = 8
_SNIPPET_TEXT_LIMIT = 60

_SRC_MOUNT = "/src"
_WORK_MOUNT = "/work"
_RUNNER_NAME = "__coverage_runner__.py"
_MANIFEST_NAME = "__coverage_seeds__.txt"
_HITS_NAME = "__coverage_hits__.json"

# Runs inside the sandbox: imports the harness, replays each seed through
# TestOneInput, and records every executed line whose file lives under /src.
_RUNNER_TEMPLATE = string.Template(
    """\
import importlib
import json
import sys
import traceback

_HITS = set()


def _tracer(frame, event, arg):
    if event == "line":
        filename = frame.f_code.co_filename
        if filename.startswith("/src"):
            _HITS.add((filename, frame.f_lineno))
    return _tracer


def _dump():
    data = {}
    for filename, lineno in sorted(_HITS):
        data.setdefault(filename, []).append(lineno)
    with open($output_path, "w", encoding="utf-8") as handle:
        json.dump(data, handle)


def main():
    sys.path.insert(0, "/src")
    sys.path.insert(0, "/work")
    with open($manifest_path, encoding="utf-8") as handle:
        seeds = [line.strip() for line in handle if line.strip()]
    try:
        harness = importlib.import_module($module_name)
        test_one_input = getattr(harness, "TestOneInput")
    except Exception:
        traceback.print_exc()
        _dump()
        return
    for seed in seeds:
        try:
            with open(seed, "rb") as handle:
                data = handle.read()
            sys.settrace(_tracer)
            try:
                test_one_input(data)
            finally:
                sys.settrace(None)
        except Exception:
            traceback.print_exc()
        _dump()


main()
"""
)


@dataclass(frozen=True)
class FileCoverageGap:
    rel_path: str
    covered_lines: list[int] = field(default_factory=list)
    uncovered_lines: list[int] = field(default_factory=list)
    line_coverage_pct: float = 0.0
    uncovered_snippets: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class CoverageGapReport:
    bundle_dir: str
    sandbox_tier: str
    files: list[FileCoverageGap] = field(default_factory=list)
    overall_pct: float = 0.0
    error: str = ""


def compute_python_executable_lines(source_code: str) -> list[int]:
    """Return sorted executable statement line numbers via AST (no execution)."""
    try:
        tree = ast.parse(source_code)
    except (SyntaxError, ValueError):
        return []
    lines: set[int] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.stmt):
            continue
        end = node.end_lineno if node.end_lineno is not None else node.lineno
        lines.update(range(node.lineno, end + 1))
    return sorted(lines)


def collect_python_coverage_gaps(
    bundle_dir: Path,
    src_dir: Path,
    *,
    python_bin: str | None = None,
    max_seeds: int = 32,
    timeout_seconds: int = 10,
    policy: SandboxPolicy | None = None,
) -> CoverageGapReport:
    """Trace TestOneInput across seeds strictly inside bwrap using stdlib sys.settrace."""
    if shutil.which("bwrap") is None:
        return CoverageGapReport(
            bundle_dir=str(bundle_dir),
            sandbox_tier="bwrap",
            error="bwrap unavailable",
        )
    if not src_dir.is_dir():
        return CoverageGapReport(
            bundle_dir=str(bundle_dir),
            sandbox_tier="bwrap",
            error=f"src_dir not found: {src_dir}",
        )
    if not bundle_dir.is_dir():
        return CoverageGapReport(
            bundle_dir=str(bundle_dir),
            sandbox_tier="bwrap",
            error=f"bundle_dir not found: {bundle_dir}",
        )

    executable, source_lines = _collect_executable_sources(src_dir)
    if not executable:
        return CoverageGapReport(
            bundle_dir=str(bundle_dir),
            sandbox_tier="bwrap",
            error="no executable python lines found in src_dir",
        )

    harness = _find_harness(bundle_dir)
    if harness is None:
        return CoverageGapReport(
            bundle_dir=str(bundle_dir),
            sandbox_tier="bwrap",
            error="no harness defining TestOneInput found in bundle_dir",
        )
    harness_module, harness_rel = harness

    active_policy = policy or SandboxPolicy(timeout_seconds=float(timeout_seconds))
    interpreter = _resolve_python(python_bin)

    with tempfile.TemporaryDirectory(prefix="fuzzerllm-coverage-") as tmp:
        work_dir = Path(tmp) / "work"
        try:
            shutil.copytree(bundle_dir, work_dir)
        except OSError as exc:
            return CoverageGapReport(
                bundle_dir=str(bundle_dir),
                sandbox_tier="bwrap",
                error=f"failed to stage bundle: {exc}",
            )

        seed_rels = _collect_seed_paths(bundle_dir, harness_rel)
        limited = seed_rels[: max(0, max_seeds)]
        (work_dir / _MANIFEST_NAME).write_text(
            "".join(f"{_WORK_MOUNT}/{rel}\n" for rel in limited),
            encoding="utf-8",
        )
        (work_dir / _RUNNER_NAME).write_text(
            _RUNNER_TEMPLATE.substitute(
                output_path=json.dumps(f"{_WORK_MOUNT}/{_HITS_NAME}"),
                manifest_path=json.dumps(f"{_WORK_MOUNT}/{_MANIFEST_NAME}"),
                module_name=json.dumps(harness_module),
            ),
            encoding="utf-8",
        )

        env = build_scrubbed_env(
            extra={"PYTHONPATH": _SRC_MOUNT, "PYTHONDONTWRITEBYTECODE": "1"}
        )
        binds: list[tuple[Path, str]] = [(src_dir.resolve(), _SRC_MOUNT)]
        for extra_prefix in _python_ro_binds(interpreter):
            binds.append((extra_prefix, str(extra_prefix)))
        cmd = build_bwrap_cmd(
            [interpreter, "-s", f"{_WORK_MOUNT}/{_RUNNER_NAME}"],
            work_dir=work_dir,
            read_only_binds=binds,
            env=env,
            policy=active_policy,
        )
        try:
            subprocess.run(
                cmd,
                timeout=max(1.0, float(active_policy.timeout_seconds)),
                capture_output=True,
                text=True,
                check=False,
            )
        except subprocess.TimeoutExpired:
            pass  # partial per-seed hits were already flushed by the runner
        except OSError as exc:
            return CoverageGapReport(
                bundle_dir=str(bundle_dir),
                sandbox_tier="bwrap",
                error=f"failed to launch bwrap: {exc}",
            )

        try:
            raw_hits = json.loads((work_dir / _HITS_NAME).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return CoverageGapReport(
                bundle_dir=str(bundle_dir),
                sandbox_tier="bwrap",
                error=f"no coverage data produced: {exc}",
            )

    hits_by_rel = _map_hits_to_rel(raw_hits)
    files: list[FileCoverageGap] = []
    total_executable = 0
    total_covered = 0
    for rel, exec_lines in executable.items():
        hit_lines = hits_by_rel.get(rel, set())
        covered = [n for n in exec_lines if n in hit_lines]
        uncovered = [n for n in exec_lines if n not in hit_lines]
        total_executable += len(exec_lines)
        total_covered += len(covered)
        pct = (len(covered) / len(exec_lines)) * 100.0 if exec_lines else 100.0
        snippets = [
            snippet
            for snippet in (
                _format_snippet(source_lines[rel], lineno) for lineno in uncovered
            )
            if snippet is not None
        ][:_MAX_SNIPPETS_PER_FILE]
        files.append(
            FileCoverageGap(
                rel_path=rel,
                covered_lines=covered,
                uncovered_lines=uncovered,
                line_coverage_pct=pct,
                uncovered_snippets=snippets,
            )
        )

    files.sort(key=lambda gap: (-len(gap.uncovered_lines), gap.rel_path))
    overall = (total_covered / total_executable) * 100.0 if total_executable else 0.0
    return CoverageGapReport(
        bundle_dir=str(bundle_dir),
        sandbox_tier="bwrap",
        files=files,
        overall_pct=overall,
    )


def format_gap_prompt_block(
    report: CoverageGapReport, *, max_chars: int = 1200
) -> str:
    """Render concise uncovered-line guidance for LLM harness mutation."""
    if report.error:
        return _truncate(f"Coverage gap analysis unavailable: {report.error}", max_chars)
    lines = [
        f"Uncovered line coverage (bundle={report.bundle_dir}, "
        f"sandbox={report.sandbox_tier}, overall={report.overall_pct:.1f}%):"
    ]
    for gap in report.files:
        if not gap.uncovered_lines:
            continue
        ranges = _format_line_ranges(gap.uncovered_lines)
        lines.append(
            f"- {gap.rel_path}: {gap.line_coverage_pct:.0f}% covered; "
            f"uncovered lines {ranges}"
        )
        lines.extend(f"  {snippet}" for snippet in gap.uncovered_snippets)
    if len(lines) == 1:
        lines.append("All executable lines in /src are already covered.")
    return _truncate("\n".join(lines), max_chars)


def _collect_executable_sources(
    src_dir: Path,
) -> tuple[dict[str, list[int]], dict[str, list[str]]]:
    executable: dict[str, list[int]] = {}
    source_lines: dict[str, list[str]] = {}
    for path in sorted(src_dir.rglob("*.py")):
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lines = compute_python_executable_lines(text)
        if not lines:
            continue
        rel = path.relative_to(src_dir).as_posix()
        executable[rel] = lines
        source_lines[rel] = text.splitlines()
    return executable, source_lines


def _find_harness(bundle_dir: Path) -> tuple[str, str] | None:
    candidates: list[tuple[int, str, Path]] = []
    for path in sorted(bundle_dir.rglob("*.py")):
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if "TestOneInput" not in text:
            continue
        rel = path.relative_to(bundle_dir)
        candidates.append((len(rel.parts), rel.as_posix(), path))
    if not candidates:
        return None
    _, rel_posix, path = min(candidates, key=lambda item: (item[0], item[1]))
    module_path = path.relative_to(bundle_dir).with_suffix("")
    parts = [part for part in module_path.parts if part != "__init__"]
    if not parts:
        return None
    return ".".join(parts), rel_posix


def _collect_seed_paths(bundle_dir: Path, harness_rel: str) -> list[str]:
    seeds_dir = bundle_dir / "seeds"
    if seeds_dir.is_dir():
        seed_rels = [
            p.relative_to(bundle_dir).as_posix()
            for p in sorted(seeds_dir.rglob("*"))
            if p.is_file() and not any(part.startswith(".") for part in p.relative_to(bundle_dir).parts)
        ]
        if seed_rels:
            return seed_rels
    rels: list[str] = []
    for path in sorted(bundle_dir.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(bundle_dir)
        rel_posix = rel.as_posix()
        if rel_posix == harness_rel or rel.parts[0] in ("reports", "power_pack", "oss_fuzz"):
            continue
        if any(part.startswith(".") for part in rel.parts):
            continue
        rels.append(rel_posix)
    return rels


def _resolve_python(python_bin: str | None) -> str:
    if not python_bin:
        return sys.executable
    if "/" in python_bin:
        return python_bin
    return shutil.which(python_bin) or python_bin


def _python_ro_binds(python_bin: str) -> list[Path]:
    """Return non-system venv root and resolved Python prefix (for symlinked uv venvs)."""
    sys_dirs = (Path("/usr"), Path("/lib"), Path("/lib64"), Path("/bin"))
    binds: list[Path] = []
    seen: set[Path] = set()

    def _add(p: Path) -> None:
        if not p.is_dir() or p in seen:
            return
        if any(p == s or p.is_relative_to(s) for s in sys_dirs):
            return
        seen.add(p)
        binds.append(p)

    # Walk un-resolved path first so symlinked .venv binds at its own path.
    py_path = Path(python_bin)
    for parent in py_path.parents:
        if (parent / "pyvenv.cfg").is_file():
            _add(parent)
            break
    try:
        resolved = py_path.resolve()
        _add(resolved.parent.parent)
    except OSError:
        pass
    return binds


def _map_hits_to_rel(raw_hits: Any) -> dict[str, set[int]]:
    hits_by_rel: dict[str, set[int]] = {}
    if not isinstance(raw_hits, dict):
        return hits_by_rel
    for sandbox_path, line_numbers in raw_hits.items():
        if not isinstance(sandbox_path, str) or not isinstance(line_numbers, list):
            continue
        try:
            rel = Path(sandbox_path).relative_to(_SRC_MOUNT).as_posix()
        except ValueError:
            continue
        hits_by_rel.setdefault(rel, set()).update(
            n for n in line_numbers if isinstance(n, int)
        )
    return hits_by_rel


def _format_snippet(source_lines: list[str], lineno: int) -> str | None:
    if not 1 <= lineno <= len(source_lines):
        return None
    text = source_lines[lineno - 1].strip()
    if not text:
        return None
    clipped = text[:_SNIPPET_TEXT_LIMIT]
    if len(text) > _SNIPPET_TEXT_LIMIT:
        clipped += "..."
    return f"L{lineno}: {clipped}"


def _format_line_ranges(lines: list[int]) -> str:
    if not lines:
        return ""
    parts: list[str] = []
    start = prev = lines[0]
    for lineno in lines[1:]:
        if lineno == prev + 1:
            prev = lineno
            continue
        parts.append(str(start) if start == prev else f"{start}-{prev}")
        start = prev = lineno
    parts.append(str(start) if start == prev else f"{start}-{prev}")
    return ",".join(parts)


def _truncate(text: str, max_chars: int) -> str:
    if max_chars <= 0:
        return ""
    if len(text) <= max_chars:
        return text
    if max_chars <= 3:
        return text[:max_chars]
    return text[: max_chars - 3] + "..."
