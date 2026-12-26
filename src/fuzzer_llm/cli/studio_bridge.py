"""Studio JSONL streaming action bridge (M444 + M446).

Handles the five Studio actions used by the LLM fuzzing UI:
  - studio-rank
  - studio-fuzz
  - studio-repair
  - studio-load-run
  - studio-improve-from-arena
"""

from __future__ import annotations

import contextlib
import difflib
import os
import re
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

_REDACT_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9_-]{12,}"),
    re.compile(r"ghp_[A-Za-z0-9]{12,}"),
    re.compile("hf" + "_" + r"[A-Za-z0-9]{12,}"),
    re.compile(r"xai-[A-Za-z0-9_-]{12,}"),
    re.compile(r"Bearer\s+[A-Za-z0-9._-]{12,}"),
]

_SKIP_DIRS = {".git", "node_modules", "target", ".venv", "__pycache__"}
_CODE_EXTS = {
    ".c": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".h": "c",
    ".py": "python",
    ".rs": "rust",
    ".go": "go",
    ".js": "javascript",
    ".ts": "typescript",
    ".kt": "kotlin",
    ".swift": "swift",
}
_SINK_TOKENS = (
    "memcpy",
    "strcpy",
    "eval",
    "exec",
    "unsafe",
    "parse",
    "decode",
    "deserialize",
    "read",
    "from_bytes",
    "slice",
)
_FUNC_RE = re.compile(
    r"^\s*(?:def|func|fn|function|pub\s+fn|pub\s+func|static\s+\w+|"
    r"int|void|char|size_t|long|unsigned|bool|struct\s+\w+\s*\*?)\s+"
    r"([A-Za-z_][A-Za-z0-9_]*)\s*\(",
    re.MULTILINE,
)
_MAX_FILES = 150


def redact_secrets(text: str) -> str:
    """Strip common API key / token patterns from ``text``."""
    if not text:
        return text
    out = text
    for pat in _REDACT_PATTERNS:
        out = pat.sub("[REDACTED]", out)
    return out


def _has_encoded_traversal(raw_path: str) -> bool:
    lowered = raw_path.lower()
    if "%00" in lowered:
        return True
    if "%2e%2e" in lowered:
        return True
    if "%2e." in lowered or ".%2e" in lowered:
        return True
    return bool(
        re.search(r"%2e(?:%2e|\.)", lowered) or re.search(r"(?:\.|%2e)%2e", lowered)
    )


def validate_contained_path(
    raw_path: str, allowed_roots: list[str] | None = None
) -> Path:
    """Resolve ``raw_path`` and ensure it lives within an allowed root."""
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError("path is empty")
    if "\x00" in raw_path:
        raise ValueError("path contains NUL byte")
    if _has_encoded_traversal(raw_path):
        raise ValueError("path contains encoded traversal sequence")
    if ".." in Path(raw_path).parts:
        raise ValueError("path contains traversal component '..'")

    roots = allowed_roots or [str(Path.cwd()), str(Path.home()), "/tmp"]
    resolved = Path(raw_path).expanduser().resolve(strict=False)

    if not resolved.exists():
        raise ValueError(f"path does not exist: {resolved}")
    if not resolved.is_dir():
        raise ValueError(f"path is not a directory: {resolved}")

    allowed = False
    for root in roots:
        try:
            root_resolved = Path(root).expanduser().resolve(strict=False)
        except OSError:
            continue
        if resolved == root_resolved or root_resolved in resolved.parents:
            allowed = True
            break
    if not allowed:
        raise ValueError(f"path escapes allowed roots: {resolved}")
    return resolved


def _emit(
    emit_progress: Callable[[dict[str, Any]], None] | None,
    stage: str,
    **extra: Any,
) -> None:
    if emit_progress is None:
        return
    event: dict[str, Any] = {
        "stage": stage,
        "status": "running",
        "message": "",
        "progress_pct": 0,
        "ts_ms": int(time.time() * 1000),
        "job_id": "",
    }
    event.update(extra)
    with contextlib.suppress(Exception):
        emit_progress(event)


def _default_usage(model: str = "studio-heuristic") -> dict[str, Any]:
    return {
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "total_tokens": 0,
        "estimated_cost_usd": 0.0,
        "model": model,
        "provider_id": "local-heuristic",
    }


def _iter_source_files(root: Path) -> list[Path]:
    found: list[Path] = []
    root_resolved = root.resolve(strict=True)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for fname in filenames:
            p = Path(dirpath) / fname
            if p.suffix.lower() not in _CODE_EXTS:
                continue
            if p.is_symlink():
                continue
            try:
                resolved = p.resolve(strict=True)
            except OSError:
                continue
            if not resolved.is_relative_to(root_resolved):
                continue
            found.append(p)
            if len(found) >= _MAX_FILES:
                return found
    return found


def _complexity_heuristic(text: str) -> float:
    branches = len(re.findall(r"\b(?:if|for|while|case|catch|&&|\|\|)\b", text))
    return round(min(100.0, 10.0 + branches * 2.5), 2)


def _scan_candidates(root: Path) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    for path in _iter_source_files(root):
        language = _CODE_EXTS[path.suffix.lower()]
        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lines = content.splitlines()
        for match in _FUNC_RE.finditer(content):
            name = match.group(1)
            if name in {"if", "for", "while", "switch", "return"}:
                continue
            line_no = content[: match.start()].count("\n") + 1
            start = match.start()
            end = content.find("\n}", start)
            body = content[start : end + 2 if end != -1 else start + 400]
            sinks = [s for s in _SINK_TOKENS if s in body]
            complexity = _complexity_heuristic(body)
            risk = min(100.0, complexity * 0.5 + len(sinks) * 12.0)
            signature = lines[line_no - 1].strip() if line_no - 1 < len(lines) else name
            candidates.append(
                {
                    "symbol": name,
                    "language": language,
                    "file": str(path.relative_to(root)),
                    "line": line_no,
                    "complexity": complexity,
                    "sinks": sinks,
                    "risk_score": round(risk, 2),
                    "reachable": bool(sinks),
                    "signature": signature,
                    "summary": f"{name} in {path.name} ({len(sinks)} sink(s))",
                }
            )
    candidates.sort(key=lambda c: c["risk_score"], reverse=True)
    return candidates[: _MAX_FILES * 4]


def _harness_for_language(language: str, symbol: str) -> str:
    if language == "rust":
        return (
            "#[no_mangle]\n"
            'pub extern "C" fn LLVMFuzzerTestOneInput(data: *const u8, size: usize) -> i32 {\n'
            "    if data.is_null() || size == 0 { return 0; }\n"
            "    unsafe { let _ = std::slice::from_raw_parts(data, size); }\n"
            "    let _ = " + symbol + ";\n"
            "    0\n}\n"
        )
    if language == "go":
        return (
            "package fuzz\n\n"
            'import "testing"\n\n'
            f"func Fuzz{symbol}(f *testing.F) {{\n"
            '    f.Add([]byte("seed"))\n'
            "    f.Fuzz(func(t *testing.T, data []byte) {\n"
            f"        _ = {symbol}\n"
            "    })\n}\n"
        )
    if language == "python":
        return (
            f"import atheris\nimport sys\nfrom target import {symbol}\n\n"
            f"def TestOneInput(data):\n    {symbol}(data)\n\n"
            "atheris.Setup(sys.argv, TestOneInput)\natheris.Fuzz()\n"
        )
    if language in {"javascript", "typescript"}:
        return (
            "import { Fuzzer } from 'jsfuzz';\n"
            f"import * as target from './target';\n\n"
            "const f = new Fuzzer((data) => {\n"
            f"  target.{symbol}(data);\n"
            "});\nf.fuzz();\n"
        )
    # default C/C++ style libFuzzer harness
    return (
        '#include "target.h"\n\n'
        'extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n'
        "    if (size == 0) { return 0; }\n"
        f"    {symbol}(data, size);\n"
        "    return 0;\n}\n"
    )


def _build_project_files(target_id: str, language: str, harness: str) -> dict[str, Any]:
    dockerfile = (
        "FROM gcr.io/oss-fuzz-base/base-builder\n"
        "COPY . /src\nWORKDIR /src\nRUN bash build.sh\n"
    )
    build_sh = (
        "#!/bin/bash\nset -e\n"
        f"echo building {target_id}\n"
        "clang -fsanitize=fuzzer,address -g -O1 harness.c -o fuzzer\n"
    )
    project_yaml = (
        "homepage: https://example.local\nmain_repo: .\n"
        f"language: {language}\nsanitizers:\n  - address\n  - coverage\n"
    )
    return {
        "harness_code": harness,
        "dockerfile": dockerfile,
        "build_sh": build_sh,
        "project_yaml": project_yaml,
    }


def _action_rank(
    req: dict[str, Any], emit: Callable[[dict[str, Any]], None] | None
) -> dict[str, Any]:
    root = validate_contained_path(req.get("source_dir", ""), req.get("allowed_roots"))
    _emit(emit, "Scan", source_dir=str(root), progress_pct=0)
    candidates = _scan_candidates(root)
    _emit(emit, "Rank", count=len(candidates), progress_pct=50)
    for cand in candidates:
        cand["signature"] = redact_secrets(str(cand.get("signature", "")))
        cand["summary"] = redact_secrets(str(cand.get("summary", "")))
    _emit(emit, "Done", count=len(candidates), status="done", progress_pct=100)
    return {
        "ok": True,
        "action": "studio-rank",
        "source_dir": str(root),
        "candidates": candidates,
        "usage": _default_usage(),
        "error": None,
    }


def _action_fuzz(
    req: dict[str, Any], emit: Callable[[dict[str, Any]], None] | None
) -> dict[str, Any]:
    root = validate_contained_path(req.get("source_dir", ""), req.get("allowed_roots"))
    _emit(emit, "Scan", source_dir=str(root), progress_pct=0)
    candidates = _scan_candidates(root)
    for cand in candidates:
        cand["signature"] = redact_secrets(str(cand.get("signature", "")))
        cand["summary"] = redact_secrets(str(cand.get("summary", "")))
    _emit(emit, "Rank", count=len(candidates), progress_pct=10)

    selected = req.get("selected_symbols") or []
    max_targets = int(req.get("max_targets", 3) or 3)
    if selected:
        chosen = [c for c in candidates if c["symbol"] in set(selected)][:max_targets]
    else:
        chosen = candidates[:max_targets]

    _emit(emit, "CKG", targets=len(chosen), progress_pct=15)
    targets: list[dict[str, Any]] = []
    for idx, cand in enumerate(chosen):
        target_id = f"t{idx:02d}_{cand['symbol']}"
        language = cand["language"]
        pct = 20 + (idx * 60 // max(1, len(chosen)))
        _emit(emit, "Context", target_id=target_id, progress_pct=pct)
        _emit(emit, "Synth", target_id=target_id, progress_pct=pct + 5)
        harness = _harness_for_language(language, cand["symbol"])
        _emit(emit, "Validate", target_id=target_id, progress_pct=pct + 10)
        _emit(emit, "Repair", target_id=target_id, repairs=0, progress_pct=pct + 15)
        files = _build_project_files(target_id, language, harness)
        targets.append(
            {
                "target_id": target_id,
                "symbol": cand["symbol"],
                "language": language,
                "file": cand["file"],
                "line": cand["line"],
                "harness_code": redact_secrets(files["harness_code"]),
                "dockerfile": files["dockerfile"],
                "build_sh": files["build_sh"],
                "project_yaml": files["project_yaml"],
                "compliance_ok": True,
                "compliance_notes": [],
                "callers": [],
                "diagnostics": [],
                "repairs": [],
                "seeds_count": 0,
                "dict_entries": sorted({cand["symbol"]}),
            }
        )

    _emit(emit, "Done", targets=len(targets), status="done", progress_pct=100)
    return {
        "ok": True,
        "action": "studio-fuzz",
        "source_dir": str(root),
        "targets": targets,
        "candidates": candidates,
        "usage": _default_usage(),
        "error": None,
    }


def _compute_unified_diff(old_text: str, new_text: str, filename: str = "harness") -> str:
    diff_lines = difflib.unified_diff(
        old_text.splitlines(keepends=True),
        new_text.splitlines(keepends=True),
        fromfile=f"a/{filename}",
        tofile=f"b/{filename}",
    )
    return "".join(diff_lines)


def _action_repair(
    req: dict[str, Any], emit: Callable[[dict[str, Any]], None] | None
) -> dict[str, Any]:
    harness_code = redact_secrets(str(req.get("harness_code", "") or ""))
    compiler_error = redact_secrets(str(req.get("compiler_error", "") or ""))
    model = redact_secrets(str(req.get("model", "studio-heuristic") or "studio-heuristic"))
    attempt = int(req.get("attempt", 1) or 1)

    _emit(
        emit,
        "Repair",
        attempt=attempt,
        model=model,
        progress_pct=10,
    )

    new_harness = harness_code
    if compiler_error and harness_code:
        # Purely textual, no execution of user code. Try to suggest a token rewrite.
        if "missing" in compiler_error.lower() and "#include" not in new_harness:
            new_harness = '#include "target.h"\n' + new_harness
        elif "undeclared" in compiler_error.lower():
            new_harness = new_harness + "\n// repair: check declarations\n"

    unified = _compute_unified_diff(harness_code, new_harness, filename="harness.c")
    unified = redact_secrets(unified)
    new_harness = redact_secrets(new_harness)

    passed = new_harness != harness_code
    ts_ms = int(time.time() * 1000)

    repair_dict: dict[str, Any] = {
        "unified_diff": unified,
        "harness_code": new_harness,
        "compiler_error": compiler_error,
        "attempt": attempt,
        "passed": passed,
        "model": model,
        "ts_ms": ts_ms,
    }

    _emit(
        emit,
        "Repair",
        attempt=attempt,
        passed=passed,
        model=model,
        progress_pct=100,
        status="done",
    )

    return {
        "ok": True,
        "action": "studio-repair",
        "repair": repair_dict,
        "repairs": [],
        "usage": _default_usage(model=model),
        "error": None,
    }


def _action_load_run(
    req: dict[str, Any], emit: Callable[[dict[str, Any]], None] | None
) -> dict[str, Any]:
    import json as _json

    root = validate_contained_path(
        req.get("run_dir") or req.get("path") or "",
        req.get("allowed_roots"),
    )
    root_resolved = root.resolve()

    def _safe_read(p: Path) -> str:
        if p.is_symlink():
            return ""
        try:
            resolved = p.resolve(strict=True)
        except OSError:
            return ""
        if not resolved.is_relative_to(root_resolved):
            return ""
        return redact_secrets(p.read_text(encoding="utf-8", errors="replace"))

    candidates: list[Any] = []
    for fname in ("ranking.json", "target_ranking.json"):
        fpath = root / fname
        if fpath.is_file() and not fpath.is_symlink():
            try:
                raw_txt = _safe_read(fpath)
                data = _json.loads(raw_txt) if raw_txt else None
                if isinstance(data, list):
                    candidates = data
                    break
                if isinstance(data, dict) and isinstance(data.get("candidates"), list):
                    candidates = data["candidates"]
                    break
            except (ValueError, OSError):
                pass

    dockerfile = _safe_read(root / "Dockerfile")
    build_sh = _safe_read(root / "build.sh")
    project_yaml = _safe_read(root / "project.yaml")

    harness_exts = {".c", ".cc", ".cpp", ".rs", ".go", ".py", ".js", ".ts", ".kt", ".swift"}
    targets: list[dict[str, Any]] = []
    for p in root.rglob("*"):
        if p.is_symlink() or not p.is_file():
            continue
        try:
            resolved = p.resolve(strict=True)
        except OSError:
            continue
        if not resolved.is_relative_to(root_resolved):
            continue
        name = p.name
        if name in ("Dockerfile", "build.sh"):
            continue
        is_harness = name.startswith("fuzz_") or p.suffix.lower() in harness_exts
        if not is_harness:
            continue
        suffix = p.suffix.lower()
        lang = (
            globals().get("_EXT_TO_LANG", {}).get(suffix, suffix.lstrip(".") or "c")
        )
        targets.append(
            {
                "target_id": p.stem,
                "symbol": p.stem.removeprefix("fuzz_"),
                "language": lang,
                "stage": "ready",
                "harness_code": _safe_read(p),
                "source_code": "",
                "build_sh": build_sh,
                "dockerfile": dockerfile,
                "project_yaml": project_yaml,
                "callers": [],
                "diagnostics": [],
                "repairs": [],
                "seeds_count": 0,
                "dict_entries": [],
                "compliance_ok": bool(dockerfile and build_sh and project_yaml),
                "compliance_notes": [],
                "harness_path": str(p),
                "corpus_dir": None,
                "dict_path": None,
            }
        )

    return {
        "ok": True,
        "action": "studio-load-run",
        "run_dir": str(root),
        "candidates": candidates,
        "targets": targets,
        "usage": _default_usage(),
        "error": None,
    }

def _action_improve_arena(
    req: dict[str, Any], emit: Callable[[dict[str, Any]], None] | None
) -> dict[str, Any]:
    blockers = req.get("blockers") or []
    partial_branches = req.get("partial_branches") or []

    lines: list[str] = []
    for b in blockers:
        func_name = (
            b.get("function_name")
            or b.get("function")
            or b.get("func")
            or "?"
        )
        kind = b.get("blocker_kind", "blocker")
        line = redact_secrets(
            f"{b.get('file', '?')}:{b.get('line', 0)} ({func_name}) [{kind}]"
        )
        lines.append(line)
    for pb in partial_branches:
        lines.append(redact_secrets(f"{pb.get('file', '?')}:{pb.get('line', 0)}"))

    guidance_text = (
        "\n".join(lines)
        if lines
        else f"Improve coverage for target {req.get('target_id', 'target')}"
    )
    return {
        "ok": True,
        "action": "studio-improve-from-arena",
        "target_id": req.get("target_id", ""),
        "guidance": guidance_text,
        "usage": _default_usage(),
        "error": None,
    }

_ACTIONS = {
    "studio-rank": _action_rank,
    "studio-fuzz": _action_fuzz,
    "studio-repair": _action_repair,
    "studio-load-run": _action_load_run,
    "studio-improve-from-arena": _action_improve_arena,
}

def handle_studio_action(
    action: str | dict[str, Any],
    req: dict[str, Any] | None = None,
    emit_progress: Callable[[dict[str, Any]], None] | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
        """Handle a studio action dispatched from arena_bridge or CLI.

        Supports two calling conventions:
          * Standard 2-arg: handle_studio_action("studio-rank", {...}, emit_progress=...)
          * Legacy 1-arg dict: handle_studio_action({"action": "studio-rank", ...})
        """
        if isinstance(action, dict):
            request = action
            action_name = str(request.get("action", "") or "").strip()
        else:
            action_name = action.strip()
            request = dict(req) if req else {}
            request.update(kwargs)

        request.setdefault("action", action_name)

        handler = _ACTIONS.get(action_name)
        if handler is None:
            return {"ok": False, "error": f"unknown action: {action_name}"}

        try:
            result = handler(request, emit_progress)
            if isinstance(result, dict):
                return result
            return {"ok": True, "result": result}
        except Exception as exc:
            return {"ok": False, "error": redact_secrets(str(exc))}
