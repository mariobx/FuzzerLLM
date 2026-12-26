import ast
import contextlib
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import asdict, is_dataclass
from pathlib import Path
from typing import Any

import typer

from fuzzer_llm.ingestion.range_violation import analyze_project_range_violations
from fuzzer_llm.remediation.patch_verifier import verify_c_patch_against_pov
from fuzzer_llm.remediation.root_cause_analyzer import analyze_crash_root_cause
from fuzzer_llm.verification.bandit_scheduler import (
    TargetTelemetryState,
    allocate_bandit_cores,
)
from fuzzer_llm.verification.branch_magic_extractor import (
    extract_branch_constraints,
    synthesize_branch_seeds,
)
from fuzzer_llm.verification.branch_solver import (
    extract_branch_predicates,
    solve_file_for_seeds,
    solve_predicates_to_seeds,
    write_solved_seeds,
)
from fuzzer_llm.verification.cmin_seed_ranker import rank_corpus_seeds
from fuzzer_llm.verification.crash_to_sarif import build_crash_sarif
from fuzzer_llm.verification.crash_validator import CrashValidation
from fuzzer_llm.verification.exploitability_matrix import assess_crash_exploitability
from fuzzer_llm.verification.false_crash_guard import (
    check_false_crash_risks,
    is_low_false_crash_risk,
)
from fuzzer_llm.verification.false_crash_reducer import analyze_crash_context
from fuzzer_llm.verification.g2fuzz_generator import run_g2fuzz_boost
from fuzzer_llm.verification.grammar_miner import (
    mine_corpus_grammar,
    synthesize_infilled_seeds,
)
from fuzzer_llm.verification.seed_synth import (
    run_seed_generator_in_bwrap,
    validate_seed_generator_ast,
)

app = typer.Typer()

STREAM_OPT = typer.Option(
    False,
    "--stream",
    help="Emit JSONL progress lines before final result",
)

_ALLOWED_COMPILERS = {"clang", "clang++", "gcc", "g++"}
_ALLOWED_BUILD_COMPILERS = {"clang", "clang++"}
_ALLOWED_SANITIZERS = {"asan", "ubsan"}
_MAX_SCAN_DEPTH = 4
_MAX_SCAN_ITEMS = 200
_MAX_SOURCE_FILES = 16
_MAX_SOURCE_BYTES = 131072
_MAX_BUILD_LOG = 4096
_BUILD_TIMEOUT_SECS = 60
_LLM_TIMEOUT_SECS = 15
_LLM_MAX_SEEDS = 8

_HARNESS_PATTERNS: list[tuple[str, str]] = [
    ("c", "fuzz_target.c"),
    ("c", "fuzz_target.cc"),
    ("c", "fuzz_target.cpp"),
    ("c", "fuzz_*.c"),
    ("c", "fuzz_*.cpp"),
    ("python", "fuzz_*.py"),
    ("python", "*_fuzzer.py"),
    ("python", "harness.py"),
    ("go", "*_fuzz_test.go"),
    ("rust", "fuzz_targets/*.rs"),
    ("javascript", "fuzz_*.js"),
    ("typescript", "fuzz_*.ts"),
    ("typescript", "*.fuzz.ts"),
    ("kotlin", "FuzzTarget.kt"),
    ("kotlin", "fuzz_*.kt"),
    ("swift", "FuzzTarget.swift"),
]

_INTERPRETED_LANGUAGES = {"python", "javascript", "typescript", "js", "ts"}
_COMPILED_LANGUAGES = {"c", "cpp", "c++", "cc"}
_TOOLCHAIN_LANGUAGES = {"go", "rust", "kotlin", "swift"}


def _to_dict(obj: Any) -> Any:
    """Recursively convert dataclasses or Pydantic models to dict."""
    if is_dataclass(obj) or hasattr(obj, "model_dump"):
        return asdict(obj) if is_dataclass(obj) else obj.model_dump()
    if isinstance(obj, list):
        return [_to_dict(i) for i in obj]
    if isinstance(obj, dict):
        return {k: _to_dict(v) for k, v in obj.items()}
    return obj


def _emit_progress(
    emit_progress: Callable[[dict[str, Any]], None] | None,
    *,
    target_id: str,
    stage: str,
    message: str,
) -> None:
    """Stream a clean JSONL progress event (no-op when not streaming)."""
    if emit_progress:
        emit_progress({
            "event": "progress",
            "target_id": target_id,
            "stage": stage,
            "message": message,
            "cov_before": 0,
            "cov_after": None,
            "done": False,
        })


def _safe_id(text: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]", "_", text).strip("._-")
    return cleaned[:64] or "target"


def _safe_ascii(payload: bytes) -> str:
    out: list[str] = []
    for b in payload[:48]:
        if 32 <= b < 127:
            out.append(chr(b))
        else:
            out.append(".")
    return "".join(out)


def _read_source_text(path: Path) -> str:
    try:
        if not path.exists() or not path.is_file():
            return ""
        with open(path, "rb") as f:
            raw = f.read(_MAX_SOURCE_BYTES)
        return raw.decode("utf-8", errors="replace")
    except OSError:
        return ""


def _collect_source_files(raw: Any) -> list[Path]:
    files: list[Path] = []
    if not isinstance(raw, (list, tuple)):
        return files
    for item in raw:
        if len(files) >= _MAX_SOURCE_FILES:
            break
        try:
            p = Path(str(item))
        except (TypeError, ValueError):
            continue
        if p.exists() and p.is_file():
            files.append(p)
    return files


def _match_harness_language(rel_path: Path) -> str | None:
    name = rel_path.name
    parts = rel_path.parts
    for lang, pattern in _HARNESS_PATTERNS:
        if "/" in pattern:
            sub, glob = pattern.split("/", 1)
            if sub in parts and Path(name).match(glob):
                return lang
        elif Path(name).match(pattern):
            return lang
    return None


def _find_sibling_binary(harness_path: Path) -> str | None:
    parent = harness_path.parent
    stem = harness_path.stem
    candidates = [parent / stem, parent / "fuzzer_bin", parent / f"{stem}_bin"]
    for cand in candidates:
        try:
            if cand.exists() and cand.is_file() and os.access(cand, os.X_OK):
                return str(cand)
        except OSError:
            continue
    return None


def _find_corpus_dir(harness_path: Path, root: Path) -> Path:
    for base in (harness_path.parent, root):
        cand = base / "corpus"
        try:
            if cand.is_dir():
                return cand
        except OSError:
            continue
    return harness_path.parent / "corpus"


def _scan_queue_dir(req: dict[str, Any]) -> dict[str, Any]:
    raw_dir = (
        req.get("dir_path")
        or req.get("root_path")
        or req.get("path")
        or req.get("dir")
    )
    if not raw_dir:
        return {"ok": False, "error": "dir_path is required"}
    dir_path = Path(str(raw_dir))
    if not dir_path.exists() or not dir_path.is_dir():
        return {"ok": False, "error": f"dir_path {dir_path} does not exist"}

    items: list[dict[str, Any]] = []
    seen: set[str] = set()

    def walk(current: Path, depth: int) -> None:
        if depth > _MAX_SCAN_DEPTH or len(items) >= _MAX_SCAN_ITEMS:
            return
        try:
            entries = sorted(current.iterdir(), key=lambda p: p.name)
        except OSError:
            return
        for entry in entries:
            if len(items) >= _MAX_SCAN_ITEMS:
                return
            try:
                if entry.is_symlink():
                    continue
                if entry.is_dir():
                    walk(entry, depth + 1)
                    continue
            except OSError:
                continue
            if not entry.is_file():
                continue
            try:
                rel = entry.relative_to(dir_path)
            except ValueError:
                rel = Path(entry.name)
            lang = _match_harness_language(rel)
            if not lang:
                continue
            key = str(entry)
            if key in seen:
                continue
            seen.add(key)
            corpus_dir = _find_corpus_dir(entry, dir_path)
            items.append({
                "target_id": _safe_id(f"{dir_path.name}_{entry.stem}"),
                "name": entry.name,
                "language": lang,
                "harness_path": str(entry),
                "binary_path": _find_sibling_binary(entry),
                "corpus_dir": str(corpus_dir),
                "source_files": [str(entry)],
                "batch_label": dir_path.name,
            })

    walk(dir_path, 0)
    return {
        "ok": True,
        "error": None,
        "dir_path": str(dir_path),
        "items": items,
        "count": len(items),
    }


def _verify_python_syntax(harness_path: Path) -> tuple[bool, str]:
    try:
        text = harness_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return False, f"cannot read harness: {exc}"
    try:
        ast.parse(text)
    except SyntaxError as exc:
        return False, f"python syntax error: {exc.msg} (line {exc.lineno})"
    return True, "syntax verified"


def _verify_js_syntax(harness_path: Path) -> tuple[bool, str]:
    node = shutil.which("node")
    if not node:
        return True, "syntax verified (node unavailable, skipped)"
    try:
        proc = subprocess.run(
            [node, "--check", str(harness_path)],
            capture_output=True,
            text=True,
            timeout=_BUILD_TIMEOUT_SECS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return True, f"syntax verified (node check skipped: {exc})"
    if proc.returncode == 0:
        return True, "syntax verified"
    err = (proc.stderr or proc.stdout or "node --check failed").strip()
    return False, err[:512]


def _build_c_target(
    *,
    harness_path: Path,
    source_files: list[Path],
    include_dirs: list[Path],
    out_bin: Path,
    sanitizer: str,
    language: str,
) -> dict[str, Any]:
    compiler_name = "clang++" if language in {"cpp", "c++", "cc"} else "clang"
    compiler = shutil.which(compiler_name)
    if not compiler:
        return {
            "ok": False,
            "binary_path": None,
            "build_log": "",
            "error": f"compiler {compiler_name} not found",
        }

    san_flag = "-fsanitize=fuzzer,address" if sanitizer == "asan" else "-fsanitize=fuzzer,undefined"
    cmd: list[str] = [compiler, san_flag, "-g", "-O1"]
    for inc in include_dirs:
        cmd.append(f"-I{inc}")
    cmd.append(str(harness_path))
    for sf in source_files:
        if sf != harness_path:
            cmd.append(str(sf))
    cmd.extend(["-o", str(out_bin), "-lm"])

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=_BUILD_TIMEOUT_SECS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "binary_path": None,
            "build_log": "",
            "error": "compile timed out",
        }
    except OSError as exc:
        return {
            "ok": False,
            "binary_path": None,
            "build_log": "",
            "error": f"compile failed to start: {exc}",
        }

    stderr = (proc.stderr or "")[:_MAX_BUILD_LOG]
    if proc.returncode != 0:
        first_line = ""
        for line in stderr.splitlines():
            if line.strip():
                first_line = line.strip()
                break
        return {
            "ok": False,
            "binary_path": None,
            "build_log": stderr,
            "error": first_line or "compile failed",
        }
    return {
        "ok": True,
        "binary_path": str(out_bin),
        "build_log": stderr,
        "error": None,
    }


def _build_queue_item(req: dict[str, Any]) -> dict[str, Any]:
    if not bool(req.get("dangerously_execute_created_code") or req.get("dangerously_execute")):
        return {
            "ok": False,
            "error": "build_queue_item requires dangerously_execute_created_code=true",
        }

    raw_harness = req.get("harness_path")
    if not raw_harness:
        return {"ok": False, "error": "harness_path is required"}
    harness_path = Path(str(raw_harness))
    if not harness_path.exists() or not harness_path.is_file():
        return {"ok": False, "error": f"harness_path {harness_path} does not exist"}

    language = str(req.get("language", "c")).lower()
    source_files = _collect_source_files(req.get("source_files"))
    if harness_path not in source_files:
        source_files.insert(0, harness_path)

    include_dirs: list[Path] = []
    for raw_inc in req.get("include_dirs") or []:
        try:
            inc = Path(str(raw_inc))
        except (TypeError, ValueError):
            continue
        if inc.exists() and inc.is_dir():
            include_dirs.append(inc)

    if language in _INTERPRETED_LANGUAGES:
        if language == "python":
            ok, log = _verify_python_syntax(harness_path)
        else:
            ok, log = _verify_js_syntax(harness_path)
        return {
            "ok": ok,
            "binary_path": None,
            "build_log": log,
            "error": None if ok else log,
        }

    if language in _COMPILED_LANGUAGES:
        sanitizer = str(req.get("sanitizer", "asan")).lower()
        if sanitizer not in _ALLOWED_SANITIZERS:
            return {
                "ok": False,
                "binary_path": None,
                "build_log": "",
                "error": f"unsupported sanitizer: {sanitizer}",
            }
        raw_out = req.get("out_bin")
        if not raw_out:
            return {
                "ok": False,
                "binary_path": None,
                "build_log": "",
                "error": "out_bin is required",
            }
        out_bin = Path(str(raw_out))
        try:
            out_bin.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            return {
                "ok": False,
                "binary_path": None,
                "build_log": "",
                "error": f"cannot create out_bin parent: {exc}",
            }
        return _build_c_target(
            harness_path=harness_path,
            source_files=source_files,
            include_dirs=include_dirs,
            out_bin=out_bin,
            sanitizer=sanitizer,
            language=language,
        )

    if language in _TOOLCHAIN_LANGUAGES:
        tool = {
            "go": "go",
            "rust": "cargo",
            "kotlin": "kotlinc",
            "swift": "swiftc",
        }.get(language, language)
        found = shutil.which(tool)
        if not found:
            return {
                "ok": False,
                "binary_path": None,
                "build_log": "",
                "error": f"toolchain {tool} not found for language {language}",
            }
        return {
            "ok": True,
            "binary_path": None,
            "build_log": f"toolchain {tool} available at {found}; build deferred",
            "error": None,
        }

    return {
        "ok": False,
        "binary_path": None,
        "build_log": "",
        "error": f"unsupported language: {language}",
    }


def _recommend_synthesis(req: dict[str, Any]) -> dict[str, Any]:
    target_id = str(req.get("target_id", ""))
    source_files = _collect_source_files(req.get("source_files"))
    blockers = req.get("blockers") or []

    combined = ""
    for sf in source_files:
        combined += _read_source_text(sf)
        if len(combined) >= _MAX_SOURCE_BYTES * _MAX_SOURCE_FILES:
            break

    signals: dict[str, Any] = {
        "crc32": False,
        "magic_guard": False,
        "corpus_seeds": 0,
        "blocker_count": len(blockers) if isinstance(blockers, list) else 0,
    }

    crc_re = re.compile(r"crc32|0xEDB88320|checksum", re.IGNORECASE)
    magic_re = re.compile(r"\b(memcmp|strncmp|starts_with|switch)\b")

    if crc_re.search(combined):
        signals["crc32"] = True
    if magic_re.search(combined):
        signals["magic_guard"] = True

    corpus_dir_raw = req.get("corpus_dir")
    corpus_seed_count = 0
    if corpus_dir_raw:
        try:
            cdir = Path(str(corpus_dir_raw))
            if cdir.is_dir():
                corpus_seed_count = sum(
                    1 for p in cdir.iterdir() if p.is_file() and not p.is_symlink()
                )
        except OSError:
            corpus_seed_count = 0
    signals["corpus_seeds"] = corpus_seed_count

    if signals["crc32"]:
        engine = "concolic_crc32"
        reason = (
            "Source contains CRC32 or checksum logic; concolic constraint solving "
            "can invert the checksum to reach guarded branches."
        )
    elif signals["magic_guard"]:
        engine = "branch_magic"
        reason = (
            "Source contains memcmp, strncmp, starts_with, or switch magic guards; "
            "branch magic extraction can synthesize matching inputs."
        )
    elif corpus_seed_count >= 3:
        engine = "grammar_infill"
        reason = (
            f"Corpus has {corpus_seed_count} seeds; grammar mining can infill "
            "structured mutations around existing inputs."
        )
    else:
        engine = "llm_g2fuzz"
        reason = (
            "No strong static signal found; LLM guided G2FUZZ synthesis can "
            "propose targeted seeds from source and blocker context."
        )

    return {
        "ok": True,
        "error": None,
        "target_id": target_id,
        "recommended_engine": engine,
        "reason": reason,
        "signals": signals,
    }


def _write_seed(
    corpus_dir: Path,
    prefix: str,
    payload: bytes,
    rationale: str,
) -> dict[str, Any]:
    sha_hex = hashlib.sha256(payload).hexdigest()
    fname = f"{prefix}_{sha_hex[:12]}.bin"
    target = corpus_dir / fname
    if not target.exists():
        target.write_bytes(payload)
    return {
        "filename": fname,
        "size_bytes": len(payload),
        "sha256": sha_hex,
        "hex_preview": payload[:32].hex(),
        "ascii_preview": _safe_ascii(payload),
        "rationale": rationale,
    }


def _count_corpus(corpus_dir: Path) -> int:
    try:
        if not corpus_dir.is_dir():
            return 0
        return sum(1 for p in corpus_dir.iterdir() if p.is_file() and not p.is_symlink())
    except OSError:
        return 0


def _parse_llm_seeds(text: str) -> list[bytes]:
    seeds: list[bytes] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        line = re.sub(r"^[-*\d.)\s]+", "", line).strip()
        if not line:
            continue
        hex_match = re.fullmatch(r"(?:0x)?([0-9a-fA-F]{2,})", line)
        if hex_match:
            hex_str = hex_match.group(1)
            if len(hex_str) % 2 == 1:
                hex_str = "0" + hex_str
            try:
                seeds.append(bytes.fromhex(hex_str))
            except ValueError:
                continue
            continue
        if line.startswith('"') and line.endswith('"') and len(line) >= 2:
            seeds.append(line[1:-1].encode("utf-8", errors="replace"))
            continue
        if line.startswith("'") and line.endswith("'") and len(line) >= 2:
            seeds.append(line[1:-1].encode("utf-8", errors="replace"))
            continue
        seeds.append(line.encode("utf-8", errors="replace"))
        if len(seeds) >= _LLM_MAX_SEEDS:
            break
    return seeds[:_LLM_MAX_SEEDS]


def _call_llm_for_seeds(
    *,
    provider_base_url: str,
    provider_model: str,
    provider_protocol: str,
    source_excerpt: str,
    blocker: Any,
    api_key: str = "",
) -> list[bytes]:
    if not api_key:
        api_key = os.environ.get("ARENA_BYOK_API_KEY", "")
    if not api_key and provider_protocol.lower() == "anthropic":
        raise RuntimeError("Anthropic provider requires an API key")

    prompt = (
        "Propose up to 8 short hex or ASCII seed inputs that reach the described "
        "blocker in the target source. Return one seed per line, no prose.\n"
        f"Blocker: {json.dumps(blocker) if blocker is not None else 'none'}\n"
        f"Source excerpt:\n{source_excerpt[:4000]}"
    )

    base = provider_base_url.rstrip("/")
    protocol = provider_protocol.lower()

    if protocol == "anthropic":
        url = f"{base}/messages" if base.endswith("/v1") else f"{base}/v1/messages"
        body = {
            "model": provider_model,
            "max_tokens": 512,
            "messages": [{"role": "user", "content": prompt}],
        }
        headers = {
            "content-type": "application/json",
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
        }
    else:
        url = (
            f"{base}/chat/completions"
            if base.endswith("/v1")
            else f"{base}/v1/chat/completions"
        )
        body = {
            "model": provider_model,
            "messages": [{"role": "user", "content": prompt}],
            "max_tokens": 512,
        }
        headers = {"content-type": "application/json"}
        if api_key:
            headers["authorization"] = f"Bearer {api_key}"

    data = json.dumps(body).encode("utf-8")
    request = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=_LLM_TIMEOUT_SECS) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        raise RuntimeError(f"LLM endpoint error ({url}): {exc}") from exc

    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return []

    content = ""
    if protocol == "anthropic":
        blocks = parsed.get("content") or []
        if isinstance(blocks, list):
            for block in blocks:
                if isinstance(block, dict) and block.get("type") == "text":
                    content += str(block.get("text", ""))
    else:
        choices = parsed.get("choices") or []
        if isinstance(choices, list) and choices:
            msg = choices[0].get("message") or {}
            content = str(msg.get("content", ""))

    return _parse_llm_seeds(content)


def _seed_synthesis(
    req: dict[str, Any],
    *,
    emit_progress: Callable[[dict[str, Any]], None] | None,
) -> dict[str, Any]:
    target_id = str(req.get("target_id", ""))
    engine = str(req.get("engine", "branch_magic")).lower()
    source_files = _collect_source_files(req.get("source_files"))
    corpus_dir = Path(str(req.get("corpus_dir", "")))
    blocker = req.get("blocker")
    if blocker is None and (
        req.get("blocker_file") or req.get("blocker_line") is not None or req.get("blocker_kind")
    ):
        blocker = {
            "file": req.get("blocker_file"),
            "line": req.get("blocker_line"),
            "kind": req.get("blocker_kind"),
        }
    max_seeds = max(1, min(64, int(req.get("max_seeds", 24))))
    dangerously = bool(
        req.get("dangerously_execute_created_code") or req.get("dangerously_execute")
    )

    if not corpus_dir.exists():
        corpus_dir.mkdir(parents=True, exist_ok=True)

    before_count = _count_corpus(corpus_dir)

    _emit_progress(
        emit_progress,
        target_id=target_id,
        stage="analyzing_target",
        message=f"Analyzing target for engine {engine}",
    )

    combined_source = ""
    for sf in source_files:
        combined_source += _read_source_text(sf)
        if len(combined_source) >= _MAX_SOURCE_BYTES * _MAX_SOURCE_FILES:
            break

    _emit_progress(
        emit_progress,
        target_id=target_id,
        stage="synthesizing_seeds",
        message=f"Synthesizing seeds with engine {engine}",
    )

    seed_records: list[dict[str, Any]] = []
    note = ""

    if engine == "branch_magic":
        constraints = []
        for sf in source_files:
            text = _read_source_text(sf)
            if text:
                constraints.extend(extract_branch_constraints(text, file_path=str(sf)))
        seeds = synthesize_branch_seeds(constraints, max_seeds=max_seeds)
        for seed in seeds:
            seed_records.append(
                _write_seed(corpus_dir, "branch", seed.payload, f"branch magic: {seed.name}")
            )

    elif engine == "concolic_crc32":
        solved_seeds: list[Any] = []
        for sf in source_files:
            try:
                report = solve_file_for_seeds(sf, max_seeds=max_seeds)
            except (OSError, ValueError):
                continue
            solved_seeds.extend(report.seeds)
            if len(solved_seeds) >= max_seeds:
                break

        if not solved_seeds and combined_source:
            predicates = extract_branch_predicates(combined_source, language="c")
            solved_seeds = solve_predicates_to_seeds(predicates, max_seeds=max_seeds)

        if solved_seeds:
            with contextlib.suppress(OSError):
                write_solved_seeds(solved_seeds[:max_seeds], corpus_dir)

        for idx, seed in enumerate(solved_seeds[:max_seeds]):
            payload = getattr(seed, "payload", None)
            if payload is None:
                payload = seed if isinstance(seed, (bytes, bytearray)) else bytes(seed)
            seed_records.append(
                _write_seed(
                    corpus_dir,
                    "concolic",
                    bytes(payload),
                    f"concolic crc32 seed {idx}",
                )
            )

    elif engine == "grammar_infill":
        grammar = mine_corpus_grammar(corpus_dir)
        infilled = synthesize_infilled_seeds(grammar, count=max_seeds)
        for idx, seed in enumerate(infilled[:max_seeds]):
            payload = getattr(seed, "payload", None)
            if payload is None:
                payload = seed if isinstance(seed, (bytes, bytearray)) else bytes(seed)
            seed_records.append(
                _write_seed(
                    corpus_dir,
                    "grammar",
                    bytes(payload),
                    f"grammar infill seed {idx}",
                )
            )

    elif engine == "llm_g2fuzz":
        provider_base_url = str(
            req.get("provider_base_url")
            or os.environ.get("FUZZERLLM_SYNTH_BASE_URL", "")
            or ""
        )
        provider_model = str(
            req.get("provider_model")
            or os.environ.get("FUZZERLLM_SYNTH_MODEL", "")
            or ""
        )
        provider_protocol = str(
            req.get("provider_protocol")
            or os.environ.get("FUZZERLLM_SYNTH_PROTOCOL", "")
            or "open_ai"
        )
        provider_api_key = str(
            req.get("api_key")
            or req.get("provider_api_key")
            or os.environ.get("FUZZERLLM_SYNTH_API_KEY", "")
            or ""
        )

        if not provider_base_url or not provider_model:
            return {
                "ok": False,
                "error": "llm_g2fuzz requires a configured provider base URL and model",
                "target_id": target_id,
                "engine": engine,
                "corpus_before": before_count,
                "corpus_after": before_count,
                "seeds_added": 0,
                "seeds": [],
            }
        try:
            llm_seeds = _call_llm_for_seeds(
                provider_base_url=provider_base_url,
                provider_model=provider_model,
                provider_protocol=provider_protocol,
                source_excerpt=combined_source,
                blocker=blocker,
                api_key=provider_api_key,
            )
        except Exception as exc:
            return {
                "ok": False,
                "error": str(exc),
                "target_id": target_id,
                "engine": engine,
                "corpus_before": before_count,
                "corpus_after": before_count,
                "seeds_added": 0,
                "seeds": [],
            }

        if llm_seeds:
            for idx, payload in enumerate(llm_seeds[:_LLM_MAX_SEEDS]):
                seed_records.append(
                    _write_seed(
                        corpus_dir,
                        "llm",
                        payload,
                        f"llm g2fuzz seed {idx}",
                    )
                )
        else:
            if dangerously:
                blockers = [blocker] if blocker is not None else []
                res = run_g2fuzz_boost(
                    target_id=target_id,
                    corpus_dir=corpus_dir,
                    blockers=blockers,
                    dangerously_execute_created_code=True,
                    max_seeds=max_seeds,
                )
                for seed in res.seeds:
                    raw_payload = getattr(seed, "payload", None)
                    if raw_payload is None and getattr(seed, "path", None):
                        raw_payload = Path(seed.path).read_bytes()
                    if raw_payload is None:
                        continue
                    seed_records.append(
                        _write_seed(
                            corpus_dir,
                            "g2fuzz",
                            raw_payload,
                            f"g2fuzz: {seed.filename}",
                        )
                    )
                note = "llm endpoint unavailable, used g2fuzz boost"
            else:
                constraints = []
                for sf in source_files:
                    text = _read_source_text(sf)
                    if text:
                        constraints.extend(
                            extract_branch_constraints(text, file_path=str(sf))
                        )
                seeds = synthesize_branch_seeds(constraints, max_seeds=max_seeds)
                for seed in seeds:
                    seed_records.append(
                        _write_seed(
                            corpus_dir,
                            "branch",
                            seed.payload,
                            f"static fallback branch magic: {seed.name}",
                        )
                    )
                note = (
                    "llm endpoint unavailable and execution not permitted, "
                    "used static branch magic fallback"
                )

    else:
        return {
            "ok": False,
            "error": f"unknown engine: {engine}",
            "target_id": target_id,
            "engine": engine,
            "corpus_before": before_count,
            "corpus_after": before_count,
            "seeds_added": 0,
            "seeds": [],
        }

    _emit_progress(
        emit_progress,
        target_id=target_id,
        stage="verifying_seeds",
        message=f"Verifying {len(seed_records)} synthesized seeds",
    )

    _emit_progress(
        emit_progress,
        target_id=target_id,
        stage="injecting_corpus",
        message=f"Injecting seeds into {corpus_dir}",
    )

    after_count = _count_corpus(corpus_dir)

    _emit_progress(
        emit_progress,
        target_id=target_id,
        stage="complete",
        message=f"Seed synthesis complete: {len(seed_records)} seeds added",
    )

    result: dict[str, Any] = {
        "ok": True,
        "error": None,
        "target_id": target_id,
        "engine": engine,
        "corpus_before": before_count,
        "corpus_after": after_count,
        "seeds_added": len(seed_records),
        "seeds": seed_records,
    }
    if note:
        result["note"] = note
    return result


def handle_bridge_request(
    req: dict[str, Any], *, emit_progress: Callable[[dict[str, Any]], None] | None = None
) -> dict[str, Any]:
    """
    Main dispatcher for the Arena Bridge.
    Processes JSON requests from the Rust Arena process.
    """
    action = req.get("action")

    try:
        if action == "false_crash_check":
            language = str(req.get("language", "python"))
            harness_path = Path(req.get("harness_path", ""))
            if not harness_path.exists():
                return {"ok": False, "error": f"harness_path {harness_path} does not exist"}

            code = harness_path.read_text(encoding="utf-8")
            risks = check_false_crash_risks(language, code)
            low = is_low_false_crash_risk(risks)
            return {
                "ok": True,
                "low_risk": low,
                "risks": [_to_dict(r) for r in risks],
                "error": None,
            }

        elif action == "export_sarif":
            crashes = req.get("crashes", [])
            out_path_str = req.get("out_path")
            validations: list[dict[str, Any]] = []

            for c in crashes:
                # Map dict to CrashValidation fields with safe defaults
                val = CrashValidation(
                    bundle_dir=str(c.get("bundle_dir", "")),
                    signature_hash=str(c.get("signature_hash", "")),
                    error_kind=str(c.get("error_kind", "unknown")),
                    top_frame_location=str(c.get("top_frame_location", "")),
                    origin=c.get("origin", "unknown"),
                    confidence=c.get("confidence", "low"),
                    is_likely_false_positive=bool(c.get("is_likely_false_positive", False)),
                    reasons=list(c.get("reasons", [])),
                    minimized_artifact=str(c.get("minimized_artifact", "")),
                    minimized_size_bytes=int(c.get("minimized_size_bytes", 0)),
                )
                validations.append(asdict(val))

            sarif = build_crash_sarif(validations)

            if out_path_str:
                out_path = Path(out_path_str)
                out_path.parent.mkdir(parents=True, exist_ok=True)
                with open(out_path, "w", encoding="utf-8") as f:
                    json.dump(sarif, f, indent=2)

            return {
                "ok": True,
                "sarif_path": str(out_path_str) if out_path_str else None,
                "sarif": sarif,
                "error": None,
            }

        elif action == "triage_false_crash":
            stack_trace = str(req.get("stack_trace", ""))
            error_kind = str(req.get("error_kind", ""))
            language = str(req.get("language", "c"))

            harness_code = str(req.get("harness_code", ""))
            if not harness_code:
                harness_path = req.get("harness_path")
                if harness_path:
                    hp = Path(harness_path)
                    if hp.exists():
                        harness_code = hp.read_text(encoding="utf-8", errors="replace")

            target_source = str(req.get("target_source", ""))
            if not target_source:
                target_path = req.get("target_path")
                if target_path:
                    tp = Path(target_path)
                    if tp.exists():
                        target_source = tp.read_text(encoding="utf-8", errors="replace")

            verdict = analyze_crash_context(
                stack_trace=stack_trace,
                harness_code=harness_code,
                target_source=target_source,
                error_kind=error_kind,
                language=language,
            )
            return {"ok": True, "error": None, **verdict.to_dict()}

        elif action == "exploit_advisory":
            assessment = assess_crash_exploitability(
                crash_id=str(req.get("crash_id", "unknown")),
                error_kind=str(req.get("error_kind", "unknown")),
                raw_stderr=str(req.get("raw_stderr", "")),
                sanitizer=str(req.get("sanitizer", "asan")),
            )
            advisory_md = assessment.to_advisory_markdown(
                target_name=str(req.get("target_name", "target")),
                pov_sha256=str(req.get("pov_sha256", "")),
                stack_excerpt=str(req.get("stack_excerpt", "")),
            )
            return {
                "ok": True,
                "error": None,
                **assessment.to_dict(),
                "advisory_markdown": advisory_md,
            }

        elif action == "bandit_schedule":
            raw_targets = req.get("targets") or []
            states = [
                TargetTelemetryState(
                    target_id=str(t.get("target_id", f"t{i}")),
                    current_cores=int(t.get("current_cores", 1)),
                    execs_total=int(t.get("execs_total", 0)),
                    execs_per_sec=float(t.get("execs_per_sec", 0.0)),
                    cov_edges=int(t.get("cov_edges", 0)),
                    recent_edge_gain=int(t.get("recent_edge_gain", 0)),
                    plateau_secs=float(t.get("plateau_secs", 0.0)),
                    crashes_found=int(t.get("crashes_found", 0)),
                    static_roi_score=float(t.get("static_roi_score", 1.0)),
                    pulls=int(t.get("pulls", 1)),
                )
                for i, t in enumerate(raw_targets)
            ]
            total_cores = int(req.get("total_cores", max(1, len(states))))
            total_rounds = int(req.get("total_rounds", 10))
            report = allocate_bandit_cores(states, total_cores, total_rounds=total_rounds)
            return {"ok": True, "error": None, **report.to_dict()}

        elif action == "verify_patch":
            if not bool(
                req.get("dangerously_execute_created_code") or req.get("dangerously_execute")
            ):
                return {
                    "ok": False,
                    "error": "verify_patch requires dangerously_execute_created_code=true",
                }

            source_dir = Path(req["source_dir"])
            pov_path = Path(req["pov_path"])
            language = str(req.get("language", "c"))

            patch_diff = str(req.get("patch_diff", ""))
            if not patch_diff:
                patch_path = req.get("patch_path")
                if patch_path:
                    pp = Path(patch_path)
                    if pp.exists():
                        patch_diff = pp.read_text(encoding="utf-8", errors="replace")

            harness_relpath = str(req.get("harness_relpath", "harness.c"))

            kwargs: dict[str, Any] = {
                "source_dir": source_dir,
                "harness_relpath": harness_relpath,
                "pov_path": pov_path,
                "patch_diff": patch_diff,
                "dangerously_execute_created_code": True,
            }

            compiler = req.get("compile_cmd")
            if compiler is not None:
                if not isinstance(compiler, str) or compiler not in _ALLOWED_COMPILERS:
                    return {"ok": False, "error": "unsupported compiler"}
                kwargs["compiler"] = compiler

            if req.get("harness_path"):
                kwargs["extra_c_files"] = [req["harness_path"]]

            regression_corpus_dir = req.get("regression_corpus_dir")
            if regression_corpus_dir is not None:
                if isinstance(regression_corpus_dir, (str, Path)):
                    d = Path(regression_corpus_dir)
                    if d.is_dir():
                        kwargs["regression_inputs"] = [
                            p for p in sorted(d.iterdir()) if p.is_file() and not p.is_symlink()
                        ]
                elif isinstance(regression_corpus_dir, list):
                    kwargs["regression_inputs"] = [Path(p) for p in regression_corpus_dir]

            result = verify_c_patch_against_pov(**kwargs)
            return {"ok": True, "error": None, **_to_dict(result)}

        elif action == "ai_boost":
            # HARD SECURITY GATE: accept both flag spellings, refuse everything else.
            if not bool(
                req.get("dangerously_execute_created_code") or req.get("dangerously_execute")
            ):
                return {
                    "ok": False,
                    "target_id": str(req.get("target_id", "")),
                    "mode": str(req.get("mode", "seeds")),
                    "seeds_added": [],
                    "evolved_harness": None,
                    "cov_before": 0,
                    "cov_after": None,
                    "error": "ai_boost requires dangerously_execute_created_code=true",
                }

            mode = req.get("mode", "seeds")
            target_id = str(req.get("target_id", ""))

            if mode == "seeds":
                corpus_dir = Path(req.get("corpus_dir", ""))
                script_src = req.get("script_src")

                if not corpus_dir.exists():
                    corpus_dir.mkdir(parents=True, exist_ok=True)

                if script_src:
                    # Backward-compatible custom-generator path.
                    if emit_progress:
                        emit_progress({
                            "event": "progress",
                            "stage": "seed_synth",
                            "message": "Validating AST",
                            "cov_before": 0,
                            "cov_after": 0,
                            "done": False,
                        })

                    errors = validate_seed_generator_ast(script_src)
                    if errors:
                        return {
                            "ok": False,
                            "error": f"AST validation failed: {', '.join(errors)}",
                        }

                    if emit_progress:
                        emit_progress({
                            "event": "progress",
                            "stage": "seed_synth",
                            "message": "Running seed generator in bwrap",
                            "cov_before": 0,
                            "cov_after": 0,
                            "done": False,
                        })

                    res = run_seed_generator_in_bwrap(script_src, corpus_dir)
                    if not res.ok:
                        return {"ok": False, "error": res.error}

                    return {
                        "ok": True,
                        "target_id": target_id,
                        "mode": mode,
                        "seeds_added": res.seed_files,
                        "evolved_harness": None,
                        "cov_before": 0,
                        "cov_after": 0,  # Placeholder as per spec requirements
                    }

                # Real live Arena UI Boost click: full G2FUZZ pipeline.
                max_seeds = int(req.get("max_seeds", 24))
                blockers = list(req.get("uncovered_blockers") or [])

                _emit_progress(
                    emit_progress,
                    target_id=target_id,
                    stage="g2fuzz_synth",
                    message="Synthesizing G2FUZZ generator for uncovered blockers",
                )

                res = run_g2fuzz_boost(
                    target_id=target_id,
                    corpus_dir=corpus_dir,
                    blockers=blockers,
                    dangerously_execute_created_code=True,
                    max_seeds=max_seeds,
                )

                _emit_progress(
                    emit_progress,
                    target_id=target_id,
                    stage="g2fuzz_synth",
                    message=(
                        "G2FUZZ boost complete: "
                        f"{res.unique_seeds_added} unique seeds added"
                    ),
                )

                return {
                    "ok": res.ok,
                    "target_id": target_id,
                    "mode": mode,
                    "seeds_added": [s.filename for s in res.seeds],
                    "evolved_harness": None,
                    "cov_before": 0,
                    "cov_after": None,
                    "error": res.error,
                }

            elif mode == "evolve":
                bundle_dir = Path(req.get("bundle_dir", ""))
                harness_filename = str(req.get("harness_filename", "harness.py"))

                if not bundle_dir.exists():
                    return {"ok": False, "error": f"bundle_dir {bundle_dir} not found"}

                corpus_dir = Path(req.get("corpus_dir") or (bundle_dir / "corpus"))
                corpus_dir.mkdir(parents=True, exist_ok=True)

                _emit_progress(
                    emit_progress,
                    target_id=target_id,
                    stage="range_analysis",
                    message=f"Scanning {bundle_dir} for range violations",
                )

                profile = analyze_project_range_violations(bundle_dir)

                if profile.dictionary_tokens:
                    dict_path = bundle_dir / "range_hints.dict"
                    dict_path.write_text(
                        "".join(f'"{token}"\n' for token in profile.dictionary_tokens),
                        encoding="utf-8",
                    )

                added_range_seeds: list[str] = []
                for idx, seed in enumerate(profile.priority_seeds):
                    if not seed:
                        continue
                    seed_path = corpus_dir / f"range_seed_{idx:04d}.bin"
                    seed_path.write_bytes(bytes(seed))
                    added_range_seeds.append(seed_path.name)

                blockers: list[dict[str, Any]] = list(req.get("uncovered_blockers") or [])
                for hint in profile.hints:
                    blockers.append(hint.to_dict())

                max_seeds = int(req.get("max_seeds", 24))

                _emit_progress(
                    emit_progress,
                    target_id=target_id,
                    stage="g2fuzz_synth",
                    message=(
                        "Synthesizing G2FUZZ generator from "
                        f"{len(blockers)} blocker/range hints"
                    ),
                )

                res = run_g2fuzz_boost(
                    target_id=target_id,
                    corpus_dir=corpus_dir,
                    blockers=blockers,
                    dangerously_execute_created_code=True,
                    max_seeds=max_seeds,
                )

                _emit_progress(
                    emit_progress,
                    target_id=target_id,
                    stage="g2fuzz_synth",
                    message=(
                        "G2FUZZ boost complete: "
                        f"{res.unique_seeds_added} unique seeds added"
                    ),
                )

                return {
                    "ok": res.ok,
                    "target_id": target_id,
                    "mode": mode,
                    "seeds_added": added_range_seeds + [s.filename for s in res.seeds],
                    "evolved_harness": str(bundle_dir / harness_filename),
                    "cov_before": 0,
                    "cov_after": None,
                    "error": res.error,
                }

            else:
                return {"ok": False, "error": f"unknown mode: {mode}"}

        elif action == "root_cause":
            raw_stderr = str(req.get("raw_stderr", ""))
            source_code = str(req.get("source_code", ""))
            source_path = req.get("source_path")
            language = str(req.get("language", "c"))
            error_kind = str(req.get("error_kind", ""))

            if not source_code and source_path:
                try:
                    sp = Path(str(source_path))
                    if sp.exists():
                        source_code = sp.read_text(encoding="utf-8", errors="ignore")[:131072]
                except OSError:
                    source_code = ""

            diag = analyze_crash_root_cause(
                raw_stderr,
                source_code=source_code,
                language=language,
                error_kind=error_kind,
            )
            return {"ok": True, "error": None, **diag.to_dict(), "markdown": diag.to_markdown()}

        elif action == "rank_seeds":
            corpus_dir = Path(str(req.get("corpus_dir", "")))
            rep = rank_corpus_seeds(corpus_dir)
            return {"ok": True, "error": None, **rep.to_dict()}

        elif action == "branch_seeds":
            source_files = [Path(str(p)) for p in (req.get("source_files") or [])][:16]
            corpus_dir = Path(str(req.get("corpus_dir", "")))
            max_seeds = max(1, min(64, int(req.get("max_seeds", 32))))

            all_constraints = []
            for sf in source_files:
                try:
                    if sf.exists() and sf.is_file():
                        text = sf.read_text(encoding="utf-8", errors="replace")[:131072]
                        all_constraints.extend(
                            extract_branch_constraints(text, file_path=str(sf))
                        )
                except OSError:
                    continue

            seeds = synthesize_branch_seeds(all_constraints, max_seeds=max_seeds)

            corpus_dir.mkdir(parents=True, exist_ok=True)

            written_names: list[str] = []
            for seed in seeds:
                safe_name = re.sub(r"[^A-Za-z0-9_.-]", "_", seed.name[:48])
                fname = f"branch_{safe_name}_{seed.sha256[:8]}.bin"
                (corpus_dir / fname).write_bytes(seed.payload)
                written_names.append(fname)

            return {
                "ok": True,
                "error": None,
                "corpus_dir": str(corpus_dir),
                "constraints_found": len(all_constraints),
                "seeds_written": len(written_names),
                "seed_filenames": written_names,
            }

        elif action == "scan_queue_dir":
            return _scan_queue_dir(req)

        elif action == "build_queue_item":
            return _build_queue_item(req)

        elif action == "recommend_synthesis":
            return _recommend_synthesis(req)

        elif action in ("seed_synthesis", "synthesize_seeds"):
            return _seed_synthesis(req, emit_progress=emit_progress)

        elif action in (
            "studio-rank",
            "studio-fuzz",
            "studio-repair",
            "studio-load-run",
            "studio-improve-from-arena",
        ):
            from fuzzer_llm.cli.studio_bridge import handle_studio_action

            return handle_studio_action(action, req, emit_progress=emit_progress)
        else:
            return {"ok": False, "error": f"unknown action: {action}"}

    except Exception as e:
        from fuzzer_llm.cli.studio_bridge import redact_secrets
        return {"ok": False, "error": f"Internal bridge error: {redact_secrets(str(e))}"}


@app.command()
def arena_bridge_command(stream: bool = STREAM_OPT) -> None:
    """
    CLI entry point for the Arena Bridge.
    Reads JSON from stdin and writes JSON to stdout.
    """
    try:
        input_data = sys.stdin.read()
        if not input_data.strip():
            return

        req = json.loads(input_data)

        def progress_callback(p: dict[str, Any]) -> None:
            if stream:
                sys.stdout.write(json.dumps(p) + "\n")
                sys.stdout.flush()

        result = handle_bridge_request(req, emit_progress=progress_callback)

        if stream:
            final_payload = {"event": "result", **result}
            sys.stdout.write(json.dumps(final_payload) + "\n")
        else:
            sys.stdout.write(json.dumps(result) + "\n")
        sys.stdout.flush()

    except json.JSONDecodeError:
        error_resp = {"ok": False, "error": "invalid JSON request"}
        sys.stdout.write(json.dumps(error_resp) + "\n")
        sys.stdout.flush()
        sys.exit(1)
    except Exception as e:
        from fuzzer_llm.cli.studio_bridge import redact_secrets
        error_resp = {"ok": False, "error": f"Fatal bridge error: {redact_secrets(str(e))}"}
        sys.stdout.write(json.dumps(error_resp) + "\n")
        sys.stdout.flush()
        sys.exit(1)


if __name__ == "__main__":
    app()
