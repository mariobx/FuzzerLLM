"""`doctor` command: environment, dependency, and endpoint health checks."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import urllib.request
from typing import Any
from urllib.parse import urlparse

import typer

from fuzzer_llm.cli.arena_cmd import find_agent_binary, find_arena_binary

_EXPECTED_KB_SUBDIRS = ("python", "c_cpp", "rust", "go", "js_ts", "kotlin", "swift")
_EXPECTED_BACKENDS = ("c", "cpp", "go", "js", "kotlin", "python", "rust", "swift", "ts")
_OPTIONAL_TOOLS = ("ruff", "mypy", "clang", "clang++", "gofmt", "node", "tsc", "kotlinc", "swiftc")


_PROMPT_FILENAMES = (
    "01_target_triage.md",
    "02_harness_synthesis.md",
    "03_schema_self_correction.md",
    "04_harness_repair.md",
)


def _check_python_version() -> dict[str, Any]:
    version = sys.version_info[:2]
    ok = (3, 11) <= version < (3, 14)
    return {
        "name": "python_version",
        "ok": ok,
        "detail": f"running Python {'.'.join(map(str, version))}; requires >= 3.11, < 3.14",
    }


def _check_atheris() -> dict[str, Any]:
    try:
        import atheris

        from fuzzer_llm.backends.python.validator import PYTHON_VALID_FDP_METHODS
    except ImportError as exc:
        return {
            "name": "atheris",
            "ok": False,
            "optional": True,
            "detail": f"not installed (optional): {exc}",
        }

    live = {name for name in dir(atheris.FuzzedDataProvider) if not name.startswith("_")}
    expected = set(PYTHON_VALID_FDP_METHODS)
    matched = live & expected
    ok = matched == expected and len(expected) == 21
    detail = f"FuzzedDataProvider methods: {len(matched)}/{len(expected)} match PYTHON_VALID_FDP_METHODS"
    if not ok:
        missing = sorted(expected - live)
        extra = sorted(live - expected)
        detail += f"; missing={missing} extra={extra}"
    return {"name": "atheris", "ok": ok, "optional": True, "detail": detail}


def _check_optional_imports() -> dict[str, Any]:
    results = []
    for module_name in ("dspy", "litellm", "pydantic", "tree_sitter"):
        try:
            __import__(module_name)
            results.append({"name": f"import:{module_name}", "ok": True, "detail": "importable"})
        except ImportError as exc:
            results.append({"name": f"import:{module_name}", "ok": False, "detail": f"import failed: {exc}"})
    return {"name": "optional_imports", "ok": all(r["ok"] for r in results), "detail": "; ".join(
        f"{r['name']}={r['ok']}" for r in results
    )}


def _check_knowledge_base() -> dict[str, Any]:
    try:
        from fuzzer_llm.kb.kb_loader import load_language_kb
    except ImportError as exc:
        return {"name": "knowledge_base", "ok": False, "detail": f"import failed: {exc}"}

    counts: dict[str, int] = {}
    for sub in _EXPECTED_KB_SUBDIRS:
        try:
            counts[sub] = len(load_language_kb(sub).documents)
        except Exception as exc:  # noqa: BLE001
            return {"name": "knowledge_base", "ok": False, "detail": f"{sub} unreadable: {exc}"}
    ok = all(n >= 1 for n in counts.values()) and counts.get("python", 0) >= 11
    detail = f"offline KB subdirs ({len(counts)}/{len(_EXPECTED_KB_SUBDIRS)}): " + ", ".join(f"{k}={v}" for k, v in counts.items())
    return {"name": "knowledge_base", "ok": ok, "detail": detail}


def _check_backends() -> dict[str, Any]:
    try:
        from fuzzer_llm.backends import load_all_backends

        registered = load_all_backends()
    except Exception as exc:  # noqa: BLE001
        return {"name": "backends", "ok": False, "detail": f"backend load failed: {exc}"}
    missing = [b for b in _EXPECTED_BACKENDS if b not in registered]
    return {
        "name": "backends",
        "ok": not missing,
        "detail": f"{len(registered)}/{len(_EXPECTED_BACKENDS)} registered: {', '.join(registered)}"
        + (f"; missing={missing}" if missing else ""),
    }


def _check_optional_tools() -> dict[str, Any]:
    found = [t for t in _OPTIONAL_TOOLS if shutil.which(t)]
    missing = [t for t in _OPTIONAL_TOOLS if t not in found]
    detail = f"found=[{', '.join(found)}]; optional_missing=[{', '.join(missing)}]"
    return {"name": "optional_tools", "ok": bool(found), "optional": True, "detail": detail}


def _check_prompt_files() -> dict[str, Any]:
    try:
        from fuzzer_llm.prompt_loader import resolve_prompts_dir
    except ImportError as exc:
        return {"name": "prompt_files", "ok": False, "detail": f"import failed: {exc}"}

    prompts_dir = resolve_prompts_dir()
    missing = [name for name in _PROMPT_FILENAMES if not (prompts_dir / name).is_file()]
    found = len(_PROMPT_FILENAMES) - len(missing)
    ok = not missing
    detail = f"{found}/{len(_PROMPT_FILENAMES)} prompt files present in {prompts_dir}"
    if missing:
        detail += f"; missing={missing}"
    return {"name": "prompt_files", "ok": ok, "detail": detail}


def _check_arena_runtime() -> dict[str, Any]:
    arena_bin = find_arena_binary()
    agent_bin = find_agent_binary()
    bwrap = shutil.which("bwrap")
    
    engines = ["llvm-cov", "afl-fuzz", "cargo", "go"]
    engine_status = {}
    for e in engines:
        engine_status[e] = "ok" if shutil.which(e) else "missing"

    ok = bool(arena_bin and bwrap)
    
    detail_parts = [
        f"arena={arena_bin or 'missing'}",
        f"agent={agent_bin or 'missing'}",
        f"bwrap={'ok' if bwrap else 'missing'}",
    ]
    detail_parts.extend([f"{e}={s}" for e, s in engine_status.items()])
    
    return {
        "name": "arena_runtime",
        "ok": ok,
        "optional": True,
        "detail": "; ".join(detail_parts),
    }


def _resolve_api_base_root(api_base: str | None) -> str:
    if api_base:
        base = api_base.rstrip("/").removesuffix("/v1")
        return base.rstrip("/")
    from fuzzer_llm.system_config import SYSTEM_CONFIG

    base = str(SYSTEM_CONFIG.fuzzer_llm_api_base).rstrip("/").removesuffix("/v1")
    return base.rstrip("/")


def _check_endpoint(ping_endpoint: bool, api_base: str | None) -> dict[str, Any]:
    if not ping_endpoint:
        return {"name": "endpoint_ping", "ok": True, "detail": "skipped (use --ping-endpoint)"}
    root = _resolve_api_base_root(api_base)
    parsed = urlparse(root)
    if parsed.scheme not in ("http", "https"):
        return {
            "name": "endpoint_ping",
            "ok": False,
            "detail": f"invalid --api-base scheme {parsed.scheme!r}; only http and https are allowed",
        }
    url = f"{root}/health"
    try:
        with urllib.request.urlopen(url, timeout=5) as response:
            status = response.status
            body = response.read(200).decode("utf-8", errors="replace")
    except OSError as exc:
        return {"name": "endpoint_ping", "ok": False, "detail": f"GET {url} failed: {exc}"}
    ok = status == 200
    detail = f"GET {url} -> HTTP {status}"
    if body:
        detail += f" ({json.dumps(body.strip())[:80]})"
    return {"name": "endpoint_ping", "ok": ok, "detail": detail}


def _check_bwrap_sandbox_live() -> dict[str, Any]:
    bwrap = shutil.which("bwrap")
    if not bwrap:
        return {
            "name": "bwrap_sandbox_live",
            "ok": False,
            "optional": True,
            "detail": "bwrap binary not found on PATH",
        }
    cmd = [
        bwrap,
        "--unshare-all",
        "--unshare-net",
        "--die-with-parent",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--ro-bind",
        "/usr",
        "/usr",
        "--ro-bind-try",
        "/lib",
        "/lib",
        "--ro-bind-try",
        "/lib64",
        "/lib64",
        "--ro-bind-try",
        "/bin",
        "/bin",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "/bin/true",
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=5)
    except subprocess.TimeoutExpired:
        return {
            "name": "bwrap_sandbox_live",
            "ok": False,
            "optional": True,
            "detail": "bwrap sandbox probe timed out after 5s",
        }
    except OSError as exc:
        return {
            "name": "bwrap_sandbox_live",
            "ok": False,
            "optional": True,
            "detail": f"bwrap sandbox probe failed: {exc}",
        }
    ok = proc.returncode == 0
    detail = f"bwrap sandbox probe exit code {proc.returncode}"
    if not ok:
        stderr = proc.stderr.decode("utf-8", errors="replace").strip()
        if stderr:
            detail += f"; stderr={stderr[:120]}"
    return {"name": "bwrap_sandbox_live", "ok": ok, "optional": True, "detail": detail}


def _check_clang_libfuzzer_toolchain() -> dict[str, Any]:
    tools = ("clang", "llvm-profdata", "llvm-cov", "zstd")
    found = [t for t in tools if shutil.which(t)]
    missing = [t for t in tools if t not in found]
    detail = f"found=[{', '.join(found)}]; missing=[{', '.join(missing)}]"
    ok = not missing
    if ok:
        try:
            proc = subprocess.run(["clang", "--version"], capture_output=True, timeout=5)
            if proc.returncode == 0:
                first_line = proc.stdout.decode("utf-8", errors="replace").splitlines()[0].strip()
                detail += f"; clang --version: {first_line}"
            else:
                ok = False
                detail += f"; clang --version failed (exit {proc.returncode})"
        except (OSError, subprocess.TimeoutExpired) as exc:
            ok = False
            detail += f"; clang --version failed: {exc}"
    return {"name": "clang_libfuzzer_toolchain", "ok": ok, "optional": True, "detail": detail}


def _check_arena_binary_version() -> dict[str, Any]:
    arena_bin = find_arena_binary()
    if arena_bin is None:
        return {
            "name": "arena_binary_version",
            "ok": False,
            "optional": True,
            "detail": "arena binary not found",
        }
    try:
        proc = subprocess.run([str(arena_bin), "--version"], capture_output=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "name": "arena_binary_version",
            "ok": False,
            "optional": True,
            "detail": f"arena --version failed: {exc}",
        }
    ok = proc.returncode == 0
    out = proc.stdout.decode("utf-8", errors="replace").strip()
    detail = f"arena --version exit {proc.returncode}"
    if out:
        detail += f"; output={out[:120]}"
    agent_bin = find_agent_binary()
    if agent_bin is not None:
        try:
            agent_proc = subprocess.run([str(agent_bin), "--version"], capture_output=True, timeout=5)
            agent_out = agent_proc.stdout.decode("utf-8", errors="replace").strip()
            detail += f"; agent --version exit {agent_proc.returncode}"
            if agent_out:
                detail += f" ({agent_out[:80]})"
            if agent_proc.returncode != 0:
                ok = False
        except (OSError, subprocess.TimeoutExpired) as exc:
            ok = False
            detail += f"; agent --version failed: {exc}"
    return {"name": "arena_binary_version", "ok": ok, "optional": True, "detail": detail}


def run_doctor_checks(*, ping_endpoint: bool = False, api_base: str | None = None, deep: bool = False) -> dict[str, Any]:
    """Run all doctor checks and return {"ok": bool, "checks": [...]}."""
    checks: list[dict[str, Any]] = [
        _check_python_version(),
        _check_atheris(),
        _check_optional_imports(),
        _check_knowledge_base(),
        _check_backends(),
        _check_prompt_files(),
        _check_optional_tools(),
        _check_arena_runtime(),
        _check_endpoint(ping_endpoint, api_base),
    ]
    if deep:
        checks.append(_check_bwrap_sandbox_live())
        checks.append(_check_clang_libfuzzer_toolchain())
        checks.append(_check_arena_binary_version())
    ok_checks = [c for c in checks if not c.get("optional")]
    return {"ok": all(check["ok"] for check in ok_checks), "checks": checks}


OPT_PING_ENDPOINT = typer.Option(False, "--ping-endpoint", help="Ping inference router /health.")
OPT_API_BASE = typer.Option(None, "--api-base", help="Override endpoint URL.")
OPT_DEEP = typer.Option(False, "--deep", help="Run live bwrap, clang, and Arena binary self-checks.")
OPT_JSON = typer.Option(False, "--json", help="Emit machine-readable JSON report.")


def doctor_command(
    ping_endpoint: bool = OPT_PING_ENDPOINT,
    api_base: str | None = OPT_API_BASE,
    deep: bool = OPT_DEEP,
    json_mode: bool = OPT_JSON,
) -> None:
    """Print environment health checks; exit non-zero when any check fails."""
    report = run_doctor_checks(ping_endpoint=ping_endpoint, api_base=api_base, deep=deep)
    if json_mode:
        typer.echo(json.dumps(report, indent=2))
        if not report["ok"]:
            raise typer.Exit(code=1)
        return
    for check in report["checks"]:
        if check.get("optional") and not check["ok"]:
            flag = "[INFO]"
        else:
            flag = "[OK]" if check["ok"] else "[FAIL]"
        typer.echo(f"{flag} {check['name']}: {check['detail']}")
    if not report["ok"]:
        typer.echo("doctor: some checks failed")
        raise typer.Exit(code=1)
    typer.echo("doctor: all checks passed")
