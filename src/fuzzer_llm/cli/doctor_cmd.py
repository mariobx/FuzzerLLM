"""`doctor` command: environment, dependency, and endpoint health checks."""

from __future__ import annotations

import json
import shutil
import sys
import urllib.request
from typing import Any
from urllib.parse import urlparse

import typer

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


def run_doctor_checks(*, ping_endpoint: bool = False, api_base: str | None = None) -> dict[str, Any]:
    """Run all doctor checks and return {"ok": bool, "checks": [...]}."""
    checks: list[dict[str, Any]] = [
        _check_python_version(),
        _check_atheris(),
        _check_optional_imports(),
        _check_knowledge_base(),
        _check_backends(),
        _check_prompt_files(),
        _check_optional_tools(),
        _check_endpoint(ping_endpoint, api_base),
    ]
    ok_checks = [c for c in checks if not c.get("optional")]
    return {"ok": all(check["ok"] for check in ok_checks), "checks": checks}


def doctor_command(
    ping_endpoint: bool = typer.Option(
        False, "--ping-endpoint", help="Ping inference router /health."
    ),
    api_base: str | None = typer.Option(
        None, "--api-base", help="Override endpoint URL."
    ),
) -> None:
    """Print environment health checks; exit non-zero when any check fails."""
    report = run_doctor_checks(ping_endpoint=ping_endpoint, api_base=api_base)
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