"""CLI command for launching the fuzzing arena web studio.

This module exposes a clean Typer command ``fuzzerllm studio`` that locates
the compiled ``fuzzerllm-arena`` binary, constructs its launch arguments, and
optionally starts the HTTP server for the interactive studio UI.
"""

from __future__ import annotations

import contextlib
import json
import shutil
import subprocess
import sys
import time
import webbrowser
from pathlib import Path
from typing import Annotated

import typer

app = typer.Typer(add_completion=False, help="Launch the fuzzing arena studio.")

_HOST_OPT: Annotated[str, typer.Option("--host", help="Host interface to bind.")] = "127.0.0.1"
_PORT_OPT: Annotated[int, typer.Option("--port", help="TCP port to listen on.")] = 8787
_NO_OPEN_OPT: Annotated[bool, typer.Option("--no-open", help="Do not open a browser.")] = False
_WORKERS_OPT: Annotated[int, typer.Option("--workers", help="Worker process count.")] = 0
_MEM_LIMIT_OPT: Annotated[int, typer.Option("--mem-limit-mb", help="Memory limit in MB.")] = 2048
_DB_OPT: Annotated[Path | None, typer.Option("--db", help="Path to the arena database.")] = None
_DRY_RUN_OPT: Annotated[bool, typer.Option("--dry-run", help="Print argv and exit.")] = False


def find_arena_binary() -> Path | None:
    """Return the path to the compiled arena binary if it can be located."""
    repo_root = Path(__file__).resolve().parents[3]
    candidates = [
        repo_root / "arena" / "target" / "release" / "fuzzerllm-arena",
        repo_root / "arena" / "target" / "debug" / "fuzzerllm-arena",
    ]
    for candidate in candidates:
        if candidate.exists():
            return candidate
    which = shutil.which("fuzzerllm-arena")
    if which is not None:
        return Path(which)
    return None


def build_studio_server_argv(
    binary: Path,
    *,
    host: str = "127.0.0.1",
    port: int = 8787,
    mode: str = "create",
    dangerously_execute: bool = False,
    workers: int = 0,
    mem_limit_mb: int = 2048,
    watch_dirs: list[Path] | None = None,
    db: Path | None = None,
) -> list[str]:
    """Build the argument vector used to launch the arena studio server."""
    argv = [
        str(binary),
        "--studio",
        "--mode",
        mode,
        "--host",
        host,
        "--port",
        str(port),
        "--workers",
        str(workers),
        "--mem-limit-mb",
        str(mem_limit_mb),
    ]
    if dangerously_execute:
        argv.append("--dangerously-execute-created-code")
        for watch_dir in watch_dirs or []:
            argv.extend(["--watch", str(watch_dir)])
    if db is not None:
        argv.extend(["--db", str(db)])
    return argv


def _wait_for_health(process: subprocess.Popen[bytes], host: str, port: int) -> None:
    """Poll the health endpoint until it responds or the timeout elapses."""
    import urllib.request

    deadline = time.monotonic() + 10.0
    health_url = f"http://{host}:{port}/api/v1/health"
    while time.monotonic() < deadline:
        if process.poll() is not None:
            break
        try:
            with urllib.request.urlopen(health_url, timeout=1) as response:  # noqa: S310
                if response.status == 200:
                    return
        except Exception:
            time.sleep(0.25)


def _terminate_process(process: subprocess.Popen[bytes]) -> None:
    """Best-effort termination of a launched arena process."""
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=5)
    except (subprocess.TimeoutExpired, KeyboardInterrupt):
        with contextlib.suppress(ProcessLookupError):
            process.kill()


@app.command()
def studio_command(
    host: Annotated[str, _HOST_OPT] = "127.0.0.1",
    port: Annotated[int, _PORT_OPT] = 8787,
    dangerously_execute_created_code: Annotated[
        bool,
        typer.Option("--dangerously-execute-created-code", help="Allow generated code to run."),
    ] = False,
    mode: Annotated[str, typer.Option("--mode", help="Initial studio UI mode: create or arena.")] = "create",
    watch: Annotated[list[Path] | None, typer.Option("--watch", help="Directory to watch into Arena queue (requires --dangerously-execute-created-code).")] = None,
    no_open: Annotated[bool, _NO_OPEN_OPT] = False,
    workers: Annotated[int, _WORKERS_OPT] = 0,
    mem_limit_mb: Annotated[int, _MEM_LIMIT_OPT] = 2048,
    db: Annotated[Path | None, _DB_OPT] = None,
    dry_run: Annotated[bool, _DRY_RUN_OPT] = False,
) -> None:
    """Locate the arena binary and launch the interactive studio."""
    if watch is not None and not dangerously_execute_created_code:
        typer.echo("error: --watch requires --dangerously-execute-created-code", err=True)
        raise typer.Exit(code=2)

    binary = find_arena_binary()
    if binary is None:
        typer.echo("error: fuzzerllm-arena binary not found. Build it with: cargo build --manifest-path arena/Cargo.toml --release --bin fuzzerllm-arena", err=True)
        raise typer.Exit(code=1)

    argv = build_studio_server_argv(
        binary,
        host=host,
        port=port,
        mode=mode,
        dangerously_execute=dangerously_execute_created_code,
        workers=workers,
        mem_limit_mb=mem_limit_mb,
        watch_dirs=watch,
        db=db,
    )

    if dry_run:
        print(json.dumps({"argv": argv}, indent=2))
        return

    print(f"Starting arena studio at http://{host}:{port}/")
    process = subprocess.Popen(argv)  # noqa: S603
    try:
        _wait_for_health(process, host, port)
        if not no_open:
            webbrowser.open(f"http://{host}:{port}/")
        process.wait()
    except KeyboardInterrupt:
        print("\nInterrupted; shutting down studio server...")
        raise typer.Exit(code=0) from None
    finally:
        _terminate_process(process)

    sys.exit(process.returncode)