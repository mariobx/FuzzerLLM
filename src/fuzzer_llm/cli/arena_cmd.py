import json
import os
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import typer

from fuzzer_llm.cli.arena_manifest import write_arena_manifest

app = typer.Typer()

# Module-level singletons to satisfy B008 (avoiding function calls in parameter defaults)
ARG_TARGET_PATH = typer.Argument(..., help="Path to a directory, manifest, or SQLite DB.")
OPT_SOURCE_ROOT = typer.Option(None, "--source-root", help="Root of the source code.")
OPT_DANGEROUS = typer.Option(
    False, "--dangerously-execute-created-code", help="Allow execution of generated code."
)
OPT_HOST = typer.Option("127.0.0.1", help="Host address.")
OPT_PORT = typer.Option(8787, "--port", help="Port number.")
OPT_AUTH_TOKEN = typer.Option(None, "--auth-token", help="Authentication token.")
OPT_DURATION = typer.Option("10m", "--duration", help="Duration (e.g. 10m, 1h, inf).")
OPT_WORKERS = typer.Option(0, "--workers", help="Number of worker threads.")
OPT_MEM_LIMIT = typer.Option(2048, "--mem-limit-mb", help="Memory limit in MB.")
OPT_AUTOSTART = typer.Option(False, "--autostart", help="Automatically start the fuzzer.")
OPT_DRY_RUN = typer.Option(False, "--dry-run", help="Print command without executing.")
OPT_DB_PATH = typer.Option(None, "--db", help="Path to a SQLite database for the arena.")
OPT_BUILD = typer.Option(
    False,
    "--build",
    help="Build Arena web UI and Rust release binaries before launching "
    "(or exit if no target_path is needed).",
)
OPT_WATCH = typer.Option(
    [],
    "--watch",
    help="Directory to watch and ingest into the Arena target queue (repeatable).",
)

# Arena queue subcommand singletons
ARENA_TOKEN_ENV = "FUZZERLLM_ARENA_TOKEN"
QUEUE_ACTIONS: tuple[str, ...] = ("add", "list", "policy")
QUEUE_MODES: tuple[str, ...] = ("fair_time_slice", "ucb1_adaptive", "manual_pin")
QUEUE_ROUTE = "/api/v1/queue"
QUEUE_SOURCES_ROUTE = "/api/v1/queue/sources"
QUEUE_POLICY_ROUTE = "/api/v1/queue/policy"
REQUEST_TIMEOUT_SECS = 10

ARG_QUEUE_ACTION = typer.Argument(..., help="Queue action: add, list, or policy.")
ARG_QUEUE_PATH = typer.Argument(
    None, help="Directory or manifest to add to the queue (required for add)."
)
OPT_ARENA_URL = typer.Option(
    "http://127.0.0.1:8787", "--arena-url", help="Base URL of the running Arena server."
)
OPT_QUEUE_LABEL = typer.Option(None, "--label", help="Optional display label for the source.")
OPT_QUEUE_WATCH = typer.Option(
    False, "--watch/--no-watch", help="Watch the added source directory for new files."
)
OPT_QUEUE_MODE = typer.Option(
    None,
    "--mode",
    help="Scheduling policy: fair_time_slice, ucb1_adaptive, or manual_pin (required for policy).",
)
OPT_BUILD_CONCURRENCY = typer.Option(
    None, "--build-concurrency", help="Maximum number of parallel builds (positive integer)."
)
OPT_QUEUE_AUTH_TOKEN = typer.Option(
    None,
    "--auth-token",
    envvar=ARENA_TOKEN_ENV,
    help="Bearer token for the Arena API.",
)


def _find_binary_in_repo(candidate_root: Path, binary_name: str) -> Path | None:
    """
    Searches ``candidate_root / arena / target / mode / binary_name`` for
    ``mode`` in ``("release", "debug")`` and returns the first existing file.
    """
    for mode in ("release", "debug"):
        local_bin = candidate_root / "arena" / "target" / mode / binary_name
        if local_bin.exists() and local_bin.is_file():
            return local_bin
    return None


def find_arena_binary(repo_root: Path | None = None) -> Path | None:
    """
    Locates the fuzzerllm-arena binary using a prioritized search strategy.
    """
    # 1. Environment Variable
    env_bin = os.environ.get("FUZZERLLM_ARENA_BIN")
    if env_bin:
        p = Path(env_bin)
        if p.exists() and p.is_file():
            return p

    # 2. System PATH
    system_bin = shutil.which("fuzzerllm-arena")
    if system_bin:
        return Path(system_bin)

    # 3. & 4. Local Repo Paths
    if repo_root is not None:
        return _find_binary_in_repo(repo_root, "fuzzerllm-arena")

    # Automatic fallback roots when repo_root is not provided.
    for candidate_root in (Path(__file__).resolve().parents[3], Path.cwd()):
        found = _find_binary_in_repo(candidate_root, "fuzzerllm-arena")
        if found is not None:
            return found

    return None


def find_agent_binary(repo_root: Path | None = None) -> Path | None:
    """
    Locates the arena-agent binary using the same prioritized search strategy
    as :func:`find_arena_binary`.
    """
    # 1. Environment Variable
    env_bin = os.environ.get("FUZZERLLM_AGENT_BIN")
    if env_bin:
        p = Path(env_bin)
        if p.exists() and p.is_file():
            return p

    # 2. System PATH
    system_bin = shutil.which("arena-agent")
    if system_bin:
        return Path(system_bin)

    # 3. & 4. Local Repo Paths
    if repo_root is not None:
        return _find_binary_in_repo(repo_root, "arena-agent")

    # Automatic fallback roots when repo_root is not provided.
    for candidate_root in (Path(__file__).resolve().parents[3], Path.cwd()):
        found = _find_binary_in_repo(candidate_root, "arena-agent")
        if found is not None:
            return found

    return None


def parse_duration_secs(raw: str) -> int:
    """
    Parses duration strings like '10m', '2h', '45s', 'inf' into integer seconds.
    'inf' or 'infinite' returns 0.
    """
    s = raw.strip().lower()
    if s in ("inf", "infinite"):
        return 0

    try:
        if s.endswith("m"):
            return int(s[:-1]) * 60
        if s.endswith("h"):
            return int(s[:-1]) * 3600
        if s.endswith("s"):
            return int(s[:-1])
        # Fallback to pure integer
        return int(s)
    except ValueError as err:
        raise ValueError(f"Invalid duration format: {raw}") from err


def build_arena_binaries(repo_root: Path | None = None, *, skip_web: bool = False) -> int:
    """
    Builds the Arena web UI and Rust release binaries via ``scripts/build_arena.sh``.

    Returns the script's exit code. Raises :class:`FileNotFoundError` if the
    build script is missing.
    """
    root = repo_root or Path(__file__).resolve().parents[3]
    script = root / "scripts" / "build_arena.sh"
    if not script.exists():
        raise FileNotFoundError(f"Build script not found: {script}")

    argv = ["bash", str(script)]
    if skip_web:
        argv.append("--skip-web")

    result = subprocess.run(argv)
    return result.returncode


def launch_arena_process(
    target_path: Path,
    *,
    dangerously_execute_created_code: bool,
    host: str = "127.0.0.1",
    port: int = 8787,
    auth_token: str | None = None,
    duration: str = "10m",
    workers: int = 0,
    mem_limit_mb: int = 2048,
    source_root: Path | None = None,
    autostart: bool = False,
    dry_run: bool = False,
    db_path: Path | None = None,
    watch_dirs: list[Path] | None = None,
) -> list[str]:
    """
    Constructs the command line arguments and executes the arena binary.
    """
    bin_path = find_arena_binary()
    if not bin_path:
        raise RuntimeError("Arena binary not found. Run build command first.")

    # Replay Mode Detection
    is_replay = target_path.suffix in {".sqlite3", ".sqlite", ".db"}

    if is_replay:
        argv = [
            str(bin_path),
            "--replay",
            str(target_path),
            "--host",
            host,
            "--port",
            str(port),
        ]
    else:
        # Live Mode
        if not dangerously_execute_created_code:
            raise typer.BadParameter(
                "Live Arena execution requires --dangerously-execute-created-code "
                "(or pass an .sqlite3 DB for read-only replay)."
            )

        if target_path.is_dir():
            # Ensure manifest exists
            write_arena_manifest(target_path, source_root=source_root)
            manifest_path = target_path / "arena_manifest.json"
        else:
            # Assume target_path is the manifest itself
            manifest_path = target_path

        duration_secs = parse_duration_secs(duration)

        argv = [
            str(bin_path),
            "--manifest",
            str(manifest_path),
            "--dangerously-execute-created-code",
            "--host",
            host,
            "--port",
            str(port),
            "--duration",
            str(duration_secs),
            "--workers",
            str(workers),
            "--mem-limit-mb",
            str(mem_limit_mb),
        ]

        if auth_token:
            argv.extend(["--auth-token", auth_token])
        if autostart:
            argv.append("--autostart")
        if db_path is not None:
            argv.extend(["--db", str(db_path)])
        if watch_dirs:
            for watch_dir in watch_dirs:
                argv.extend(["--watch", str(watch_dir)])

    if dry_run:
        return argv

    try:
        subprocess.run(argv, check=True)
    except subprocess.CalledProcessError as e:
        sys.exit(e.returncode)
    except KeyboardInterrupt:
        # Forward SIGINT cleanly
        sys.exit(130)

    return []


@app.command(name="arena")
def arena_command(
    target_path: Path = ARG_TARGET_PATH,
    source_root: Path | None = OPT_SOURCE_ROOT,
    dangerously_execute_created_code: bool = OPT_DANGEROUS,
    host: str = OPT_HOST,
    port: int = OPT_PORT,
    auth_token: str | None = OPT_AUTH_TOKEN,
    duration: str = OPT_DURATION,
    workers: int = OPT_WORKERS,
    mem_limit_mb: int = OPT_MEM_LIMIT,
    autostart: bool = OPT_AUTOSTART,
    dry_run: bool = OPT_DRY_RUN,
    db_path: Path | None = OPT_DB_PATH,
    build: bool = OPT_BUILD,
    watch: list[Path] = OPT_WATCH,
) -> None:
    """
    Launch the FuzzerLLM Arena server.
    """
    # 1. Build Gate (runs before the safety check so builds can proceed without a target)
    if build:
        rc = build_arena_binaries()
        if rc != 0:
            raise typer.Exit(code=rc)

    # 2. Safety Gate Check (Must run before binary lookup to ensure immediate refusal)
    is_replay = target_path.suffix in {".sqlite3", ".sqlite", ".db"}
    if not is_replay and not dangerously_execute_created_code:
        raise typer.BadParameter(
            "Live Arena execution requires --dangerously-execute-created-code "
            "(or pass an .sqlite3 DB for read-only replay)."
        )

    # 3. Binary Lookup
    bin_path = find_arena_binary()
    if bin_path is None:
        typer.secho(
            "Error: fuzzerllm-arena binary not found.",
            fg=typer.colors.RED,
            err=True,
        )
        typer.echo("Please build the arena component:")
        typer.echo("  cd arena && cargo build --release --bin fuzzerllm-arena")
        raise typer.Exit(code=1)

    launch_arena_process(
        target_path=target_path,
        dangerously_execute_created_code=dangerously_execute_created_code,
        host=host,
        port=port,
        auth_token=auth_token,
        duration=duration,
        workers=workers,
        mem_limit_mb=mem_limit_mb,
        source_root=source_root,
        autostart=autostart,
        dry_run=dry_run,
        db_path=db_path,
        watch_dirs=watch,
    )


def _arena_request(
    method: str,
    base_url: str,
    route: str,
    token: str | None,
    payload: dict[str, Any] | None = None,
) -> Any:
    """
    Sends a JSON request to the Arena HTTP API using stdlib urllib and returns the decoded body.
    """
    if not base_url.startswith(("http://", "https://")):
        raise typer.BadParameter("--arena-url must start with http:// or https://.")

    url = base_url.rstrip("/") + route
    headers: dict[str, str] = {"Accept": "application/json"}
    data: bytes | None = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"

    request = urllib.request.Request(url, data=data, method=method, headers=headers)

    try:
        with urllib.request.urlopen(request, timeout=REQUEST_TIMEOUT_SECS) as response:
            body = response.read().decode("utf-8")
    except urllib.error.HTTPError as err:
        detail = err.read().decode("utf-8", errors="replace").strip()
        typer.secho(
            f"Error: Arena returned HTTP {err.code} for {method} {route}.",
            fg=typer.colors.RED,
            err=True,
        )
        if detail:
            typer.echo(detail, err=True)
        raise typer.Exit(code=1) from err
    except (urllib.error.URLError, TimeoutError) as err:
        typer.secho(
            f"Error: could not reach Arena at {base_url}: {err}",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=1) from err

    if not body.strip():
        return {}

    try:
        return json.loads(body)
    except json.JSONDecodeError as err:
        typer.secho(
            "Error: Arena returned a non-JSON response.",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=1) from err


def _render_sources_table(sources: list[dict[str, Any]]) -> str:
    """
    Renders queue sources as a fixed-width plain text table.
    """
    headers = ["LABEL", "PATH", "WATCH"]
    rows: list[list[str]] = []
    for src in sources:
        rows.append(
            [
                str(src.get("label", "")),
                str(src.get("path", "")),
                "yes" if src.get("watch") is True else "no",
            ]
        )

    widths = [
        max([len(headers[i])] + [len(row[i]) for row in rows]) for i in range(len(headers))
    ]

    def _format(cells: list[str]) -> str:
        return "  ".join(cell.ljust(widths[i]) for i, cell in enumerate(cells)).rstrip()

    lines = [_format(headers)]
    lines.extend(_format(row) for row in rows)
    return "\n".join(lines)


@app.command(name="arena-queue")
def arena_queue_command(
    action: str = ARG_QUEUE_ACTION,
    path: Path | None = ARG_QUEUE_PATH,
    arena_url: str = OPT_ARENA_URL,
    label: str | None = OPT_QUEUE_LABEL,
    watch: bool = OPT_QUEUE_WATCH,
    mode: str | None = OPT_QUEUE_MODE,
    build_concurrency: int | None = OPT_BUILD_CONCURRENCY,
    auth_token: str | None = OPT_QUEUE_AUTH_TOKEN,
) -> None:
    """
    Manage the Arena target queue: add sources, list them, or set the scheduling policy.
    """
    if action not in QUEUE_ACTIONS:
        raise typer.BadParameter(
            f"Unknown action '{action}'. Choose one of: {', '.join(QUEUE_ACTIONS)}."
        )

    if action == "add":
        if path is None:
            raise typer.BadParameter("The add action requires a PATH argument.")
        payload: dict[str, Any] = {
            "path": str(path.expanduser().resolve()),
            "watch": watch,
        }
        if label:
            payload["label"] = label
        response = _arena_request("POST", arena_url, QUEUE_SOURCES_ROUTE, auth_token, payload)
        typer.echo(json.dumps(response, indent=2, sort_keys=True))
        return

    if action == "list":
        response = _arena_request("GET", arena_url, QUEUE_ROUTE, auth_token)
        sources = response.get("sources") if isinstance(response, dict) else None
        if isinstance(sources, list) and all(isinstance(s, dict) for s in sources):
            if sources:
                typer.echo(_render_sources_table(sources))
            else:
                typer.echo("No queue sources configured.")
        else:
            typer.echo(json.dumps(response, indent=2, sort_keys=True))
        return

    # action == "policy"
    if mode is None:
        raise typer.BadParameter(
            f"The policy action requires --mode (one of: {', '.join(QUEUE_MODES)})."
        )
    if mode not in QUEUE_MODES:
        raise typer.BadParameter(
            f"Unknown mode '{mode}'. Choose one of: {', '.join(QUEUE_MODES)}."
        )
    policy_payload: dict[str, Any] = {"mode": mode}
    if build_concurrency is not None:
        if build_concurrency < 1:
            raise typer.BadParameter("--build-concurrency must be a positive integer.")
        policy_payload["build_concurrency"] = build_concurrency

    response = _arena_request("PUT", arena_url, QUEUE_POLICY_ROUTE, auth_token, policy_payload)
    typer.echo(json.dumps(response, indent=2, sort_keys=True))
