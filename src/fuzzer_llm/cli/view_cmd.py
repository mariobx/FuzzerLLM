"""`view` command: launch the local visualizer for a run directory."""

from __future__ import annotations

import threading
import webbrowser
from pathlib import Path

import typer


def view_command(
    run_dir: Path = typer.Argument(  # noqa: B008
        ..., exists=True, file_okay=False, help="Run directory containing metadata_index.json."
    ),
    host: str = typer.Option("127.0.0.1", "--host"),
    port: int = typer.Option(8095, "--port"),
    keep_alive: bool = typer.Option(False, "--keep-alive"),
    no_open: bool = typer.Option(False, "--no-open"),
) -> None:
    """Serve the visualizer for `run_dir` and optionally open a browser."""
    # Lazy import keeps CLI startup fast; the visualizer pulls heavy deps.
    from fuzzer_llm.visualizer.server import run_visualizer_server

    if not no_open:
        browser_host = "127.0.0.1" if host == "0.0.0.0" else host
        url = f"http://{browser_host}:{port}"
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
        typer.echo(f"opening {url} in browser")

    typer.echo(f"visualizer serving {run_dir} on {host}:{port}"
               + (" (keep-alive)" if keep_alive else ""))
    run_visualizer_server(run_dir, host=host, port=port)