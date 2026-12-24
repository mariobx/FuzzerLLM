"""Resume helpers: run manifests, .last_run tokens, and completed-target lookup."""

from __future__ import annotations

import csv
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

_COMPLETED_STATUSES = {"completed", "filtered"}
_SECRET_FLAGS = frozenset({"--api-key"})


def redact_cli_args(cli_args: list[str]) -> list[str]:
    """Redact secret flag values (e.g. ``--api-key``) before persisting."""
    redacted: list[str] = []
    skip_next = False
    for arg in cli_args:
        if skip_next:
            redacted.append("<redacted>")
            skip_next = False
            continue
        if arg in _SECRET_FLAGS:
            redacted.append(arg)
            skip_next = True
            continue
        matched_prefix = next((f"{flag}=" for flag in _SECRET_FLAGS if arg.startswith(f"{flag}=")), None)
        if matched_prefix is not None:
            redacted.append(f"{matched_prefix}<redacted>")
            continue
        redacted.append(arg)
    return redacted


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> Path:
    """Write JSON to `path` atomically via a unique tmp file + os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(json.dumps(payload, indent=2, sort_keys=True))
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise
    return path


def save_run_manifest(run_root_dir: Path, manifest: dict[str, Any]) -> Path:
    """Atomically write `run_manifest.json` under `run_root_dir`."""
    return _atomic_write_json(run_root_dir / "run_manifest.json", manifest)


def load_run_manifest(run_root_dir: Path) -> dict[str, Any]:
    """Load `run_manifest.json` under `run_root_dir`.

    Raises FileNotFoundError if absent, ValueError on corrupt JSON or a
    top-level value that is not an object.
    """
    manifest_path = run_root_dir / "run_manifest.json"
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"run manifest must be a JSON object: {manifest_path}")  # noqa: TRY004
    return data


def save_last_run_tokens(
    output_dir: Path,
    run_root_dir: Path,
    cli_args: list[str] | None = None,
) -> Path:
    """Atomically write `output_dir/.last_run` pointing at the most recent run."""
    payload = {
        "run_dir": str(run_root_dir.resolve()),
        "cli_args": redact_cli_args(cli_args or []),
    }
    return _atomic_write_json(output_dir / ".last_run", payload)


def _list_run_dirs(output_dir: Path) -> list[Path]:
    """Return `run_*` directories under `output_dir`, newest-first."""
    if not output_dir.is_dir():
        return []
    candidates = [p for p in output_dir.iterdir() if p.is_dir() and p.name.startswith("run_")]
    candidates.sort(key=lambda p: (p.stat().st_mtime, p.name), reverse=True)
    return candidates


def _newest_run_dir(output_dir: Path) -> Path:
    newest = _list_run_dirs(output_dir)
    if not newest:
        raise FileNotFoundError(f"no run_* directories found under {output_dir}")
    return newest[0]


def resolve_resume_target(arg: str | None, output_dir: Path = Path("output")) -> Path:
    """Resolve a resume selector to a concrete run directory.

    - None / "" / "last": use `.last_run` token, falling back to newest run_*.
    - positive integer "N": the Nth newest run_* directory.
    - otherwise: an explicit directory path (must exist).
    """
    if arg is None or arg == "" or arg == "last":
        token_path = output_dir / ".last_run"
        if token_path.is_file():
            try:
                data = json.loads(token_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                raise ValueError(f"corrupt .last_run token: {token_path}") from exc
            run_dir = data.get("run_dir") if isinstance(data, dict) else None
            if isinstance(run_dir, str) and run_dir:
                candidate = Path(run_dir)
                if candidate.is_dir():
                    return candidate
        return _newest_run_dir(output_dir)

    if re.fullmatch(r"[1-9][0-9]*", arg):
        run_dirs = _list_run_dirs(output_dir)
        index = int(arg) - 1
        if index >= len(run_dirs):
            raise FileNotFoundError(
                f"requested run #{arg} but only {len(run_dirs)} run_* dir(s) exist in {output_dir}"
            )
        return run_dirs[index]

    explicit = Path(arg)
    if not explicit.is_dir():
        raise FileNotFoundError(f"run directory not found: {explicit}")
    return explicit


def get_completed_target_ids(csv_path: Path) -> set[str]:
    """Return target_ids with status 'completed' or 'filtered' in `csv_path`."""
    completed: set[str] = set()
    if not csv_path.is_file():
        return completed
    with csv_path.open(newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            status = (row.get("status") or "").strip()
            target_id = (row.get("target_id") or "").strip()
            if status in _COMPLETED_STATUSES and target_id:
                completed.add(target_id)
    return completed