"""Tests for M460 (`fuzzerllm studio`) and M461 (`--visualize` / `--legacy-visualizer`).

All tests are offline and deterministic: the arena binary lookup and
subprocess execution are replaced with fakes, so no real binary is run.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

import pytest
from typer.testing import CliRunner

from fuzzer_llm.cli import studio_cmd
from fuzzer_llm.cli.app import app
from fuzzer_llm.visualizer.server import create_app

runner = CliRunner()

# Wide, colourless terminal so Rich/Typer help output does not wrap flag names.
HELP_ENV = {"COLUMNS": "200", "NO_COLOR": "1", "TERM": "dumb"}

FAKE_ARENA = Path("/fake/fuzzerllm-arena")


class _PopenRecorder:
    """Records argv lists passed to a faked ``subprocess.Popen``."""

    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    def __call__(self, argv, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003
        self.calls.append([str(a) for a in argv])
        proc = MagicMock()
        proc.poll.return_value = None
        proc.wait.return_value = 0
        proc.returncode = 0
        return proc


@pytest.fixture
def popen_recorder(monkeypatch: pytest.MonkeyPatch) -> _PopenRecorder:
    rec = _PopenRecorder()
    monkeypatch.setattr(studio_cmd.subprocess, "Popen", rec)
    return rec


@pytest.fixture
def arena_found(monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(
        studio_cmd, "find_arena_binary", lambda *args, **kwargs: FAKE_ARENA
    )
    return FAKE_ARENA


@pytest.fixture
def arena_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        studio_cmd, "find_arena_binary", lambda *args, **kwargs: None
    )


@pytest.fixture(autouse=True)
def _no_health_or_browser(monkeypatch: pytest.MonkeyPatch) -> None:
    """Prevent real health-check polling and browser opening in all tests."""
    monkeypatch.setattr(studio_cmd, "_wait_for_health", lambda *a, **kw: True)
    monkeypatch.setattr(studio_cmd.webbrowser, "open", lambda *a, **kw: True)


def _argv_of(recorder: _PopenRecorder) -> list[str]:
    assert len(recorder.calls) == 1, f"expected one Popen call, got {recorder.calls}"
    return recorder.calls[0]


# ---------------------------------------------------------------------------
# 1. Registration
# ---------------------------------------------------------------------------


def test_studio_is_registered_and_help_lists_key_options() -> None:
    result = runner.invoke(app, ["studio", "--help"], env=HELP_ENV)

    assert result.exit_code == 0, result.output
    assert "--dangerously-execute-created-code" in result.output
    assert "--mode" in result.output
    assert "--host" in result.output
    assert "--port" in result.output
    assert "--watch" in result.output


# ---------------------------------------------------------------------------
# 2. Safe Create-mode default (--no-open succeeds without dangerous flag)
# ---------------------------------------------------------------------------


def test_studio_default_is_safe_and_passes_studio_flag(
    arena_found: Path, popen_recorder: _PopenRecorder
) -> None:
    result = runner.invoke(app, ["studio", "--no-open"], env=HELP_ENV)

    assert result.exit_code == 0, result.output
    argv = _argv_of(popen_recorder)
    assert str(arena_found) in argv[0]
    assert "--studio" in argv
    assert "create" in argv
    assert "--dangerously-execute-created-code" not in argv


# ---------------------------------------------------------------------------
# 3. Dangerous opt-in plus watch directory
# ---------------------------------------------------------------------------


def test_studio_dangerous_flag_and_watch_dir_are_forwarded(
    arena_found: Path, popen_recorder: _PopenRecorder, tmp_path: Path
) -> None:
    watch_dir = tmp_path / "watch"
    watch_dir.mkdir()

    result = runner.invoke(
        app,
        [
            "studio",
            "--dangerously-execute-created-code",
            "--watch",
            str(watch_dir),
            "--no-open",
        ],
        env=HELP_ENV,
    )

    assert result.exit_code == 0, result.output
    argv = _argv_of(popen_recorder)
    assert "--dangerously-execute-created-code" in argv
    watch_idx = argv.index("--watch")
    assert argv[watch_idx + 1] == str(watch_dir)


# ---------------------------------------------------------------------------
# 4. Missing arena binary
# ---------------------------------------------------------------------------


def test_studio_missing_binary_fails_with_build_hint(
    arena_missing: None, popen_recorder: _PopenRecorder
) -> None:
    result = runner.invoke(app, ["studio"], env=HELP_ENV)

    assert result.exit_code != 0
    combined = (result.output + (result.stderr or "")).lower()
    assert "build" in combined
    # Must not attempt to execute anything when the binary is absent.
    assert popen_recorder.calls == []


# ---------------------------------------------------------------------------
# 5. rank --help
# ---------------------------------------------------------------------------


def test_rank_help_shows_visualize_options() -> None:
    result = runner.invoke(app, ["rank", "--help"], env=HELP_ENV)

    assert result.exit_code == 0, result.output
    assert "--visualize" in result.output
    assert "--legacy-visualizer" in result.output
    assert "--host" in result.output
    assert "--port" in result.output


# ---------------------------------------------------------------------------
# 6. fuzz --help
# ---------------------------------------------------------------------------


def test_fuzz_help_shows_visualize_options() -> None:
    result = runner.invoke(app, ["fuzz", "--help"], env=HELP_ENV)

    assert result.exit_code == 0, result.output
    assert "--visualize" in result.output
    assert "--legacy-visualizer" in result.output


# ---------------------------------------------------------------------------
# 7. Legacy visualizer server still constructible with expected API routes
# ---------------------------------------------------------------------------


def test_legacy_visualizer_create_app_exposes_api_routes(tmp_path: Path) -> None:
    server_app = create_app(tmp_path)

    resources = [res.canonical for res in server_app.router.resources()]
    assert "/api/tabs" in resources
    assert "/api/ranking" in resources


def test_studio_watch_without_danger_flag_exits_2(tmp_path: Path) -> None:
    """--watch without --dangerously-execute-created-code must exit 2."""
    result = runner.invoke(
        app,
        ["studio", "--watch", str(tmp_path)],
        env=HELP_ENV,
    )
    assert result.exit_code == 2, (
        f"Expected exit code 2, got {result.exit_code}. Output: {result.output}"
    )
    assert "--dangerously-execute-created-code" in result.output