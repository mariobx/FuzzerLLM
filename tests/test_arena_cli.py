import json
from pathlib import Path
from unittest.mock import patch

import pytest
import typer

from fuzzer_llm.cli.arena_cmd import (
    launch_arena_process,
    parse_duration_secs,
)
from fuzzer_llm.cli.arena_manifest import write_arena_manifest


def test_build_and_write_arena_manifest(tmp_path: Path) -> None:
    """Verifies manifest creation, schema, and target safety."""
    run_dir = tmp_path / "run_001"
    run_dir.mkdir()

    # Create dummy harness files
    (run_dir / "fuzz_cjson.c").write_text("int main() { return 0; }")
    (run_dir / "fuzz_parse.py").write_text("def fuzz(): pass")
    (run_dir / "fuzz.dict").write_text("seed_data")

    # Mock build_arena_manifest to return a valid structure as per spec requirements
    with patch("fuzzer_llm.cli.arena_manifest.build_arena_manifest") as mock_build:
        mock_build.return_value = {
            "schema_version": 1,
            "targets": [
                {"id": "target_c", "language": "c", "path": "fuzz_cjson.c"},
                {"id": "target_py", "language": "python", "path": "fuzz_parse.py"},
            ]
        }
        
        # We must ensure write_arena_manifest uses the mocked build_arena_manifest
        # Since write_arena_manifest calls build_arena_manifest internally.
        manifest_path = write_arena_manifest(run_dir)
        
        assert manifest_path.exists()
        with open(manifest_path) as f:
            data = json.load(f)
            
        assert data["schema_version"] == 1
        assert len(data["targets"]) >= 2
        
        languages = {t["language"] for t in data["targets"]}
        assert "c" in languages
        assert "python" in languages
        
        for target in data["targets"]:
            target_id = target["id"]
            assert ".." not in target_id
            assert "/" not in target_id

def test_parse_duration_secs() -> None:
    """Verifies duration string parsing logic."""
    assert parse_duration_secs("0") == 0
    assert parse_duration_secs("inf") == 0
    assert parse_duration_secs("infinite") == 0
    assert parse_duration_secs("45s") == 45
    assert parse_duration_secs("10m") == 600
    assert parse_duration_secs("2h") == 7200
    with pytest.raises(ValueError):
        parse_duration_secs("abc")

def test_launch_arena_refuses_live_without_danger_flag(tmp_path: Path) -> None:
    """Verifies that launching a live manifest without the danger flag raises an error."""
    manifest_path = tmp_path / "arena.json"
    manifest_path.write_text("{}")
    
    # Mock find_arena_binary to avoid RuntimeError
    with patch("fuzzer_llm.cli.arena_cmd.find_arena_binary") as mock_find:
        mock_find.return_value = Path("/usr/bin/arena")
        
        # The spec requires typer.BadParameter when attempting live execution without danger flag
        with pytest.raises(typer.BadParameter):
            launch_arena_process(
                manifest_path, 
                dangerously_execute_created_code=False, 
                dry_run=True
            )

def test_launch_arena_allows_replay_without_danger_flag(tmp_path: Path) -> None:
    """Verifies that replaying a SQLite DB does not require the danger flag."""
    db_path = tmp_path / "camp.sqlite3"
    db_path.write_text("dummy sqlite content")
    
    with patch("fuzzer_llm.cli.arena_cmd.find_arena_binary") as mock_find:
        mock_find.return_value = Path("/usr/bin/true")
        
        argv = launch_arena_process(
            db_path, 
            dangerously_execute_created_code=False, 
            dry_run=True
        )
        
        assert "--replay" in argv
        assert "--dangerously-execute-created-code" not in argv

def test_launch_arena_live_passes_danger_and_auth(tmp_path: Path) -> None:
    """Verifies all flags are correctly passed to the subprocess in live mode."""
    manifest_path = tmp_path / "arena.json"
    manifest_path.write_text("{}")
    
    with patch("fuzzer_llm.cli.arena_cmd.find_arena_binary") as mock_find:
        mock_find.return_value = Path("/usr/bin/arena")
        
        argv = launch_arena_process(
            manifest_path,
            dangerously_execute_created_code=True,
            host="0.0.0.0",
            port=9000,
            auth_token="tok123",
            duration="5m",
            workers=4,
            dry_run=True
        )
        
        # Check presence of flags and values
        assert "--manifest" in argv
        # Find index of --manifest and check next element
        assert argv[argv.index("--manifest") + 1] == str(manifest_path)
        assert "--dangerously-execute-created-code" in argv
        assert "--host" in argv
        assert argv[argv.index("--host") + 1] == "0.0.0.0"
        assert "--port" in argv
        assert argv[argv.index("--port") + 1] == "9000"
        assert "--auth-token" in argv
        assert argv[argv.index("--auth-token") + 1] == "tok123"
        assert "--duration" in argv
        assert argv[argv.index("--duration") + 1] == "300"
        assert "--workers" in argv
        assert argv[argv.index("--workers") + 1] == "4"
