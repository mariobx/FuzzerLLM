"""M740: Self-fuzzing & E2E verification for Wave AG M738/M739."""

from __future__ import annotations

import contextlib
import json
import os
from pathlib import Path

from typer.testing import CliRunner

from fuzzer_llm.cli.app import app
from fuzzer_llm.ingestion.function_fuzzability import rank_directory_fuzzability


def _build_temp_dir(root: Path) -> Path:
    """Create a temp multi-language directory with known fuzz targets."""
    (root / "parser.rs").write_text(
        "pub fn parse_tlv_frame(data: &[u8]) -> Result<(), ()> { Ok(()) }\n"
    )
    (root / "net.rs").write_text(
        "fn connect_socket_server(host: &str, port: u16) {}\n"
    )
    (root / "helper.py").write_text(
        "def decode_json_header(raw: bytes):\n    pass\n"
    )
    (root / "test_mod.py").write_text(
        "def test_something():\n    pass\n"
    )
    # Escaping symlink pointing outside root
    link = root / "escape.py"
    with contextlib.suppress(OSError):
        os.symlink("/etc/passwd", str(link))
    return root


def test_fuzzability_ranks_parser_above_io_and_tests(tmp_path: Path) -> None:
    """Parser/decode functions rank high; socket/test helpers rank lower."""
    root = _build_temp_dir(tmp_path)
    result = rank_directory_fuzzability(root, top_k=20)

    # Escaping symlink must be excluded from candidates
    scanned_paths = {c["file_path"] for c in result["candidates"]}
    assert not any("escape" in p for p in scanned_paths), "escaping symlink leaked"

    # Find ranked entries by function name
    by_name: dict[str, dict] = {c["function_name"]: c for c in result["candidates"]}

    # parse_tlv_frame and decode_json_header should be top fuzzability candidates
    assert "parse_tlv_frame" in by_name, "parse_tlv_frame not found"
    assert "decode_json_header" in by_name, "decode_json_header not found"
    top2 = {by_name["parse_tlv_frame"]["function_name"], by_name["decode_json_header"]["function_name"]}
    first_two = {result["candidates"][0]["function_name"], result["candidates"][1]["function_name"]}
    assert top2 == first_two or (
        by_name["parse_tlv_frame"]["harness_effort"] == "low"
        and by_name["decode_json_header"]["harness_effort"] == "low"
    )

    # connect_socket_server / test_something rank lower
    if "connect_socket_server" in by_name:
        assert by_name["connect_socket_server"]["fuzzability_score"] < (
            by_name["parse_tlv_frame"]["fuzzability_score"]
        )
    if "test_something" in by_name:
        assert by_name["test_something"]["fuzzability_score"] < (
            by_name["decode_json_header"]["fuzzability_score"]
        )


def test_fuzzability_on_real_fuzzerllm_verification_dir_and_missing_dir(
    tmp_path: Path,
) -> None:
    """rank_directory_fuzzability works on real dir and handles missing dirs."""
    verification_dir = Path("src/fuzzer_llm/verification")
    if verification_dir.is_dir():
        r1 = rank_directory_fuzzability(verification_dir, top_k=10)
        assert r1["files_scanned"] > 0
        assert r1["functions_analyzed"] > 0
        # Deterministic output on repeat call
        r2 = rank_directory_fuzzability(verification_dir, top_k=10)
        assert r1 == r2

    # Missing directory never raises
    missing = tmp_path / "does_not_exist_xyz"
    result = rank_directory_fuzzability(missing, top_k=5)
    assert isinstance(result, dict)
    assert "candidates" in result


def test_rank_fuzzability_cli_json(tmp_path: Path) -> None:
    """CLI rank-fuzzability command produces valid JSON with candidates key."""
    (tmp_path / "lib.py").write_text(
        "def parse_header(data: bytes) -> dict:\n    return {}\n"
    )
    runner = CliRunner()
    result = runner.invoke(app, ["rank-fuzzability", str(tmp_path), "--top-k", "5", "--json"])
    assert result.exit_code == 0, f"CLI failed: {result.output}"
    payload = json.loads(result.output)
    assert "candidates" in payload