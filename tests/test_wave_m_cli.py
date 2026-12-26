"""Integration tests for Wave M CLI subcommands."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from fuzzer_llm.cli.app import app

runner = CliRunner()


@pytest.fixture()
def empty_oss_fuzz_dir(tmp_path: Path) -> Path:
    """Create a minimal but invalid OSS-Fuzz project directory."""
    proj = tmp_path / "project"
    proj.mkdir()
    (proj / "Dockerfile").write_text("FROM gcr.io/oss-fuzz-base/base-builder\n")
    (proj / "project.yaml").write_text("homepage: \"http://example.com\"\n")
    return proj


@pytest.fixture()
def mixed_corpus_dir(tmp_path: Path) -> Path:
    """Create a corpus directory with .json and .png files."""
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "a.json").write_text('{"key": 1}')
    (corpus / "b.json").write_text('{"key": 2}')
    (corpus / "c.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)
    return corpus


@pytest.fixture()
def c_source_file(tmp_path: Path) -> Path:
    """Create a simple C source file with boundary-relevant patterns."""
    src = tmp_path / "target.c"
    src.write_text(
        '#include <string.h>\n'
        '#include <stdlib.h>\n'
        'int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n'
        '    if (size > 1024) return 0;\n'
        '    char buf[64];\n'
        '    memcpy(buf, data, size < 64 ? size : 64);\n'
        '    int val = atoi((char *)data);\n'
        '    return 0;\n'
        '}\n'
    )
    return src


class TestLintOssFuzz:
    """Tests for the lint-oss-fuzz subcommand."""

    def test_empty_dir_strict_exits_1(self, empty_oss_fuzz_dir: Path) -> None:
        result = runner.invoke(
            app, ["lint-oss-fuzz", str(empty_oss_fuzz_dir), "--strict"]
        )
        assert result.exit_code == 1, f"Expected exit 1, got {result.exit_code}"
        output = json.loads(result.output)
        assert output["error_count"] >= 3


class TestSniffCorpus:
    """Tests for the sniff-corpus subcommand."""

    def test_mixed_corpus_reports_json_and_png(self, mixed_corpus_dir: Path) -> None:
        result = runner.invoke(app, ["sniff-corpus", str(mixed_corpus_dir)])
        assert result.exit_code == 0, f"Expected exit 0, got {result.exit_code}"
        output = json.loads(result.output)
        protocols = output["protocols"]
        assert "json" in protocols
        assert "png" in protocols
        assert protocols["json"] >= 2
        assert protocols["png"] >= 1


class TestGenBoundarySeeds:
    """Tests for the gen-boundary-seeds subcommand."""

    def test_c_file_generates_seeds(self, c_source_file: Path, tmp_path: Path) -> None:
        out_dir = tmp_path / "seeds_out"
        result = runner.invoke(
            app,
            [
                "gen-boundary-seeds",
                str(c_source_file),
                "--language", "c",
                "--out-dir", str(out_dir),
            ],
        )
        assert result.exit_code == 0, f"Expected exit 0, got {result.exit_code}\n{result.output}"
        output = json.loads(result.output)
        assert output["seeds_count"] >= 1
        seed_file = out_dir / "seed_000.bin"
        assert seed_file.exists(), f"Expected {seed_file} to exist"
        assert any(p.stat().st_size > 0 for p in out_dir.glob("seed_*.bin"))
