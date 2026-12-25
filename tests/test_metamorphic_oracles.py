"""Tests for M239 Differential & Metamorphic Oracle Synthesizer + CLI."""

from __future__ import annotations

import ast
import json
import textwrap
from pathlib import Path

from typer.testing import CliRunner

from fuzzer_llm.cli.app import app
from fuzzer_llm.oracles.metamorphic import (
    discover_oracle_candidates,
    synthesize_oracle_pack,
)


def test_discover_round_trip_idempotence_and_differential_python(tmp_path: Path) -> None:
    """Discover round_trip, idempotence, and differential candidates from a Python file."""
    codec = tmp_path / "codec.py"
    codec.write_text(
        textwrap.dedent(
            """\
            def encode_frame(x):
                return x

            def decode_frame(x):
                return x

            def normalize_header(s):
                return s

            def parse_fast(b):
                return b

            def parse_slow(b):
                return b
            """
        ),
        encoding="utf-8",
    )

    candidates = discover_oracle_candidates(tmp_path)
    kinds = {c.oracle_kind for c in candidates}

    assert "round_trip" in kinds, f"round_trip not found; got {kinds}"
    assert "idempotence" in kinds, f"idempotence not found; got {kinds}"
    assert "differential" in kinds, f"differential not found; got {kinds}"

    rt = next(c for c in candidates if c.oracle_kind == "round_trip")
    assert rt.primary_func in ("encode_frame", "decode_frame")
    assert rt.partner_func in ("encode_frame", "decode_frame")
    assert rt.primary_func != rt.partner_func

    idem = next(c for c in candidates if c.oracle_kind == "idempotence")
    assert idem.primary_func == "normalize_header"

    diff = next(c for c in candidates if c.oracle_kind == "differential")
    assert diff.primary_func in ("parse_fast", "parse_slow")
    assert diff.partner_func in ("parse_fast", "parse_slow")
    assert diff.primary_func != diff.partner_func


def test_multi_language_discovery_and_synthesis(tmp_path: Path) -> None:
    """Discover candidates across 5 languages and synthesize a valid oracle pack."""
    # Python
    (tmp_path / "codec.py").write_text(
        textwrap.dedent(
            """\
            def encode_frame(x):
                return x

            def decode_frame(x):
                return x
            """
        ),
        encoding="utf-8",
    )

    # C
    (tmp_path / "codec.c").write_text(
        textwrap.dedent(
            """\
            #include <stdint.h>
            uint8_t encode_pkt(const uint8_t *in, size_t len);
            uint8_t decode_pkt(const uint8_t *in, size_t len);
            """
        ),
        encoding="utf-8",
    )

    # Go
    (tmp_path / "codec.go").write_text(
        textwrap.dedent(
            """\
            package codec

            func MarshalMsg(m *Msg) ([]byte, error) {
                return nil, nil
            }

            func UnmarshalMsg(b []byte) (*Msg, error) {
                return nil, nil
            }
            """
        ),
        encoding="utf-8",
    )

    # Rust
    (tmp_path / "codec.rs").write_text(
        textwrap.dedent(
            """\
            pub fn compress_buf(data: &[u8]) -> Vec<u8> {
                data.to_vec()
            }

            pub fn decompress_buf(data: &[u8]) -> Vec<u8> {
                data.to_vec()
            }
            """
        ),
        encoding="utf-8",
    )

    # JavaScript
    (tmp_path / "codec.js").write_text(
        textwrap.dedent(
            """\
            function serializeDoc(doc) {
                return JSON.stringify(doc);
            }

            function deserializeDoc(s) {
                return JSON.parse(s);
            }
            """
        ),
        encoding="utf-8",
    )

    out_dir = tmp_path / "out"
    harnesses = synthesize_oracle_pack(
        tmp_path,
        out_dir,
        max_harnesses=10,
        module_import="demo_pkg",
    )

    assert len(harnesses) >= 4, f"expected >=4 harnesses, got {len(harnesses)}"

    manifest_path = out_dir / "oracle_manifest.json"
    assert manifest_path.exists(), "oracle_manifest.json was not created"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert isinstance(manifest, (list, dict)), "manifest must be valid JSON"

    for h in harnesses:
        if h.language == "python":
            ast.parse(h.code)  # raises SyntaxError if invalid


def test_oracle_cli_json_output(tmp_path: Path) -> None:
    """CLI `oracle` subcommand emits valid JSON with at least one candidate."""
    (tmp_path / "codec.py").write_text(
        textwrap.dedent(
            """\
            def encode_x(x):
                return x

            def decode_x(x):
                return x
            """
        ),
        encoding="utf-8",
    )

    runner = CliRunner()
    result = runner.invoke(app, ["oracle", "--json-output", str(tmp_path)])

    assert result.exit_code == 0, f"CLI failed: {result.output}"

    data = json.loads(result.output)
    if isinstance(data, dict):
        candidates = data.get("candidates", data.get("oracles", []))
    else:
        candidates = data

    assert len(candidates) >= 1, f"expected >=1 candidate in JSON, got {len(candidates)}"
