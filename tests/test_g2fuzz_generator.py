"""Live bwrap G2FUZZ seed-generator proof tests."""

from __future__ import annotations

import ast
import shutil
from pathlib import Path

import pytest

from fuzzer_llm.verification.g2fuzz_generator import (
    extract_literals_from_blockers,
    run_g2fuzz_boost,
    run_g2fuzz_generator_in_bwrap,
    shannon_entropy,
    synthesize_g2fuzz_script,
    validate_generator_script_ast,
)


def test_shannon_entropy_bounds() -> None:
    assert shannon_entropy(b"") == 0.0
    assert shannon_entropy(b"A" * 64) == 0.0
    assert shannon_entropy(bytes(range(256))) == pytest.approx(8.0, abs=0.01)


def test_extract_literals_from_blockers() -> None:
    blockers: list[dict[str, object]] = [
        {
            "file": "src/proto.c",
            "line": 42,
            "function": "parse_header",
            "reason": 'expected magic "MAGIC_HDR" and 0xdeadbeef',
            "literals": ["MAGIC_HDR"],
        }
    ]
    extracted = extract_literals_from_blockers(blockers)
    assert b"MAGIC_HDR" in extracted
    assert b"\xde\xad\xbe\xef" in extracted
    assert b"\xef\xbe\xad\xde" in extracted


def test_validate_generator_script_ast_blocks_unsafe_code() -> None:
    script = synthesize_g2fuzz_script("proto_target", [], max_seeds=4)
    ok, err = validate_generator_script_ast(script)
    assert ok is True
    assert err == ""
    ast.parse(script)

    unsafe_scripts = [
        "import socket\n",
        "import subprocess\n",
        "import os\nos.system('id')\n",
        "eval('1')\n",
        "__import__('os')\n",
    ]
    for bad in unsafe_scripts:
        ok, err = validate_generator_script_ast(bad)
        assert ok is False
        assert err != ""


def test_refuses_bwrap_execution_without_danger_flag(tmp_path: Path) -> None:
    script = synthesize_g2fuzz_script("proto_target", [], max_seeds=4)
    with pytest.raises(PermissionError):
        run_g2fuzz_generator_in_bwrap(
            script,
            tmp_path,
            dangerously_execute_created_code=False,
        )

    blockers: list[dict[str, object]] = [
        {"file": "a.c", "line": 1, "function": "f", "reason": "x", "literals": []}
    ]
    with pytest.raises(PermissionError):
        run_g2fuzz_boost(
            "proto_target",
            tmp_path,
            blockers,
            dangerously_execute_created_code=False,
        )


@pytest.mark.skipif(shutil.which("bwrap") is None, reason="bwrap not installed")
def test_live_bwrap_g2fuzz_boost_generates_deduped_magic_and_crc_seeds(
    tmp_path: Path,
) -> None:
    corpus_dir = tmp_path / "corpus"
    corpus_dir.mkdir(parents=True, exist_ok=True)

    blockers: list[dict[str, object]] = [
        {
            "file": "src/proto.c",
            "line": 10,
            "function": "parse",
            "reason": 'magic "PROTOv2" and 0x1337beef',
            "literals": ["PROTOv2"],
        }
    ]

    res = run_g2fuzz_boost(
        "proto_target",
        corpus_dir,
        blockers,
        dangerously_execute_created_code=True,
        max_seeds=20,
    )
    assert res.ok is True
    assert res.sandbox_used is True
    assert res.unique_seeds_added >= 5
    for seed in res.seeds:
        p = Path(seed.path)
        assert p.exists()
        assert 0.0 <= seed.entropy <= 8.0
    assert any(b"PROTOv2" in Path(s.path).read_bytes() for s in res.seeds)

    res2 = run_g2fuzz_boost(
        "proto_target",
        corpus_dir,
        blockers,
        dangerously_execute_created_code=True,
        max_seeds=20,
    )
    assert res2.unique_seeds_added == 0
