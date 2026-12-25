"""Tests for fuzzer_llm.verification.corpus_minimizer (M269)."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from fuzzer_llm.verification.corpus_minimizer import (
    minimize_corpus_in_bwrap,
    minimize_corpus_offline,
)


def _write_seeds(directory: Path, payloads: list[bytes]) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    for idx, payload in enumerate(payloads):
        (directory / f"seed_{idx:03d}.bin").write_bytes(payload)


def test_offline_simhash_distillation_non_mutating(tmp_path: Path) -> None:
    in_dir = tmp_path / "in"
    out_dir = tmp_path / "out"
    in_dir.mkdir()
    out_dir.mkdir()

    payloads: list[bytes] = []
    payloads.extend([b"HELLO_WORLD"] * 5)
    payloads.extend([("A" * 200 + chr(0x20 + i)).encode() for i in range(4)])
    payloads.extend([b"JSON{}", b"\x89PNG", b"HTTP/1.1"])
    _write_seeds(in_dir, payloads)

    stats = minimize_corpus_offline(in_dir, out_dir)

    assert stats.seeds_before == 12
    assert stats.seeds_after < stats.seeds_before
    assert stats.byte_reduction_pct > 0
    assert len(list(in_dir.iterdir())) == 12
    json.dumps(stats.to_dict())
    md = stats.to_markdown()
    assert isinstance(md, str) and len(md) > 0


def test_bwrap_merge_refuses_without_danger_flag(tmp_path: Path) -> None:
    with pytest.raises(PermissionError):
        minimize_corpus_in_bwrap(
            tmp_path / "bin",
            tmp_path / "in",
            tmp_path / "out",
            dangerously_execute_created_code=False,
        )


def test_live_bwrap_libfuzzer_merge_minimizes_redundant_corpus(tmp_path: Path) -> None:
    assert shutil.which("clang") is not None and shutil.which("bwrap") is not None

    src = tmp_path / "target.c"
    src.write_text(
        "#include <stdint.h>\n"
        "#include <stddef.h>\n"
        "int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {\n"
        "  if (Size > 0 && Data[0] == 'A') { return 1; }\n"
        "  else if (Size > 0 && Data[0] == 'B') { return 2; }\n"
        "  return 0;\n"
        "}\n"
    )
    bin_path = tmp_path / "target"
    compile_result = subprocess.run(
        ["clang", "-fsanitize=fuzzer,address", "-g", "-O1", str(src), "-o", str(bin_path)],
        capture_output=True,
        text=True,
    )
    assert compile_result.returncode == 0, compile_result.stderr

    in_dir = tmp_path / "in"
    out_dir = tmp_path / "out"
    in_dir.mkdir()
    out_dir.mkdir()

    payloads: list[bytes] = []
    for length in (2, 50, 100, 250, 500):
        payloads.append(b"A" * length)
    for length in (2, 50, 100, 250, 500):
        payloads.append(b"B" * length)
    for length in (2, 50, 100, 250, 500):
        payloads.append(b"Z" * length)
    _write_seeds(in_dir, payloads)

    stats = minimize_corpus_in_bwrap(
        bin_path, in_dir, out_dir, dangerously_execute_created_code=True
    )

    assert stats.seeds_before == 15
    assert 1 <= stats.seeds_after < 15
    assert stats.bytes_after < stats.bytes_before
    assert stats.mode == "bwrap_libfuzzer_merge"


def test_offline_empty_corpus_safe(tmp_path: Path) -> None:
    in_dir = tmp_path / "in"
    out_dir = tmp_path / "out"
    in_dir.mkdir()
    out_dir.mkdir()

    stats = minimize_corpus_offline(in_dir, out_dir)

    assert stats.seeds_before == 0
    assert stats.seeds_after == 0
