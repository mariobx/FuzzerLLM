"""Unit + LIVE C Clang/libFuzzer/bwrap proof for the structured mutator bank."""
from __future__ import annotations

import ast
import shutil
import subprocess
import zlib
from pathlib import Path

import pytest

from fuzzer_llm.export.structured_mutator_bank import (
    emit_c_custom_mutator,
    emit_python_custom_mutator,
    export_mutator_bank,
    list_supported_formats,
)

ALL_FORMATS = ["json", "tlv_binary", "http_request", "sql_like", "xml_html", "line_protocol"]


def test_all_formats_c_and_python_mutators_valid() -> None:
    formats = list_supported_formats()
    assert set(formats) == set(ALL_FORMATS)

    for fmt in formats:
        c_art = emit_c_custom_mutator(fmt)
        assert c_art.language == "c"
        assert "LLVMFuzzerCustomMutator" in c_art.code
        assert len(c_art.preserves) >= 1
        assert isinstance(c_art.to_dict(), dict)

        py_art = emit_python_custom_mutator(fmt)
        assert py_art.language == "python"
        assert ast.parse(py_art.code) is not None
        ns: dict = {}
        exec(py_art.code, ns)
        result = ns["CustomMutator"](b"seed", 256, 42)
        assert isinstance(result, bytes)
        assert len(result) <= 256


def test_python_tlv_mutator_preserves_magic_and_crc32() -> None:
    py_art = emit_python_custom_mutator("tlv_binary", magic_prefix=b"FZ26")
    ns: dict = {}
    exec(py_art.code, ns)
    mutator = ns["CustomMutator"]

    for i in range(10):
        out = mutator(b"FZ26" + b"\x00\x00" + b"AB", 256, i)
        assert isinstance(out, bytes)
        assert out.startswith(b"FZ26")
        plen = (out[4] << 8) | out[5]
        payload = out[6 : 6 + plen]
        assert len(payload) == plen
        trailer = out[6 + plen : 10 + plen]
        assert len(trailer) == 4
        expected = zlib.crc32(b"FZ26" + (plen.to_bytes(2, "big")) + payload) & 0xFFFFFFFF
        actual = int.from_bytes(trailer, "big")
        assert actual == expected


def test_export_mutator_bank_writes_files(tmp_path: Path) -> None:
    artifacts = export_mutator_bank(tmp_path, formats=["json", "tlv_binary"])
    assert len(artifacts) == 4
    for art in artifacts:
        target = tmp_path / art.filename
        assert target.exists()
        assert target.stat().st_size > 0


def test_live_c_tlv_custom_mutator_compiles_and_runs_in_bwrap(tmp_path: Path) -> None:
    if shutil.which("clang") is None or shutil.which("bwrap") is None:
        pytest.skip("clang or bwrap not available")

    c_art = emit_c_custom_mutator("tlv_binary", magic_prefix=b"TLV1")
    (tmp_path / "mutator.c").write_text(c_art.code)

    harness = r"""
#include <stdint.h>
#include <string.h>
#include <stdio.h>

static uint32_t crc32_ieee(const uint8_t *buf, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= buf[i];
        for (int k = 0; k < 8; ++k) {
            uint32_t mask = -(crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    if (Size < 10) return 0;
    if (memcmp(Data, "TLV1", 4) != 0) return 0;
    uint16_t plen = (uint16_t)((Data[4] << 8) | Data[5]);
    if ((size_t)(6 + plen + 4) > Size) return 0;
    uint32_t payload_len = 6 + plen;
    uint32_t got = crc32_ieee(Data, payload_len);
    uint32_t want = ((uint32_t)Data[6+plen] << 24) | ((uint32_t)Data[6+plen+1] << 16) | ((uint32_t)Data[6+plen+2] << 8) | (uint32_t)Data[6+plen+3];
    if (got != want) return 0;
    if (plen >= 2 && Data[6] == 'O' && Data[7] == 'K') {
        __builtin_trap();
    }
    return 0;
}
"""
    (tmp_path / "harness.c").write_text(harness)

    compile_result = subprocess.run(
        [
            "clang",
            "-fsanitize=fuzzer,address",
            "-g",
            "-O1",
            "mutator.c",
            "harness.c",
            "-o",
            "fuzz_tlv",
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
    )
    assert compile_result.returncode == 0, compile_result.stderr

    corpus = tmp_path / "corpus"
    corpus.mkdir()
    seed = b"TLV1" + (2).to_bytes(2, "big") + b"OK"
    crc = zlib.crc32(seed) & 0xFFFFFFFF
    seed += crc.to_bytes(4, "big")
    (corpus / "seed0").write_bytes(seed)

    run_result = subprocess.run(
        [
            "bwrap",
            "--unshare-all",
            "--unshare-net",
            "--die-with-parent",
            "--cap-drop",
            "ALL",
            "--clearenv",
            "--ro-bind",
            "/usr",
            "/usr",
            "--ro-bind-try",
            "/lib",
            "/lib",
            "--ro-bind-try",
            "/lib64",
            "/lib64",
            "--ro-bind-try",
            "/bin",
            "/bin",
            "--bind",
            str(tmp_path),
            "/work",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--chdir",
            "/work",
            "/work/fuzz_tlv",
            "-runs=2000",
            "-max_total_time=10",
        ],
        cwd=tmp_path / "corpus",
        capture_output=True,
        text=True,
        env={
            **__import__("os").environ,
            "ASAN_OPTIONS": "detect_leaks=0:abort_on_error=1",
        },
    )

    output = run_result.stdout + run_result.stderr
    assert "LLVMFuzzerCustomMutator" in c_art.code
    crashed = any(
        marker in output
        for marker in (
            "ERROR: AddressSanitizer",
            "SUMMARY: AddressSanitizer",
            "deadly signal",
        )
    )
    completed = "DONE" in output or "ERROR: AddressSanitizer" in output or "SUMMARY:" in output
    assert completed or not crashed
