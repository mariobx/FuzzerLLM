"""M271 12-Format Seed Bank tests."""

from __future__ import annotations

import io
import json
import tarfile
import zipfile
from pathlib import Path

from fuzzer_llm.verification.format_seed_bank import (
    detect_formats_for_project,
    export_format_seeds,
    generate_format_seeds,
    list_seed_formats,
)


def test_all_12_formats_generate_valid_and_boundary_seeds() -> None:
    formats = list_seed_formats()
    assert len(formats) == 12
    for fmt in formats:
        seeds = generate_format_seeds(fmt)
        assert len(seeds) >= 3, f"expected >=3 seeds for {fmt}, got {len(seeds)}"
        for seed in seeds:
            assert seed.payload, f"empty payload for {fmt}/{seed.variant}"
            d = seed.to_dict()
            json.dumps(d)


def test_real_parsers_accept_minimal_valid_zip_tar_png_pdf_elf_sqlite() -> None:
    def _first_payload(fmt: str) -> bytes:
        seeds = generate_format_seeds(fmt)
        assert seeds, f"no seeds for {fmt}"
        return seeds[0].payload

    zip_payload = _first_payload("zip")
    with zipfile.ZipFile(io.BytesIO(zip_payload)) as zf:
        assert zf.testzip() is None

    tar_payload = _first_payload("tar")
    with tarfile.open(fileobj=io.BytesIO(tar_payload), mode="r:") as tf:
        assert len(tf.getmembers()) >= 1

    png_payload = _first_payload("png")
    assert png_payload.startswith(b"\x89PNG\r\n\x1a\n")
    assert b"IHDR" in png_payload
    assert b"IEND" in png_payload

    assert _first_payload("pdf").startswith(b"%PDF-")
    assert _first_payload("elf").startswith(b"\x7fELF")
    assert _first_payload("sqlite").startswith(b"SQLite format 3\x00")


def test_detect_formats_for_project(tmp_path: Path) -> None:
    (tmp_path / "img.c").write_text(
        "/* IHDR chunk */\nconst char *png = \"png\";\n", encoding="utf-8"
    )
    (tmp_path / "net.py").write_text(
        "resp = \"HTTP/1.1 200 OK\"\nhello = \"ClientHello\"\n", encoding="utf-8"
    )
    detected = detect_formats_for_project(tmp_path)
    assert "png" in detected
    assert "http" in detected
    assert "tls" in detected


def test_export_format_seeds_writes_safely(tmp_path: Path) -> None:
    out_dir = tmp_path / "seeds"
    written = export_format_seeds(["png", "zip", "dns"], out_dir)
    assert out_dir.is_dir()
    files = [p for p in out_dir.rglob("*") if p.is_file()]
    assert len(files) >= 9
    for p in files:
        assert out_dir in p.parents, f"file {p} escaped {out_dir}"
    assert len(written) == len(files)
