import hashlib
import io
import json
import tarfile
from pathlib import Path

import pytest

from fuzzer_llm.export.corpus_bundle_packer import (
    SEEDS_DIRNAME,
    BundleManifest,
    pack_corpus_bundle,
    unpack_corpus_bundle_safely,
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_file(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _read_file(path: Path) -> bytes:
    return path.read_bytes()


def test_pack_and_safe_unpack_roundtrip_with_sha256_verification(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()

    files = {
        "a.bin": b"alpha-seed-bytes",
        "b.bin": b"bravo-seed-bytes-again",
        f"{SEEDS_DIRNAME}/c.bin": b"charlie-nested-seed",
    }

    for rel, content in files.items():
        _write_file(src / rel, content)

    archive = tmp_path / "bundle.tar.gz"
    manifest = pack_corpus_bundle(src, archive)

    assert isinstance(manifest, BundleManifest)
    assert manifest.file_count == len(files)
    assert manifest.total_bytes == sum(len(c) for c in files.values())
    assert manifest.bundle_sha256

    for rel, content in files.items():
        expected = _sha256_bytes(content)
        actual = manifest.sha256_by_file.get(f"seeds/{rel}")
        assert actual == expected

    dest = tmp_path / "dest"
    unpacked = unpack_corpus_bundle_safely(
        archive, dest, expected_sha256=manifest.bundle_sha256
    )

    assert unpacked.file_count == manifest.file_count
    assert unpacked.total_bytes == manifest.total_bytes

    for rel, content in files.items():
        assert _read_file(dest / SEEDS_DIRNAME / rel) == content

    assert json.dumps(unpacked.to_dict())

    with pytest.raises(ValueError):
        unpack_corpus_bundle_safely(
            archive, dest, expected_sha256="0" * 64
        )


def test_rejects_tar_slip_absolute_path_and_symlink(tmp_path: Path) -> None:
    evil_target = tmp_path / "evil.txt"
    evil_abs_target = tmp_path / "evil_abs.txt"

    slip_archive = tmp_path / "slip.tar.gz"
    with tarfile.open(slip_archive, "w:gz") as tar:
        data = b"malicious-payload"
        info = tarfile.TarInfo(name="../../evil.txt")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    assert not evil_target.exists()
    with pytest.raises(ValueError):
        unpack_corpus_bundle_safely(slip_archive, tmp_path / "dest1")
    assert not evil_target.exists()

    abs_archive = tmp_path / "abs.tar.gz"
    with tarfile.open(abs_archive, "w:gz") as tar:
        data = b"malicious-absolute"
        info = tarfile.TarInfo(name="/tmp/evil_abs.txt")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    assert not evil_abs_target.exists()
    with pytest.raises(ValueError):
        unpack_corpus_bundle_safely(abs_archive, tmp_path / "dest2")
    assert not evil_abs_target.exists()

    sym_archive = tmp_path / "sym.tar.gz"
    with tarfile.open(sym_archive, "w:gz") as tar:
        info = tarfile.TarInfo(name="evil_link")
        info.type = tarfile.SYMTYPE
        info.linkname = "../../evil-symlink.txt"
        tar.addfile(info)
    with pytest.raises(ValueError):
        unpack_corpus_bundle_safely(sym_archive, tmp_path / "dest3")


def test_rejects_oversize_bomb(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()

    seed = b"x" * 5120
    _write_file(src / "big.bin", seed)

    archive = tmp_path / "big_bundle.tar.gz"
    pack_corpus_bundle(src, archive)

    dest = tmp_path / "dest"
    with pytest.raises(ValueError):
        unpack_corpus_bundle_safely(
            archive, dest, max_total_bytes=1024
        )
