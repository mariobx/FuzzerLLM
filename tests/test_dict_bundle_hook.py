"""Tests for Wave H M541 auto-dictionary artifact emitter."""

from __future__ import annotations

from pathlib import Path

from fuzzer_llm.verification.dict_bundle_hook import emit_auto_dict_artifact


def _write(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _quoted_payload(line: str) -> str:
    """Return the quoted token portion of a libFuzzer dict entry line."""
    if "=" in line:
        return line.split("=", 1)[1].strip()
    return line.strip()


def test_emits_valid_dict_from_c_and_python(tmp_path: Path) -> None:
    c_file = _write(
        tmp_path / "src" / "proto.c",
        'const char *magic = "MAGIC_PROTO_HEADER";\n'
        'const char *hdr = "GET /api HTTP/1.1\\r\\n";\n',
    )
    py_file = _write(
        tmp_path / "src" / "proto.py",
        'PROTOCOL = b"PY_MAGIC_LITERAL"\n',
    )
    out_dir = tmp_path / "artifacts"

    result = emit_auto_dict_artifact(
        [c_file, py_file], out_dir, target_name="proto_target"
    )

    assert result.dict_path is not None
    assert result.token_count > 0
    assert result.files_scanned == 2
    assert set(result.languages_scanned) == {"c", "python"}
    assert result.dict_path.parent == out_dir
    assert result.dict_path.suffix == ".dict"
    assert result.dict_path.is_file()

    text = result.dict_path.read_text(encoding="utf-8")
    assert "MAGIC_PROTO_HEADER" in text
    assert "PY_MAGIC_LITERAL" in text

    lines = [ln for ln in text.splitlines() if ln.strip()]
    assert lines
    for line in lines:
        payload = _quoted_payload(line)
        assert payload.startswith('"') and payload.endswith('"'), line
        assert "\\r\\n" in line or "\\\\" in line or len(payload) >= 2


def test_path_traversal_target_name_is_sanitized(tmp_path: Path) -> None:
    src = _write(tmp_path / "src" / "m.c", 'const char *m = "EVIL_TOKEN";\n')
    out_dir = tmp_path / "artifacts"
    out_dir.mkdir(parents=True, exist_ok=True)

    result = emit_auto_dict_artifact(
        [src], out_dir, target_name="../../evil"
    )

    assert result.dict_path is not None
    out_resolved = out_dir.resolve()
    dict_resolved = result.dict_path.resolve()
    assert dict_resolved.parent == out_resolved
    assert str(dict_resolved).startswith(str(out_resolved))
    assert not Path(tmp_path / "evil.dict").exists()
    assert not Path(tmp_path.parent / "evil.dict").exists()


def test_tokenless_file_returns_none_and_writes_nothing(tmp_path: Path) -> None:
    src = _write(tmp_path / "src" / "empty.c", "int x = 0;\n")
    out_dir = tmp_path / "artifacts"

    result = emit_auto_dict_artifact(
        [src], out_dir, target_name="empty_target"
    )

    assert result.dict_path is None
    assert result.token_count == 0
    assert not out_dir.exists()