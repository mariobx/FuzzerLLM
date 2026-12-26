
from fuzzer_llm.ingestion.rust_unsafe_scanner import (
    has_unsafe_set_len,
    scan_rust_unsafe_surface,
)


def test_file_create_chain_set_len_safe():
    assert has_unsafe_set_len(
        "fs::File::create(p).unwrap().set_len(1024).unwrap();"
    ) is False


def test_file_var_set_len_safe():
    assert has_unsafe_set_len("file.set_len(0)?;") is False


def test_std_fs_file_set_len_safe():
    assert has_unsafe_set_len("std::fs::File::set_len(&f, 4096)?;") is False


def test_unsafe_block_vec_set_len_flagged():
    assert has_unsafe_set_len("unsafe { vec.set_len(n); }") is True


def test_buf_set_len_flagged():
    assert has_unsafe_set_len("buf.set_len(new_len);") is True


def test_scan_safe_file_only_zero_unsafe_sites(tmp_path):
    src = tmp_path / "safe.rs"
    src.write_text("fs::File::create(p).unwrap().set_len(1024).unwrap();\n")
    result = scan_rust_unsafe_surface(tmp_path)
    assert result.total_unsafe_sites == 0