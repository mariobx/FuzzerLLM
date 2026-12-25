# tests/test_seed_pipeline.py
"""
Tests for `fuzzer_llm.verification.seed_pipeline.build_super_corpus`.

Includes a LIVE clang + bwrap proof that the generated Super-Seed corpus and
dictionary actually smash a compiled libFuzzer target.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from fuzzer_llm.verification.seed_pipeline import build_super_corpus


def _have_tool(tool: str) -> bool:
    """Check if an executable tool is available on PATH."""
    return shutil.which(tool) is not None


clang_available = _have_tool("clang")
bwrap_available = _have_tool("bwrap")


def _write(path: Path, content: str) -> None:
    """Write content to a path, creating parent directories as needed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


def test_build_super_corpus_on_multilang_project(tmp_path: Path) -> None:
    """Test building a super-corpus from a multi-language synthetic project."""
    proj_dir = tmp_path / "proj"
    proj_dir.mkdir()

    # C source with memcmp check, memcpy sink, and PNG/ZIP comments
    parser_c = proj_dir / "parser.c"
    _write(
        parser_c,
        """
        #include <string.h>
        #include <stddef.h>

        // This parser handles PNG and ZIP archive formats.
        // It checks for magic bytes before processing.
        int process(const unsigned char *data, size_t size) {
            if (size < 4) return -1;
            if (memcmp(data, "SUPR", 4) == 0) {
                // Magic signature matched - process the payload
                char buffer[64];
                size_t copy_len = size < sizeof(buffer) ? size : sizeof(buffer);
                memcpy(buffer, data, copy_len);
                return (int)copy_len;
            }
            return 0;
        }
        """,
    )

    # Python source mentioning json and tarfile
    decode_py = proj_dir / "decode.py"
    _write(
        decode_py,
        """
        import json
        import tarfile

        def decode(data):
            # Parse JSON payload
            obj = json.loads(data)
            # Handle tarfile archives
            if tarfile.is_tarfile(data):
                with tarfile.open(data) as tf:
                    return tf.getnames()
            return obj
        """,
    )

    out_dir = tmp_path / "out"
    report = build_super_corpus(proj_dir, out_dir)

    # Assert seeds were added
    assert report.format_seeds_added >= 1
    assert report.branch_solver_seeds_added >= 1
    assert report.minimized_seeds_total >= 1

    # Assert corpus directory exists and contains files
    corpus_dir = out_dir / "corpus"
    assert corpus_dir.is_dir()
    assert list(corpus_dir.iterdir()), "Corpus directory should contain files"

    # Assert dictionary file exists and has tokens
    dictionary_path = out_dir / "fuzzer.dict"
    assert dictionary_path.is_file()
    assert report.dictionary_tokens >= 1

    # Assert staging dir was cleaned up
    assert not (out_dir / "_raw_staging").exists()

    # Assert serialization works
    report_dict = report.to_dict()
    json.dumps(report_dict)  # Should not raise
    assert isinstance(report_dict, dict)

    # Assert markdown is non-empty
    markdown = report.to_markdown()
    assert markdown, "Markdown report should be non-empty"
    assert "Super-Seed Corpus Report" in markdown


def test_build_super_corpus_single_file_and_missing_path(tmp_path: Path) -> None:
    """Test building from a single file and error handling for missing paths."""
    # Single .c file with memcmp check
    solo_c = tmp_path / "solo.c"
    _write(
        solo_c,
        """
        #include <string.h>
        #include <stddef.h>

        int check(const unsigned char *data, size_t size) {
            if (size < 4) return -1;
            if (memcmp(data, "SOLO", 4) == 0) {
                return 1;
            }
            return 0;
        }
        """,
    )

    out_dir = tmp_path / "super"
    report = build_super_corpus(solo_c, out_dir)

    # Assert success and corpus + dict produced
    assert report.branch_solver_seeds_added >= 1
    assert report.minimized_seeds_total >= 1
    assert (out_dir / "corpus").is_dir()
    assert list((out_dir / "corpus").iterdir())
    assert (out_dir / "fuzzer.dict").is_file()
    assert report.dictionary_tokens >= 1

    # Nonexistent path should raise FileNotFoundError
    missing = tmp_path / "does_not_exist.c"
    with pytest.raises(FileNotFoundError):
        build_super_corpus(missing, tmp_path / "out2")


@pytest.mark.skipif(
    not (clang_available and bwrap_available),
    reason="Requires clang and bwrap to be installed",
)
def test_live_super_corpus_smashes_c_target_in_bwrap(tmp_path: Path) -> None:
    """LIVE proof: Super-Seed corpus + dictionary smashes a compiled target in bwrap."""
    # Write target.c requiring specific conditions to reach the sink
    target_c = tmp_path / "target.c"
    _write(
        target_c,
        """
        #include <stdint.h>
        #include <stddef.h>
        #include <string.h>

        static volatile char sink = 0;

        int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
            if (size >= 8 && memcmp(data, "BOOM", 4) == 0 && data[4] == 0x55) {
                char b[2];
                memcpy(b, data, size);
                sink = b[0];
            }
            return (int)sink;
        }
        """,
    )

    # Compile with libFuzzer and ASan
    target_bin = tmp_path / "target_bin"
    compile_cmd = [
        "clang",
        "-fsanitize=fuzzer,address",
        "-O0",
        "-g",
        "-o",
        str(target_bin),
        str(target_c),
    ]
    compile_res = subprocess.run(
        compile_cmd,
        capture_output=True,
        text=True,
    )
    assert compile_res.returncode == 0, compile_res.stderr

    # Build the super-corpus
    out_dir = tmp_path / "super"
    report = build_super_corpus(target_c, out_dir)

    # Assert corpus and dictionary were produced
    assert (out_dir / "corpus").is_dir()
    assert list((out_dir / "corpus").iterdir()), "Corpus should contain seeds"
    assert (out_dir / "fuzzer.dict").is_file()
    assert report.dictionary_tokens >= 1

    # Run the compiled target inside a zero-network bwrap sandbox
    bwrap_cmd = [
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
        f"{tmp_path}",
        "/work",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--setenv",
        "ASAN_OPTIONS",
        "detect_leaks=0:abort_on_error=1",
        "--setenv",
        "LSAN_OPTIONS",
        "detect_leaks=0",
        "/work/target_bin",
        "/work/super/corpus",
        "-dict=/work/super/fuzzer.dict",
        "-max_total_time=4",
    ]
    res = subprocess.run(
        bwrap_cmd,
        capture_output=True,
        text=True,
    )

    # Assert the target was smashed (crash detected by ASan)
    assert res.returncode != 0, f"Expected crash, got rc={res.returncode}"
    combined_output = res.stderr + res.stdout
    assert "AddressSanitizer" in combined_output, (
        f"Expected AddressSanitizer output, got:\n{combined_output}"
    )
