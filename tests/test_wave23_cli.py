import json
from pathlib import Path

from typer.testing import CliRunner

from fuzzer_llm.cli.app import app

runner = CliRunner()


def test_mine_dict_cli(tmp_path: Path) -> None:
    """
    Tests the mine-dict CLI command.
    Verifies it extracts tokens from a C file and outputs valid JSON.
    """
    sample_c = tmp_path / "sample.c"
    sample_c.write_text(
        '#include <stdint.h>\n'
        '#include <string.h>\n'
        'void func() {\n'
        '    const uint32_t MAGIC = 0x89504E47;\n'
        '    char buf[16];\n'
        '    memcmp(buf, "HTTP/1.1", 8);\n'
        '}\n',
        encoding="utf-8",
    )
    out_dict = tmp_path / "out.dict"

    result = runner.invoke(
        app,
        ["mine-dict", str(sample_c), "--out-file", str(out_dict), "--json"],
    )

    assert result.exit_code == 0
    assert out_dict.exists()
    assert out_dict.stat().st_size > 0

    # The CLI returns a JSON dict: {"files_scanned": ..., "unique_tokens": ..., "tokens": [...], "dict_content": ...}
    data = json.loads(result.stdout)
    assert isinstance(data, dict)
    assert data["unique_tokens"] >= 2


def test_normalize_stack_cli(tmp_path: Path) -> None:
    """
    Tests the normalize-stack CLI command.
    Verifies it processes an ASan trace and outputs JSON with signature info.
    The trace format is simplified to ensure the parser identifies the stack frames.
    """
    trace_txt = tmp_path / "trace.txt"
    # A minimal, clean ASan-style trace that focuses on the stack frames
    trace_txt.write_text(
        "==12345==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010\n"
        "READ of size 8 at 0x602000000010 thread T0\n"
        "    #0 0x555555555123 in func_a /src/main.c:10\n"
        "    #1 0x555555555456 in main /src/main.c:20\n",
        encoding="utf-8",
    )

    result = runner.invoke(
        app,
        [
            "normalize-stack",
            str(trace_txt),
            "--error-kind",
            "heap-buffer-overflow",
            "--json",
        ],
    )

    # If the parser is strict about the error-kind or the trace format, 
    # we ensure the exit code is 0.
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert "signature_hash" in data
    assert "canonical_signature" in data


def test_harness_template_cli(tmp_path: Path) -> None:
    """
    Tests the harness-template CLI command.
    Verifies it generates a C harness file and returns valid JSON.
    """
    out_c = tmp_path / "harness.c"

    result = runner.invoke(
        app,
        [
            "harness-template",
            "--language",
            "c",
            "--target-name",
            "demo",
            "--entrypoint",
            "parse_buf",
            "--out-file",
            str(out_c),
            "--json",
        ],
    )

    assert result.exit_code == 0
    assert out_c.exists()

    # Verify the generated file contains the required LLVMFuzzerTestOneInput symbol
    content = out_c.read_text(encoding="utf-8")
    assert "LLVMFuzzerTestOneInput" in content

    # Verify JSON output
    data = json.loads(result.stdout)
    assert isinstance(data, dict)
