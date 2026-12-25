import time
from pathlib import Path

from fuzzer_llm.verification.dict_optimizer import parse_fuzz_dict
from fuzzer_llm.verification.fuzz_dictionary_miner import (
    DictionaryMiningReport,
    mine_dictionary_from_directory,
    mine_dictionary_from_source,
)


def test_mine_dictionary_from_c_and_python_source_and_validate_with_parse_fuzz_dict(tmp_path: Path) -> None:
    c_source = (
        'static int check_signature(const unsigned char *data) {\n'
        '    const uint32_t PNG_MAGIC = 0x89504E47;\n'
        '    if (memcmp(data, "HTTP/1.1", 8) != 0) return -1;\n'
        '    if (data[0] != 0x89 || data[1] != 0x50 || data[2] != 0x4E || data[3] != 0x47) return -1;\n'
        '    return 0;\n'
        '}\n\n'
        'int handle_command(const char *cmd) {\n'
        '    if (strcmp(cmd, "SUBSCRIBE") == 0) { return 1; }\n'
        '    return 0;\n'
        '}\n'
    )
    python_source = (
        'def process(data: bytes) -> bool:\n'
        '    assert data.startswith(b"MAGC"), "bad magic"\n'
        '    verify_signature(b"PNG\\x89", "HTTP/1.1")\n'
        '    return True\n'
    )

    c_path = tmp_path / "signature.c"
    c_path.write_text(c_source)
    py_path = tmp_path / "processor.py"
    py_path.write_text(python_source)

    rep = mine_dictionary_from_source(c_source)
    assert isinstance(rep, DictionaryMiningReport)
    assert rep.unique_tokens >= 3

    dumped = rep.to_dict()
    assert isinstance(dumped, dict)
    assert dumped["unique_tokens"] >= 3

    markdown = rep.to_markdown()
    assert markdown and markdown.strip()

    tokens, invalid_count = parse_fuzz_dict(rep.dict_content)
    assert invalid_count == 0
    assert tokens

    report = mine_dictionary_from_directory(tmp_path)
    assert report.files_scanned == 2
    assert report.unique_tokens >= 3


def test_redos_50kb_and_empty_source_safe() -> None:
    empty_report = mine_dictionary_from_source("")
    assert empty_report.unique_tokens == 0
    assert empty_report.tokens == []

    adversarial = "a" * 60_000 + "\x00" * 100
    start = time.perf_counter()
    report = mine_dictionary_from_source(adversarial)
    elapsed = time.perf_counter() - start

    assert elapsed < 0.5
    assert isinstance(report, DictionaryMiningReport)
