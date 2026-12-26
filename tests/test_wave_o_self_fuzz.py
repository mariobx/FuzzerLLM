"""Wave O M603: Unit Tests + CLI Tests + Adversarial Self-Fuzz Suite v6."""

from __future__ import annotations

import json
import random
import time

import pytest
import typer
from typer.testing import CliRunner

from fuzzer_llm.cli.wave_o_cmd import register_wave_o_cmds
from fuzzer_llm.oracles.crash_root_cause import (
    classify_crash_batch,
    classify_crash_root_cause,
)
from fuzzer_llm.verification.cfg_grammar_fuzzer import (
    compile_cfg_grammar,
    generate_cfg_corpus,
)
from fuzzer_llm.verification.cfg_grammar_inferer import infer_cfg_grammar


@pytest.fixture
def seeded_rng() -> random.Random:
    return random.Random(603)


def _compile_and_generate(grammar, *, count: int = 5) -> list[str]:
    """Compile an inferred grammar and generate a corpus via the CFG fuzzer."""
    compiled = compile_cfg_grammar(
        grammar.productions,
        start_symbol=grammar.start_symbol,
    )
    assert compiled is not None
    corpus = generate_cfg_corpus(compiled, count=count, seed=603)
    assert isinstance(corpus, (list, tuple))
    return list(corpus)


def test_grammar_inferer_families_compile_and_generate() -> None:
    """JSON, HTTP, KV, XML, delimited, binary, and empty seeds infer valid grammars."""
    seed_groups: list[list[bytes | str]] = [
        [b'{"key": "value", "num": 42}'],
        [b"user=admin\npassword=secret\nrole=guest\n"],
        [b"GET /api/v1/resource HTTP/1.1\r\nHost: example.com\r\n\r\n"],
        [b"a,b,c\nd,e,f\n"],
        [b"\x89PNG\r\n\x1a\n\x00\x00"],
        [],
    ]
    for group in seed_groups:
        grammar = infer_cfg_grammar(group)
        assert grammar is not None
        assert grammar.start_symbol
        assert grammar.productions

        compiled = compile_cfg_grammar(
            grammar.productions, start_symbol=grammar.start_symbol
        )
        assert compiled is not None, f"Compilation failed for {group!r}"
        corpus = generate_cfg_corpus(compiled, count=5, seed=603)
        assert isinstance(corpus, (list, tuple))
        assert len(corpus) >= 1


def test_root_cause_all_five_runtimes(seeded_rng: random.Random) -> None:
    """ASan UAF, ASan OOB, UBSan overflow, Go race, Rust panic, Python Recursion, SEGV, unknown."""
    traces = [
        ("==1==ERROR: AddressSanitizer: heap-use-after-free on address 0x602000000014",
         "c_cpp", "CWE-416", "critical"),
        ("==1==ERROR: AddressSanitizer: heap-buffer-overflow write of size 4 on address 0x602000000014",
         "c_cpp", "CWE-787", None),
        ("runtime error: signed integer overflow: 2147483647 + 1 cannot be represented",
         "c_cpp", "CWE-190", None),
        ("WARNING: DATA RACE\nRead at 0x00c00012e000 by goroutine 7",
         "go", "CWE-362", None),
        ("thread 'main' panicked at 'index out of bounds: the len is 3 but the index is 5'",
         "rust", "CWE-129", None),
        ("Traceback (most recent call last):\n  File \"x.py\", line 1\nRecursionError: maximum recursion depth exceeded",
         "python", "CWE-674", None),
        ("Segmentation fault (core dumped)",
         "c_cpp", "CWE-476", None),
        ("unknown garbage output here", "unknown", "CWE-703", None),
        ("", "unknown", "CWE-703", None),
    ]
    for trace, expected_runtime, expected_cwe, expected_severity in traces:
        report = classify_crash_root_cause(trace)
        assert report is not None
        assert report.runtime == expected_runtime, (
            f"runtime mismatch for {trace[:40]!r}: {report.runtime} != {expected_runtime}"
        )
        assert report.cwe_id == expected_cwe, (
            f"cwe mismatch for {trace[:40]!r}: {report.cwe_id} != {expected_cwe}"
        )
        assert 0.0 <= report.cvss_score <= 10.0
        assert report.cvss_vector.startswith("CVSS:3.1/")
        if expected_severity is not None:
            assert report.severity == expected_severity
        as_dict = report.to_dict()
        assert isinstance(as_dict, dict)
        assert "cvss_score" in as_dict and "cwe_id" in as_dict

    batch = classify_crash_batch([t for t, _, _, _ in traces])
    assert len(batch) == len(traces)
    assert all(0.0 <= r.cvss_score <= 10.0 for r in batch)


def test_wave_o_cli_round_trips(tmp_path, seeded_rng: random.Random) -> None:
    """CliRunner invoking mine-grammar (with --output) and classify-crash -> exit 0, valid JSON."""
    app = typer.Typer(add_completion=False)
    register_wave_o_cmds(app)
    runner = CliRunner()

    corpus_dir = tmp_path / "corpus"
    corpus_dir.mkdir()
    (corpus_dir / "a.json").write_bytes(b'{"key": "value", "num": 42}')
    (corpus_dir / "b.json").write_bytes(b'{"other": "thing"}')

    output_file = tmp_path / "grammar.json"
    result = runner.invoke(
        app,
        [
            "mine-grammar",
            str(corpus_dir),
            "--output",
            str(output_file),
        ],
    )
    assert result.exit_code == 0, f"mine-grammar failed: {result.output}\n{result.exception}"
    assert output_file.is_file()
    mined = json.loads(output_file.read_text(encoding="utf-8"))
    assert isinstance(mined, dict)
    assert "productions" in mined
    assert "format_family" in mined
    # stdout also emits JSON
    assert isinstance(json.loads(result.stdout), dict)

    crash_file = tmp_path / "crash.log"
    crash_file.write_text(
        "==1==ERROR: AddressSanitizer: heap-use-after-free on address 0x602000000014",
        encoding="utf-8",
    )
    result = runner.invoke(app, ["classify-crash", str(crash_file)])
    assert result.exit_code == 0, f"classify-crash failed: {result.output}\n{result.exception}"
    classified = json.loads(result.stdout)
    assert isinstance(classified, dict)
    assert classified["cwe_id"] == "CWE-416"
    assert 0.0 <= classified["cvss_score"] <= 10.0


def test_wave_o_adversarial_torture_under_budget(seeded_rng: random.Random) -> None:
    """Hostile seeds and traces: zero unhandled crashes, CVSS in [0,10], elapsed < 2s."""
    random_blobs = [
        bytes(seeded_rng.randrange(256) for _ in range(seeded_rng.randint(0, 512)))
        for _ in range(40)
    ]
    hostile_seeds: list[bytes | str] = [
        b"",
        b"\x00" * 4096,
        "A" * 200_000,
        "\ud800\udfff",
        *random_blobs,
    ]
    hostile_traces: list[str] = [
        "A" * 200_000,
        "\x00" * 2048,
        *[
            "".join(
                chr(seeded_rng.randint(0, 0xFFFF))
                for _ in range(seeded_rng.randint(0, 256))
            )
            for _ in range(40)
        ],
    ]

    start = time.perf_counter()
    for seed in hostile_seeds:
        try:
            grammar = infer_cfg_grammar([seed])
            assert grammar is not None
            assert grammar.start_symbol
            _compile_and_generate(grammar, count=5)
        except Exception as exc:  # pragma: no cover - defensive
            pytest.fail(f"Unhandled crash on seed {seed[:40]!r}: {exc!r}")

    for trace in hostile_traces:
        try:
            report = classify_crash_root_cause(trace)
            assert report is not None
            assert 0.0 <= report.cvss_score <= 10.0, (
                f"CVSS out of range: {report.cvss_score}"
            )
        except Exception as exc:  # pragma: no cover - defensive
            pytest.fail(f"Unhandled crash on trace {trace[:40]!r}: {exc!r}")

    elapsed = time.perf_counter() - start
    assert elapsed < 2.0, f"Execution took {elapsed:.2f}s, budget is 2.0s"