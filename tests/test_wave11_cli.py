"""M254 Unified CLI integration tests for fuzzer_llm."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from fuzzer_llm.cli.app import app

runner = CliRunner()


def test_help_lists_all_wave11_and_arena_commands() -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    for cmd in (
        "arena",
        "arena-bridge",
        "bench",
        "boost",
        "cifuzz",
        "rust-audit",
        "stateful",
        "patch",
        "oracle",
        "pr-fuzz",
    ):
        assert cmd in result.output


def test_cifuzz_cli_dry_run_and_write(tmp_path: Path) -> None:
    result = runner.invoke(app, ["cifuzz", str(tmp_path), "--dry-run", "--json"])
    assert result.exit_code == 0
    json.loads(result.output)

    result = runner.invoke(app, ["cifuzz", str(tmp_path), "--filename", "../evil.yml"])
    assert result.exit_code == 2

    result = runner.invoke(app, ["cifuzz", str(tmp_path)])
    assert result.exit_code == 0
    assert (tmp_path / ".github" / "workflows" / "fuzzerllm-cifuzz.yml").is_file()


def test_rust_audit_cli_json_and_harness_emit(tmp_path: Path) -> None:
    crate = tmp_path / "src"
    crate.mkdir()
    (crate / "lib.rs").write_text(
        'pub unsafe extern "C" fn ffi_parse(p: *const u8) -> u32 {\n'
        "    let x: u32 = std::mem::transmute(p);\n"
        "    x\n"
        "}\n"
    )
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2021"\n'
    )
    result = runner.invoke(
        app,
        [
            "rust-audit",
            str(tmp_path),
            "--emit-harnesses",
            str(tmp_path / "fuzz"),
            "--json",
        ],
    )
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert "ffi_parse" in json.dumps(data)
    harnesses = list((tmp_path / "fuzz").rglob("*.rs"))
    assert len(harnesses) >= 1


def test_bench_cli_plan_and_danger_refusal() -> None:
    result = runner.invoke(app, ["bench", "--plan", "--json"])
    assert result.exit_code == 0
    assert "magic_header" in result.output

    result = runner.invoke(app, ["bench", "--benchmarks", "magic_header"])
    assert result.exit_code == 2


def test_stateful_cli_discovers_and_writes_harnesses(tmp_path: Path) -> None:
    (tmp_path / "store.py").write_text(
        "class CacheStore:\n"
        "    def __init__(self):\n"
        "        self._m = {}\n"
        "    def put(self, k, v):\n"
        "        self._m[k] = v\n"
        "    def get(self, k):\n"
        "        return self._m.get(k)\n"
        "    def close(self):\n"
        "        self._m.clear()\n"
    )
    result = runner.invoke(
        app,
        ["stateful", str(tmp_path), "--out", str(tmp_path / "out"), "--json"],
    )
    assert result.exit_code == 0
    harnesses = list((tmp_path / "out").rglob("*.py"))
    assert len(harnesses) >= 1


def test_boost_cli_solves_seeds_and_refuses_g2fuzz_without_danger(tmp_path: Path) -> None:
    c_file = tmp_path / "target.c"
    c_file.write_text(
        "#include <string.h>\n"
        "int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size) {\n"
        "    if (size < 16) return 0;\n"
        "    if (memcmp(data, \"CLI2026!\", 8) == 0) return 1;\n"
        "    return 0;\n"
        "}\n"
    )
    result = runner.invoke(
        app,
        [
            "boost",
            str(c_file),
            "--out",
            str(tmp_path / "corpus"),
            "--mutator",
            "tlv_binary",
            "--json",
        ],
    )
    assert result.exit_code == 0
    seeds = list((tmp_path / "corpus").rglob("*"))
    assert len(seeds) >= 1
    mutators = list((tmp_path / "corpus").rglob("*.py"))
    assert len(mutators) >= 1

    result = runner.invoke(
        app,
        ["boost", str(c_file), "--out", str(tmp_path / "corpus2"), "--g2fuzz"],
    )
    assert result.exit_code == 2
