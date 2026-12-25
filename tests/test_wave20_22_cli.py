"""Integration tests for Wave 20-22 CLIs and their security gates.

These tests exercise the real CLI entrypoints end-to-end using temporary
files on disk. No mocking is performed; the CLIs are invoked exactly as a
user would invoke them from a shell.
"""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from fuzzer_llm.cli.app import app

runner = CliRunner()


def _write(path: Path, text: str) -> Path:
    path.write_text(text)
    return path


def _write_bytes(path: Path, data: bytes) -> Path:
    path.write_bytes(data)
    return path


def test_protocol_seeds_and_root_cause_clis(tmp_path: Path) -> None:
    out_dir = tmp_path / "proto"
    result = runner.invoke(
        app,
        [
            "protocol-seeds",
            "--protocols",
            "http1,dns",
            "--out-dir",
            str(out_dir),
            "--json",
        ],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["out_dir"] == str(out_dir)

    assert out_dir.is_dir()
    bin_files = [p for p in out_dir.iterdir() if p.suffix == ".bin"]
    assert bin_files, "expected .bin protocol files to be written"
    assert (out_dir / "protocols.dict").is_file(), "expected protocols.dict"

    err_txt = tmp_path / "err.txt"
    _write(
        err_txt,
        "SUMMARY: AddressSanitizer:heap-buffer-overflow\n"
        "    #0 0x7f memcpy\n"
        "    #1 0x7f main test.c:10:3\n",
    )
    result = runner.invoke(app, ["root-cause", str(err_txt), "--json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["category"] == "buffer_overflow"
    assert payload["cwe_id"] == "CWE-787"


def test_rank_seeds_and_sanitizer_matrix_and_import_ossfuzz_clis(
    tmp_path: Path,
) -> None:
    c_dir = tmp_path / "c"
    c_dir.mkdir()
    _write_bytes(c_dir / "seed0", b"\x00\x01\x02\x03")
    _write_bytes(c_dir / "seed1", b"\x04\x05\x06\x07")

    result = runner.invoke(app, ["rank-seeds", str(c_dir), "--json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["total_seeds"] == 2

    result = runner.invoke(
        app,
        ["sanitizer-matrix", "--sanitizers", "asan,msan", "--json"],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["compatible"] is False

    proj = tmp_path / "proj"
    proj.mkdir()
    _write(
        proj / "project.yaml",
        "name: mini\n"
        "language: c\n"
        "main_source_file: main.c\n"
        "fuzz_targets:\n"
        "  - name: mini_fuzz\n"
        "    target: main.c\n",
    )
    result = runner.invoke(app, ["import-ossfuzz", str(proj), "--json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert "manifest" in payload


def test_mine_contracts_custom_mutator_and_score_roi_clis(
    tmp_path: Path,
) -> None:
    parser_c = tmp_path / "parser.c"
    _write(
        parser_c,
        "void ctx_init(void *ctx);\n"
        "void ctx_free(void *ctx);\n"
        "void process(unsigned char *buf, size_t len) {\n"
        "  void *p = buf;\n"
        "  memcpy(p, buf, len);\n"
        "  assert(p != NULL);\n"
        "  ctx_init(p);\n"
        "  ctx_free(p);\n"
        "}\n",
    )

    result = runner.invoke(app, ["mine-contracts", str(parser_c), "--json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert "contracts" in payload

    result = runner.invoke(
        app,
        ["custom-mutator", "--format-kind", "tlv_checksum", "--json"],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert "LLVMFuzzerCustomMutator" in json.dumps(payload)

    result = runner.invoke(app, ["score-roi", str(tmp_path), "--json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["files_scanned"] >= 1


def test_sla_gate_enrich_sarif_and_security_bundle_clis(
    tmp_path: Path,
) -> None:
    metrics = tmp_path / "metrics.json"
    _write(
        metrics,
        json.dumps(
            {
                "total_execs": 1000,
                "coverage": 45.0,
                "open_exploitable": 1,
            }
        ),
    )
    result = runner.invoke(app, ["sla-gate", str(metrics), "--json"])
    assert result.exit_code == 1, result.output
    if result.output.strip():
        payload = json.loads(result.output)
        assert payload["verdict"] == "BLOCK_RELEASE"

    clean = tmp_path / "clean.json"
    _write(
        clean,
        json.dumps(
            {
                "total_execs": 100000,
                "coverage": 90.0,
                "open_exploitable": 0,
            }
        ),
    )
    result = runner.invoke(app, ["sla-gate", str(clean), "--json"])
    assert result.exit_code == 0, result.output
    if result.output.strip():
        payload = json.loads(result.output)
        assert payload["verdict"] == "PASS"

    sarif = tmp_path / "out.sarif"
    _write(sarif, json.dumps({"version": "2.1.0", "$schema": "", "runs": []}))
    result = runner.invoke(app, ["enrich-sarif", str(sarif), "--json"])
    assert result.exit_code == 0, result.output

    secb = tmp_path / "secb"
    result = runner.invoke(
        app,
        [
            "security-bundle",
            str(tmp_path),
            "--out-dir",
            str(secb),
            "--json",
        ],
    )
    assert result.exit_code == 0, result.output
    files = [p for p in secb.rglob("*") if p.is_file()]
    assert len(files) == 4


def test_pack_and_unpack_corpus_and_diff_lcov_clis(
    tmp_path: Path,
) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    _write_bytes(src_dir / "seed0", b"\x00\x01\x02\x03")
    _write_bytes(src_dir / "seed1", b"\x04\x05\x06\x07")

    arc = tmp_path / "bundle.zip"
    result = runner.invoke(app, ["pack-corpus", str(src_dir), str(arc), "--json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    sha = payload["bundle_sha256"]

    dest_dir = tmp_path / "dest"
    result = runner.invoke(
        app,
        [
            "unpack-corpus",
            str(arc),
            str(dest_dir),
            "--expected-sha256",
            sha,
            "--json",
        ],
    )
    assert result.exit_code == 0, result.output

    l1 = tmp_path / "base.lcov"
    _write(
        l1,
        "SF:main.c\n"
        "FN:10,process\n"
        "FNDA:5,process\n"
        "DA:11,3,process\n"
        "LF:1,LH:1\n"
        "end_of_record\n",
    )
    l2 = tmp_path / "cand.lcov"
    _write(
        l2,
        "SF:main.c\n"
        "FN:10,process\n"
        "FNDA:9,process\n"
        "DA:11,7,process\n"
        "DA:12,2,process\n"
        "LF:2,LH:2\n"
        "end_of_record\n",
    )
    result = runner.invoke(app, ["diff-lcov", str(l1), str(l2), "--json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert "verdict" in payload


def test_live_exec_clis_refuse_without_danger_flag(
    tmp_path: Path,
) -> None:
    fake_bin = tmp_path / "fuzz_target"
    _write_bytes(fake_bin, b"\x7fELF\x00\x00\x00\x00")
    fake_bin.chmod(0o755)
    fake_pov = tmp_path / "pov"
    _write_bytes(fake_pov, b"\x00\x01\x02\x03")

    result = runner.invoke(
        app,
        [
            "replay-matrix",
            str(fake_bin),
            "--pov-file",
            str(fake_pov),
        ],
    )
    assert result.exit_code == 2, result.output
    assert "--dangerously-execute-created-code" in result.output

    a_c = tmp_path / "a.c"
    _write(a_c, "int main(void){return 0;}\n")
    b_c = tmp_path / "b.c"
    _write(b_c, "int main(void){return 0;}\n")

    result = runner.invoke(app, ["ab-bench", str(a_c), str(b_c)])
    assert result.exit_code == 2, result.output
    assert "--dangerously-execute-created-code" in result.output
