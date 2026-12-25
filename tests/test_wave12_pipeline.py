"""End-to-end Wave 12 intelligence CLI pipeline tests."""

import json
import xml.etree.ElementTree as ET
from pathlib import Path

from typer.testing import CliRunner

from fuzzer_llm.cli.app import app

runner = CliRunner()


def test_introspect_cli_ranks_multilang_targets(tmp_path: Path) -> None:
    """introspect ranks Python and C targets and emits valid JSON."""
    (tmp_path / "parser.py").write_text(
        "import pickle\n\n"
        "def parse_req(data):\n"
        "    return decode_obj(data)\n\n"
        "def decode_obj(raw):\n"
        "    return pickle.loads(raw)\n"
    )
    (tmp_path / "net.c").write_text(
        "#include <string.h>\n"
        "void copy_buf(char *dst, const char *src, size_t n) {\n"
        "    memcpy(dst, src, n);\n"
        "}\n"
    )
    result = runner.invoke(app, ["introspect", str(tmp_path), "--json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["total_functions"] >= 3
    assert "ranked_targets" in payload


def test_bug_transfer_cli_exports_regression_seeds(tmp_path: Path) -> None:
    """bug-transfer mines known-bug patterns and exports .bin seeds."""
    (tmp_path / "loader.py").write_text(
        "import json\n"
        "import tarfile\n\n"
        "def load_payload(path):\n"
        "    with open(path, 'rb') as fh:\n"
        "        return json.loads(fh.read())\n\n"
        "def open_archive(path):\n"
        "    return tarfile.open(path)\n"
    )
    result = runner.invoke(
        app,
        ["bug-transfer", str(tmp_path), "--out", str(tmp_path / "seeds"), "--json"],
    )
    assert result.exit_code == 0, result.output
    seeds = list((tmp_path / "seeds").glob("*.bin"))
    assert len(seeds) >= 1


def test_grammar_seeds_cli_mines_and_infills(tmp_path: Path) -> None:
    """grammar-seeds mines a mixed corpus and infills new seeds."""
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "s1.json").write_text('{"id": 10, "name": "alice"}')
    (corpus / "s2.http").write_text("GET /status HTTP/1.1\r\nHost: local\r\n\r\n")
    out_dir = tmp_path / "out"
    result = runner.invoke(
        app,
        [
            "grammar-seeds",
            str(corpus),
            "--out",
            str(out_dir),
            "--count",
            "8",
            "--json",
        ],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert "seeds" in payload
    seeds = list(out_dir.glob("*.bin"))
    assert len(seeds) >= 2


def test_cluster_crashes_cli_emits_sarif_and_junit(tmp_path: Path) -> None:
    """cluster-crashes emits SARIF 2.1.0 and JUnit XML from crash data."""
    crashes = [
        {
            "crash_id": "c1",
            "error_kind": "heap-buffer-overflow",
            "stack_trace": "#0 0x555 in parse_hdr parser.c:10\n#1 0x556 in decode_msg parser.c:42",
            "sanitizer": "asan",
        },
        {
            "crash_id": "c2",
            "error_kind": "heap-buffer-overflow",
            "stack_trace": "#0 0x555 in parse_hdr parser.c:10\n#1 0x556 in decode_msg parser.c:42",
            "sanitizer": "asan",
        },
        {
            "crash_id": "c3",
            "error_kind": "heap-buffer-overflow",
            "stack_trace": "#0 0x555 in parse_hdr parser.c:10\n#1 0x556 in decode_msg parser.c:42",
            "sanitizer": "asan",
        },
        {
            "crash_id": "c4",
            "error_kind": "use-after-free",
            "stack_trace": "#0 0x666 in free_sess sess.c:20",
            "sanitizer": "asan",
        },
    ]
    crashes_path = tmp_path / "crashes.json"
    crashes_path.write_text(json.dumps(crashes))

    sarif_path = tmp_path / "out.sarif"
    result = runner.invoke(
        app,
        [
            "cluster-crashes",
            str(crashes_path),
            "--format",
            "sarif",
            "--out",
            str(sarif_path),
        ],
    )
    assert result.exit_code == 0, result.output
    sarif = json.loads(sarif_path.read_text())
    assert sarif["version"] == "2.1.0"
    results = sarif["runs"][0]["results"]
    assert len(results) == 2

    junit_path = tmp_path / "out.xml"
    result = runner.invoke(
        app,
        [
            "cluster-crashes",
            str(crashes_path),
            "--format",
            "junit",
            "--out",
            str(junit_path),
        ],
    )
    assert result.exit_code == 0, result.output
    raw = junit_path.read_text()
    tree = ET.fromstring(raw)
    assert tree.tag == "testsuites"


def test_ci_gate_cli_pass_and_fail_exit_codes(tmp_path: Path) -> None:
    """ci-gate returns exit 0 on PASS and exit 1 on FAIL."""
    base = {
        "cov_edges": 100,
        "total_execs": 1000,
        "execs_per_sec": 100.0,
        "crashes": [],
    }
    good = {
        "cov_edges": 110,
        "total_execs": 1200,
        "execs_per_sec": 110.0,
        "crashes": [],
    }
    bad = {
        "cov_edges": 70,
        "total_execs": 900,
        "execs_per_sec": 90.0,
        "crashes": [],
    }
    base_path = tmp_path / "base.json"
    good_path = tmp_path / "good.json"
    bad_path = tmp_path / "bad.json"
    base_path.write_text(json.dumps(base))
    good_path.write_text(json.dumps(good))
    bad_path.write_text(json.dumps(bad))

    result = runner.invoke(
        app,
        ["ci-gate", str(base_path), str(good_path), "--json"],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["status"] == "PASS"

    result = runner.invoke(
        app,
        ["ci-gate", str(base_path), str(bad_path), "--json"],
    )
    assert result.exit_code == 1, result.output
    payload = json.loads(result.output)
    assert payload["status"] == "FAIL"
