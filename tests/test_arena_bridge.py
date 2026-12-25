import json
from pathlib import Path
from typing import Any

from fuzzer_llm.cli.arena_bridge import handle_bridge_request


def test_false_crash_check_c_harness(tmp_path: Any) -> None:
    """
    Tests the false_crash_check action by providing a temporary C harness file.
    """
    harness = tmp_path / "harness.c"
    harness.write_text("int main() { return 0; }")

    req = {
        "action": "false_crash_check",
        "language": "c",
        "harness_path": str(harness),
    }

    res = handle_bridge_request(req)

    assert res["ok"] is True
    assert "low_risk" in res
    assert "risks" in res


def test_export_sarif_writes_valid_2_1_0(tmp_path: Any) -> None:
    """
    Tests the export_sarif action and verifies the output file is valid SARIF 2.1.0.
    """
    out = tmp_path / "report.sarif"
    crashes = [
        {
            "target_id": "t1",
            "error_kind": "heap-buffer-overflow",
            "top_frame": "parse_value cJSON.c:42",
            "signature": "abcdef1234567890",
            "severity": "critical",
        }
    ]

    req = {
        "action": "export_sarif",
        "crashes": crashes,
        "out_path": str(out),
    }

    res = handle_bridge_request(req)

    assert res["ok"] is True
    assert out.is_file()

    with open(out, encoding="utf-8") as f:
        sarif_data = json.load(f)

    assert sarif_data["version"] == "2.1.0"
    # Verify at least one run contains the crash info
    assert len(sarif_data["runs"]) > 0


def test_ai_boost_refuses_without_danger_flag() -> None:
    """
    Tests that ai_boost refuses to execute if the danger flag is False.
    """
    req = {
        "action": "ai_boost",
        "target_id": "t1",
        "mode": "seeds",
        "dangerously_execute_created_code": False,
    }

    res = handle_bridge_request(req)

    assert res["ok"] is False
    assert "dangerously_execute_created_code" in res["error"]


def test_unknown_action_returns_error() -> None:
    """
    Tests that an unrecognized action returns an error.
    """
    req = {"action": "invalid_action_name"}

    res = handle_bridge_request(req)

    assert res["ok"] is False


def test_triage_false_crash_real_bug_vs_harness_crash() -> None:
    """
    Tests triage_false_crash distinguishes between real bugs and harness-induced crashes.
    """
    # Case 1: Real bug in target source
    req_real = {
        "action": "triage_false_crash",
        "language": "c",
        "error_kind": "heap-buffer-overflow",
        "stack_trace": "#0 0x5555 in parse_hdr parser.c:22\n#1 0x5556 in LLVMFuzzerTestOneInput fuzz.c:10",
        "harness_code": "if (Size < 4) return 0;",
        "target_source": "void parse_hdr(const char *p) {}",
    }
    res_real = handle_bridge_request(req_real)
    assert res_real["ok"] is True
    assert res_real["verdict"] == "true_bug"
    assert "parse_hdr" in res_real["top_frame"]

    # Case 2: Crash is caused by the harness itself
    req_harness = {
        "action": "triage_false_crash",
        "language": "c",
        "error_kind": "SEGV",
        "stack_trace": "#0 0x5556 in LLVMFuzzerTestOneInput fuzz.c:10",
        "harness_code": "parse_hdr(NULL);",
    }
    res_harness = handle_bridge_request(req_harness)
    assert res_harness["ok"] is True
    assert res_harness["verdict"] == "likely_false_crash"
    assert res_harness["crash_frame_in_harness"] is True


def test_verify_patch_refuses_without_danger_flag(tmp_path: Any) -> None:
    """
    Tests that verify_patch refuses to execute if the danger flag is False.
    """
    req = {
        "action": "verify_patch",
        "source_dir": str(tmp_path),
        "patch_diff": "",
        "poc_path": str(tmp_path / "poc"),
        "dangerously_execute_created_code": False,
    }
    res = handle_bridge_request(req)
    assert res["ok"] is False
    assert "dangerously_execute_created_code" in res["error"]


def test_triage_false_crash_reads_harness_path(tmp_path: Any) -> None:
    """
    Tests triage_false_crash can read the harness from a file path.
    """
    harness_file = tmp_path / "harness.py"
    harness_file.write_text("def TestOneInput(data):\n    int(data.decode())\n")

    req = {
        "action": "triage_false_crash",
        "language": "python",
        "error_kind": "uncaught_exception",
        "stack_trace": "ValueError: invalid literal",
        "harness_path": str(harness_file),
    }
    res = handle_bridge_request(req)
    assert res["ok"] is True
    assert res["verdict"] == "likely_false_crash"


def test_bridge_exploit_advisory_static() -> None:
    """
    Tests the exploit_advisory action produces a well-formed security advisory.
    """
    req = {
        "action": "exploit_advisory",
        "crash_id": "c-99",
        "error_kind": "stack-buffer-overflow",
        "raw_stderr": "WRITE of size 32",
        "sanitizer": "asan",
        "target_name": "http_parser",
        "pov_sha256": "deadbeef",
    }

    res = handle_bridge_request(req)

    assert res["ok"] is True
    assert res["exploitability"] == "EXPLOITABLE"
    assert res["cwe_id"] == "CWE-787"
    assert res["cvss_estimate"] >= 8.0
    assert "CWE-787" in res["advisory_markdown"]
    assert "deadbeef" in res["advisory_markdown"]


def test_bridge_bandit_schedule_static() -> None:
    """
    Tests the bandit_schedule action allocates all cores and favors the hot target.
    """
    req = {
        "action": "bandit_schedule",
        "total_cores": 8,
        "total_rounds": 20,
        "targets": [
            {
                "target_id": "stalled",
                "current_cores": 6,
                "plateau_secs": 1800.0,
                "recent_edge_gain": 0,
                "crashes_found": 0,
                "pulls": 15,
            },
            {
                "target_id": "hot",
                "current_cores": 2,
                "plateau_secs": 0.0,
                "recent_edge_gain": 90,
                "crashes_found": 2,
                "pulls": 4,
            },
        ],
    }

    res = handle_bridge_request(req)

    assert res["ok"] is True
    assert res["total_cores"] == 8
    decisions = res["decisions"]
    assert sum(d["recommended_cores"] for d in decisions) == 8

    cores_by_id = {d["target_id"]: d["recommended_cores"] for d in decisions}
    assert cores_by_id["hot"] > cores_by_id["stalled"]


def test_bridge_root_cause_action() -> None:
    """
    Tests the root_cause action returns a well-formed root-cause analysis.
    """
    req = {
        "action": "root_cause",
        "raw_stderr": "WRITE of size 8\n#0 0x401234 in parse parser.c:4\n",
        "source_code": "void parse() {\nint a;\nint b;\nmemcpy(dst, src, n);\n}\n",
        "language": "c",
        "error_kind": "heap-buffer-overflow",
    }

    res = handle_bridge_request(req)

    assert res["ok"] is True
    assert res["category"] == "buffer_overflow"
    assert res["cwe_id"] == "CWE-787"
    assert res["crash_line"] == 4
    assert "--- " in res["unified_diff_hint"]


def test_bridge_rank_seeds_action(tmp_path: Path) -> None:
    """
    Tests the rank_seeds action ranks seeds and detects duplicates.
    """
    corpus = tmp_path / "corpus"
    corpus.mkdir()

    (corpus / "seed1.bin").write_bytes(b"AAAA")
    (corpus / "seed2.bin").write_bytes(b"BBBB")
    (corpus / "seed3.bin").write_bytes(b"AAAA")

    req = {
        "action": "rank_seeds",
        "corpus_dir": str(corpus),
    }

    res = handle_bridge_request(req)

    assert res["ok"] is True
    assert res["total_seeds"] == 3
    assert res["duplicate_seeds"] == 1
    assert len(res["entries"]) == 3


def test_bridge_branch_seeds_action(tmp_path: Path) -> None:
    """
    Tests the branch_seeds action extracts constraints from C source and writes seeds.
    """
    src = tmp_path / "parser.c"
    src.write_text(
        "if (Size < 12) return 0; "
        "if (memcmp(Data, \"MAGIC\", 5) != 0) return 0; "
        "switch (Data[5]) { case 0x42: break; }"
    )

    req = {
        "action": "branch_seeds",
        "source_files": [str(src)],
        "corpus_dir": str(tmp_path / "corpus"),
    }

    res = handle_bridge_request(req)

    assert res["ok"] is True
    assert res["constraints_found"] >= 3
    assert res["seeds_written"] >= 2
    assert len(res["seed_filenames"]) == res["seeds_written"]
    for name in res["seed_filenames"]:
        assert (tmp_path / "corpus" / name).is_file()
