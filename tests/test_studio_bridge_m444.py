"""Tests for the Studio bridge actions (studio-rank / studio-fuzz / etc.)."""

import json

from fuzzer_llm.cli.studio_bridge import handle_studio_action

_SAMPLE_C = """
#include <stdint.h>
#include <stddef.h>

int parse_packet(const uint8_t *buf, size_t len) {
    if (len < 4) {
        return -1;
    }
    return (int)(buf[0] + buf[1]);
}
"""

_SAMPLE_PY = """
def decode_payload(data: bytes) -> bytes:
    if not data:
        return b""
    return data[::-1]
"""


def _write_sources(tmp_path):
    (tmp_path / "packet.c").write_text(_SAMPLE_C)
    (tmp_path / "decoder.py").write_text(_SAMPLE_PY)
    return tmp_path


def test_studio_rank_scans_temp_source_dir(tmp_path):
    _write_sources(tmp_path)
    events = []
    res = handle_studio_action(
        "studio-rank",
        {"source_dir": str(tmp_path), "allowed_roots": [str(tmp_path)]},
        emit_progress=events.append,
    )
    assert res["ok"] is True
    assert len(res["candidates"]) >= 1
    assert len(events) >= 1
    for candidate in res["candidates"]:
        assert candidate["symbol"]
        assert candidate["file"]
        assert candidate["language"]
        assert isinstance(candidate["risk_score"], (int, float))


def test_studio_rank_rejects_path_traversal(tmp_path):
    events = []
    res = handle_studio_action(
        "studio-rank",
        {
            "source_dir": str(tmp_path / ".." / ".." / "etc"),
            "allowed_roots": [str(tmp_path)],
        },
        emit_progress=events.append,
    )
    assert res["ok"] is False
    assert "error" in res
    message = res["error"].lower()
    assert "traversal" in message or "outside allowed roots" in message


def test_studio_fuzz_generates_artifacts_and_oss_fuzz(tmp_path):
    _write_sources(tmp_path)
    events = []
    res = handle_studio_action(
        "studio-fuzz",
        {
            "source_dir": str(tmp_path),
            "selected_symbols": ["parse_packet"],
            "allowed_roots": [str(tmp_path)],
        },
        emit_progress=events.append,
    )
    assert res["ok"] is True
    assert len(res["targets"]) >= 1
    target = res["targets"][0]
    assert target["harness_code"]
    assert target["dockerfile"]
    assert target["build_sh"]
    assert target["project_yaml"]
    usage = res["usage"]
    for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
        assert isinstance(usage[key], int)


def test_studio_repair_produces_unified_diff_and_redacts_secrets(tmp_path):
    secret = "sk-ant-api03-SECRETKEY1234567890"
    harness = (
        "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n"
        "    // key: " + secret + "\n"
        "    return parse_packet(data, size);\n"
        "}\n"
    )
    compiler_error = (
        "error: implicit declaration of function 'parse_packet'\n"
        f"note: key embedded in log {secret}"
    )
    res = handle_studio_action(
        "studio-repair",
        {
            "harness_code": harness,
            "compiler_error": compiler_error,
        },
    )
    assert res["ok"] is True
    assert isinstance(res["repair"]["unified_diff"], str)
    assert "SECRETKEY1234567890" not in json.dumps(res)


def test_studio_load_run_reads_legacy_and_oss_fuzz_folder(tmp_path):
    (tmp_path / "ranking.json").write_text(json.dumps({"candidates": [{"symbol": "parse_packet"}]}))
    (tmp_path / "summary.json").write_text(json.dumps({"ok": True}))
    (tmp_path / "fuzz_parse.c").write_text("int LLVMFuzzerTestOneInput(const uint8_t *d, size_t s);\n")
    (tmp_path / "Dockerfile").write_text("FROM gcr.io/oss-fuzz-base/base-builder\n")
    (tmp_path / "build.sh").write_text("#!/bin/bash\ncompile_fuzzer\n")
    (tmp_path / "project.yaml").write_text("language: c\n")
    res = handle_studio_action(
        "studio-load-run",
        {"path": str(tmp_path), "allowed_roots": [str(tmp_path)]},
    )
    assert res["ok"] is True
    assert len(res["targets"]) >= 1
    assert res["targets"][0]["dockerfile"]
    assert len(res["candidates"]) >= 1


def test_studio_improve_from_arena_builds_guidance():
    res = handle_studio_action(
        "studio-improve-from-arena",
        {
            "target_id": "t1",
            "blockers": [
                {
                    "file": "a.c",
                    "line": 42,
                    "function_name": "parse",
                    "blocker_kind": "magic_bytes",
                }
            ],
            "partial_branches": [
                {"file": "a.c", "line": 44, "taken_count": 5, "not_taken_count": 0}
            ],
        },
    )
    assert res["ok"] is True
    assert "42" in res["guidance"]
    assert res["target_id"] == "t1"