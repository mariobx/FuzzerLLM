"""End-to-end showcase: FuzzerLLM + Arena full defensive-QA lifecycle.

Runs the complete pipeline on a synthetic C packet-parser target inside
zero-network bwrap sandboxes:

  Stage 1  Static target intelligence (callgraph, bug-pattern transfer,
           branch solver, range-violation detection)
  Stage 2  Live sandboxed Arena fuzzing campaign (fuzzerllm-arena + bwrap)
  Stage 3  Fuzzy crash clustering & multi-format export
  Stage 4  Live sandboxed PoV patch verification
  Stage 5  FuzzBench-style CI regression gate

Fails cleanly when fuzzerllm-arena, clang, or bwrap is unavailable.
"""

from __future__ import annotations

import json
import shutil
import signal
import socket
import subprocess
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

from fuzzer_llm.cli.arena_cmd import find_arena_binary

# ---------------------------------------------------------------------------
# Tool availability detection
# ---------------------------------------------------------------------------

ARENA_BIN = find_arena_binary(Path(__file__).resolve().parents[1])
CLANG_BIN = shutil.which("clang")
BWRAP_BIN = shutil.which("bwrap")


def _free_port() -> int:
    """Return a free TCP port on 127.0.0.1."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _http_get(url: str) -> tuple[int, bytes]:
    """Perform a GET request and return (status_code, body_bytes)."""
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def _http_post(url: str, body: bytes | None = None, content_type: str = "application/json") -> tuple[int, bytes]:
    """Perform a POST request and return (status_code, body_bytes)."""
    req = urllib.request.Request(url, method="POST", data=body, headers={"Content-Type": content_type})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def _wait_for_health(base_url: str, timeout: float = 30.0) -> bool:
    """Poll /api/v1/health until it returns 200 or timeout expires."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            status, _ = _http_get(f"{base_url}/api/v1/health")
            if status == 200:
                return True
        except (OSError, urllib.error.URLError):
            pass
        time.sleep(0.5)
    return False


def _poll_crashes(base_url: str, timeout: float = 60.0) -> list[dict]:
    """Poll /api/v1/crashes until at least one crash is reported."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            status, body = _http_get(f"{base_url}/api/v1/crashes")
            if status == 200:
                data = json.loads(body)
                crashes = data if isinstance(data, list) else data.get("crashes", [])
                if crashes:
                    return crashes
        except (OSError, urllib.error.URLError, json.JSONDecodeError):
            pass
        time.sleep(1.0)
    return []


def test_full_lifecycle_roi_to_arena_to_cluster_to_patch_to_ci_gate(tmp_path: Path) -> None:
    """Execute the entire FuzzerLLM + Arena defensive QA lifecycle end-to-end."""
    from fuzzer_llm.cli.arena_manifest import write_arena_manifest
    from fuzzer_llm.ingestion.bug_pattern_transfer import scan_and_transfer_patterns
    from fuzzer_llm.ingestion.callgraph_centrality import build_callgraph_report
    from fuzzer_llm.remediation.patch_verifier import verify_c_patch_against_pov
    from fuzzer_llm.verification.branch_solver import solve_file_for_seeds, write_solved_seeds
    from fuzzer_llm.verification.ci_regression_gate import (
        CampaignMetrics,
        GateThresholds,
        evaluate_ci_gate,
        load_metrics_from_sqlite,
    )
    from fuzzer_llm.verification.crash_clusterer import RawCrashInput, cluster_crashes

    assert ARENA_BIN is not None, "fuzzerllm-arena binary not found"
    assert CLANG_BIN is not None, "clang not found on PATH"
    assert BWRAP_BIN is not None, "bwrap not found on PATH"

    # ========================================================================
    # Stage 1 — Static Target Intelligence
    # ========================================================================
    src_proj = tmp_path / "src_proj"
    src_proj.mkdir()

    parser_c = src_proj / "parser.c"
    parser_c.write_text(
        "#include <string.h>\n"
        "#include <stdint.h>\n"
        "#include <stddef.h>\n"
        "\n"
        "void copy_body(const uint8_t *src, size_t n) {\n"
        "    char local[8];\n"
        "    memcpy(local, src, n);\n"
        "    volatile char sink = local[0];\n"
        "    (void)sink;\n"
        "}\n"
        "\n"
        "int parse_packet(const uint8_t *data, size_t size) {\n"
        "    if (size < 16) return -1;\n"
        "    if (memcmp(data, \"SHOW2026\", 8) != 0) return -2;\n"
        "    copy_body(data + 8, size - 8);\n"
        "    return 0;\n"
        "}\n"
        "\n"
        "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n"
        "    return parse_packet(data, size);\n"
        "}\n"
    )

    # 1a. Call-graph centrality
    cg_report = build_callgraph_report(src_proj)
    all_names = {fn.name for fn in cg_report.ranked_targets}
    assert "parse_packet" in all_names, "parse_packet not discovered in callgraph"
    assert "copy_body" in all_names, "copy_body not discovered in callgraph"
    memcpy_nodes = [fn for fn in cg_report.ranked_targets if "memcpy" in fn.dangerous_sinks]
    assert memcpy_nodes, "memcpy sink not flagged in callgraph report"

    # 1b. Bug-pattern transfer
    transfer_report = scan_and_transfer_patterns(src_proj)
    assert transfer_report.files_scanned >= 1, "bug-pattern transfer scanned no files"

    # 1c. Branch solver — directed seed generation
    solve_report = solve_file_for_seeds(parser_c)
    assert len(solve_report.seeds) >= 1, "branch solver produced no seeds"
    solved_seed = solve_report.seeds[0]
    assert solved_seed.payload.startswith(b"SHOW2026"), (
        f"solved seed does not start with SHOW2026: {solved_seed.payload[:16]!r}"
    )
    assert len(solved_seed.payload) >= 16, (
        f"solved seed too short ({len(solved_seed.payload)} < 16)"
    )

    # 1d. Write solved seeds into the Arena corpus directory
    corpus_dir = tmp_path / "corpus"
    corpus_dir.mkdir()
    write_solved_seeds(solve_report.seeds, corpus_dir)
    assert any(corpus_dir.iterdir()), "no seed files written to corpus directory"

    # ========================================================================
    # Stage 2 — Live Sandboxed Arena Fuzzing Campaign
    # ========================================================================
    run_dir = tmp_path / "arena_run"
    run_dir.mkdir()

    # Copy parser.c into run_dir so Arena sees it
    (run_dir / "parser.c").write_text(parser_c.read_text())

    # Compile the target with ASan + libFuzzer at -O0 so ASan never
    # optimizes away the memcpy into the 8-byte stack buffer.
    binary_path = run_dir / "parser"
    compile_cmd = [
        CLANG_BIN,
        "-fsanitize=fuzzer,address",
        "-g",
        "-O0",
        str(run_dir / "parser.c"),
        "-o",
        str(binary_path),
    ]
    compile_result = subprocess.run(compile_cmd, capture_output=True, timeout=60)
    assert compile_result.returncode == 0, (
        f"clang compilation failed:\n{compile_result.stderr.decode(errors='replace')}"
    )

    # Write solved seeds into run_dir/corpus/parser so Arena picks them up
    arena_corpus_dir = run_dir / "corpus" / "parser"
    arena_corpus_dir.mkdir(parents=True)
    write_solved_seeds(solve_report.seeds, arena_corpus_dir)
    assert any(arena_corpus_dir.iterdir()), "no seed files written to arena corpus directory"

    # Generate the Arena manifest
    manifest_path = write_arena_manifest(
        run_dir,
        source_root=run_dir,
        campaign_name="showcase_v1",
    )
    assert manifest_path.exists(), "arena manifest was not written"

    # Boot fuzzerllm-arena
    port = _free_port()
    before_db = tmp_path / "arena_before.sqlite3"
    arena_cmd = [
        str(ARENA_BIN),
        "--manifest", str(manifest_path),
        "--dangerously-execute-created-code",
        "--host", "127.0.0.1",
        "--port", str(port),
        "--workers", "1",
        "--duration", "12",
        "--db", str(before_db),
        "--autostart",
    ]
    arena_proc = subprocess.Popen(
        arena_cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        base_url = f"http://127.0.0.1:{port}"
        assert _wait_for_health(base_url, timeout=30.0), "Arena /api/v1/health never returned 200"

        # Poll for the planted ASan stack-buffer-overflow crash
        crashes = _poll_crashes(base_url, timeout=60.0)
        assert crashes, "no crashes discovered by Arena within timeout"
        crash_id = crashes[0]["id"] if "id" in crashes[0] else str(crashes[0].get("crash_id", "0"))

        # Verify Prometheus metrics endpoint
        metrics_status, metrics_body = _http_get(f"{base_url}/api/v1/metrics/prometheus")
        assert metrics_status == 200, f"prometheus metrics returned {metrics_status}"
        assert b"arena_execs_total" in metrics_body, "arena_execs_total missing from metrics"

        # Triage the crash
        triage_status, triage_body = _http_post(
            f"{base_url}/api/v1/crashes/{crash_id}/triage",
            body=b'{"verdict":"true_bug"}',
        )
        assert triage_status == 200, f"triage returned {triage_status}"
        triage_data = json.loads(triage_body)
        verdict = triage_data.get("verdict", "")
        assert verdict in ("true_bug", "likely_false_crash", "needs_review"), (
            f"unexpected triage verdict: {verdict!r}"
        )

        # Export the campaign
        export_status, export_body = _http_get(f"{base_url}/api/v1/campaign/export")
        assert export_status == 200, f"campaign export returned {export_status}"
        assert len(export_body) > 0, "campaign export payload is empty"

        # Download the raw crashing PoV
        pov_status, pov_bytes = _http_get(f"{base_url}/api/v1/crashes/{crash_id}/download")
        assert pov_status == 200, f"PoV download returned {pov_status}"
        pov_path = tmp_path / "pov.bin"
        pov_path.write_bytes(pov_bytes)
        assert len(pov_bytes) > 0, "downloaded PoV is empty"
    finally:
        arena_proc.send_signal(signal.SIGTERM)
        try:
            arena_proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            arena_proc.kill()
            arena_proc.wait()

    # ========================================================================
    # Stage 3 — Fuzzy Crash Clustering & Multi-Format Export
    # ========================================================================
    raw_crashes = [
        RawCrashInput(
            crash_id=crash_id,
            error_kind="stack-buffer-overflow",
            stack_trace=(
                "ERROR: AddressSanitizer: stack-buffer-overflow in copy_body\n"
                "    #0 copy_body\n"
                "    #1 parse_packet\n"
                "    #2 LLVMFuzzerTestOneInput\n"
            ),
            sanitizer="asan",
            target_id="parser",
            artifact_path=str(pov_path),
        )
    ]
    cluster_report = cluster_crashes(raw_crashes)
    assert cluster_report.unique_clusters >= 1, "no crash clusters produced"
    ET.fromstring(cluster_report.to_junit_xml())  # must be valid XML
    sarif_doc = cluster_report.to_sarif()
    assert sarif_doc["version"] == "2.1.0", f"SARIF version is {sarif_doc['version']!r}"

    # ========================================================================
    # Stage 4 — Live Sandboxed PoV Patch Verification
    # ========================================================================
    # The patch adds a bounds check to copy_body.
    # Original parser.c lines:
    #   1: #include <string.h>
    #   2: #include <stdint.h>
    #   3: #include <stddef.h>
    #   4: (blank)
    #   5: void copy_body(const uint8_t *src, size_t n) {
    #   6:     char local[8];
    #   7:     memcpy(local, src, n);
    #   8:     volatile char sink = local[0];
    #   9:     (void)sink;
    #   10: }
    #   11: (blank)
    #   12: int parse_packet(const uint8_t *data, size_t size) {
    #   13:     if (size < 16) return -1;
    #   14:     if (memcmp(data, "SHOW2026", 8) != 0) return -2;
    #   15:     copy_body(data + 8, size - 8);
    #   16:     return 0;
    #   17: }
    #   18: (blank)
    #   19: int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    #   20:     return parse_packet(data, size);
    #   21: }
    #
    # Hunk starts at line 5, old count 6 (lines 5-10), new count 7 (lines 5-11).
    patch_diff = (
        "--- a/parser.c\n"
        "+++ b/parser.c\n"
        "@@ -5,6 +5,7 @@\n"
        " void copy_body(const uint8_t *src, size_t n) {\n"
        "     char local[8];\n"
        "+    if (n > sizeof(local)) n = sizeof(local);\n"
        "     memcpy(local, src, n);\n"
        "     volatile char sink = local[0];\n"
        "     (void)sink;\n"
    )

    verify_result = verify_c_patch_against_pov(
        source_dir=src_proj,
        harness_relpath="parser.c",
        pov_path=pov_path,
        patch_diff=patch_diff,
        dangerously_execute_created_code=True,
    )
    assert verify_result.before is not None, "before PoV run result is missing"
    assert verify_result.before.crashed is True, "before run did not crash (expected ASan overflow)"
    assert verify_result.after is not None, "after PoV run result is missing"
    assert verify_result.after.crashed is False, "after run still crashed (patch ineffective)"
    assert verify_result.verified is True, "patch verification did not confirm fix"

    # ========================================================================
    # Stage 5 — FuzzBench-Style CI Regression Gate
    # ========================================================================
    before_metrics = load_metrics_from_sqlite(before_db)

    # Baseline: clean run with no crashes
    clean_baseline = CampaignMetrics(
        campaign_id="baseline_clean",
        cov_edges=before_metrics.cov_edges,
        total_execs=before_metrics.total_execs,
        execs_per_sec=before_metrics.execs_per_sec,
        crashes=[],
    )

    # Candidate: the buggy run (has the true-bug crash)
    buggy_candidate = CampaignMetrics(
        campaign_id="showcase_v1",
        cov_edges=before_metrics.cov_edges,
        total_execs=before_metrics.total_execs,
        execs_per_sec=before_metrics.execs_per_sec,
        crashes=[{"id": crash_id, "verdict": "true_bug", "error_kind": "stack-buffer-overflow"}],
    )

    thresholds = GateThresholds()

    # FAIL: new true bug introduced
    fail_decision = evaluate_ci_gate(clean_baseline, buggy_candidate, thresholds=thresholds)
    assert fail_decision.status == "FAIL", f"expected FAIL, got {fail_decision.status}"
    assert fail_decision.exit_code == 1, f"expected exit_code 1, got {fail_decision.exit_code}"

    # PASS: fixed (no new true bugs)
    fixed_candidate = CampaignMetrics(
        campaign_id="showcase_v1_fixed",
        cov_edges=before_metrics.cov_edges,
        total_execs=before_metrics.total_execs,
        execs_per_sec=before_metrics.execs_per_sec,
        crashes=[],
    )
    pass_decision = evaluate_ci_gate(clean_baseline, fixed_candidate, thresholds=thresholds)
    assert pass_decision.status == "PASS", f"expected PASS, got {pass_decision.status}"
    assert pass_decision.exit_code == 0, f"expected exit_code 0, got {pass_decision.exit_code}"
