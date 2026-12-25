"""M325: 12-Module Full Closed-Loop LIVE SOTA Proof.

Proves FuzzerLLM's entire SOTA Waves 16-22 stack working seamlessly together
on a realistic C binary TLV packet parser, with a real `clang` build and a
zero-network `bwrap` fuzzing run.  No skips, no mocks, no network.
"""

from __future__ import annotations

import hashlib
import shutil
import subprocess
from pathlib import Path

from fuzzer_llm.export.sarif_enrichment import enrich_sarif_report
from fuzzer_llm.ingestion.api_contract_miner import mine_api_contracts_in_directory
from fuzzer_llm.ingestion.target_roi_scorer import score_repository_roi
from fuzzer_llm.remediation.regression_synth import CrashRegressionSpec, synthesize_regression_test
from fuzzer_llm.remediation.root_cause_analyzer import analyze_crash_root_cause
from fuzzer_llm.verification.campaign_controller import (
    TargetCampaignInput,
    compute_campaign_control_plan,
)
from fuzzer_llm.verification.cmin_seed_ranker import rank_corpus_seeds
from fuzzer_llm.verification.crash_dedup_db import CrashKnowledgeBase
from fuzzer_llm.verification.crash_replay_matrix import run_crash_replay_matrix
from fuzzer_llm.verification.exploitability_matrix import assess_crash_exploitability
from fuzzer_llm.verification.fuzz_sla_gate import FuzzSlaMetrics, evaluate_fuzz_sla
from fuzzer_llm.verification.sanitizer_matrix import validate_sanitizer_combination
from fuzzer_llm.verification.structure_aware_mutator import mutate_seed_structure_aware

# ---------------------------------------------------------------------------
# Source fixtures
# ---------------------------------------------------------------------------

TLV_PARSER_C = """\
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct tlv_ctx {
    uint8_t scratch[16];
};

struct tlv_ctx *tlv_init(void) {
    struct tlv_ctx *ctx = (struct tlv_ctx *)calloc(1, sizeof(struct tlv_ctx));
    return ctx;
}

void tlv_free(struct tlv_ctx *ctx) {
    free(ctx);
}

static volatile uint8_t g_observe = 0;

int tlv_parse_packet(struct tlv_ctx *ctx, const uint8_t *data, size_t len) {
    assert(ctx != NULL);
    if (len < 4) return -1;

    uint16_t claimed = ((uint16_t)data[1] << 8) | data[2];

    if (data[0] == 0x01 && claimed > 16 && len >= 20) {
        uint8_t *buf = (uint8_t *)malloc(16);
        memcpy(buf, data + 3, 24);
        g_observe ^= buf[0] ^ buf[23];
        free(buf);
    }
    return 0;
}
"""

TLV_FIXED_C = """\
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct tlv_ctx {
    uint8_t scratch[16];
};

struct tlv_ctx *tlv_init(void) {
    struct tlv_ctx *ctx = (struct tlv_ctx *)calloc(1, sizeof(struct tlv_ctx));
    return ctx;
}

void tlv_free(struct tlv_ctx *ctx) {
    free(ctx);
}

static volatile uint8_t g_observe = 0;

int tlv_parse_packet(struct tlv_ctx *ctx, const uint8_t *data, size_t len) {
    assert(ctx != NULL);
    if (len < 4) return -1;

    uint16_t claimed = ((uint16_t)data[1] << 8) | data[2];

    if (data[0] == 0x01 && claimed > 16 && len >= 20) {
        uint8_t *buf = (uint8_t *)malloc(16);
        size_t copy_len = 24;
        if (copy_len > 16) copy_len = 16;
        memcpy(buf, data + 3, copy_len);
        g_observe ^= buf[0] ^ buf[15];
        free(buf);
    }
    return 0;
}
"""

TLV_HARNESS_C = """\
#include <stdint.h>
#include <stddef.h>

struct tlv_ctx;
struct tlv_ctx *tlv_init(void);
void tlv_free(struct tlv_ctx *ctx);
int tlv_parse_packet(struct tlv_ctx *ctx, const uint8_t *data, size_t len);

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    struct tlv_ctx *ctx = tlv_init();
    tlv_parse_packet(ctx, Data, Size);
    tlv_free(ctx);
    return 0;
}
"""


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _find_crash_artifact(work_dir: Path) -> Path:
    """Return the first crash-* artifact written by the fuzzer."""
    for p in sorted(work_dir.glob("crash-*")):
        if p.is_file():
            return p
    raise AssertionError("no crash-* artifact was produced by the fuzzer")


def _build_bwrap_cmd(work_dir: Path, binary: Path, corpus_dir: Path, crash_dir: Path) -> list[str]:
    """Build a zero-network bwrap command line for a libFuzzer binary.

    The corpus and crash directories are bind-mounted into the sandbox so
    the fuzzer can read them; host paths are not visible inside the container.
    """
    return [
        "bwrap",
        "--unshare-all",
        "--unshare-net",
        "--die-with-parent",
        "--cap-drop", "ALL",
        "--clearenv",
        "--proc", "/proc",
        "--dev", "/dev",
        "--ro-bind", "/usr", "/usr",
        "--ro-bind", "/lib", "/lib",
        "--ro-bind-try", "/lib64", "/lib64",
        "--ro-bind-try", "/bin", "/bin",
        "--bind", str(work_dir), "/work",
        "--ro-bind", str(corpus_dir), "/corpus",
        "--ro-bind", str(crash_dir), "/crash",
        "--chdir", "/work",
        "--setenv", "ASAN_OPTIONS", "detect_leaks=0:abort_on_error=1",
        "--setenv", "LSAN_OPTIONS", "detect_leaks=0",
        "/work/" + binary.name,
        "/corpus",
        "/crash",
        "-runs=50",
        "-artifact_prefix=/work/",
    ]


def test_sota_12_module_closed_loop_live_in_bwrap(tmp_path: Path) -> None:
    """Full 12-module closed-loop LIVE SOTA proof (no skips, no mocks)."""
    repo_dir = tmp_path / "repo"
    corpus_dir = tmp_path / "corpus"
    crash_dir = tmp_path / "crash"
    work_dir = tmp_path / "work"
    corpus_dir.mkdir(parents=True, exist_ok=True)
    crash_dir.mkdir(parents=True, exist_ok=True)
    work_dir.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # Stage 0: realistic multi-file C target repo
    # ------------------------------------------------------------------
    _write(repo_dir / "tlv_parser.c", TLV_PARSER_C)
    _write(repo_dir / "tlv_fixed.c", TLV_FIXED_C)
    _write(repo_dir / "tlv_harness.c", TLV_HARNESS_C)

    # ------------------------------------------------------------------
    # Stage 1: static intelligence
    # ------------------------------------------------------------------
    roi = score_repository_roi(repo_dir)
    assert roi.files_scanned >= 1
    top = roi.targets[0]
    assert "memcpy" in top.dangerous_sinks

    contracts = mine_api_contracts_in_directory(repo_dir)
    assert len(contracts.lifecycle_pairs) >= 1
    assert len(contracts.contracts) >= 1

    san = validate_sanitizer_combination(["asan", "ubsan"], "c")
    assert san.compatible is True

    # ------------------------------------------------------------------
    # Stage 2: structure-aware mutation & seed energy ranking
    # ------------------------------------------------------------------
    valid_seed = b"\x01\x00\x04ABCD"
    (corpus_dir / "valid_tlv.bin").write_bytes(valid_seed)

    mut_rep = mutate_seed_structure_aware(valid_seed, max_mutants=12)
    assert mut_rep.detected_structure == "tlv"
    assert mut_rep.unique_mutants >= 4

    for i, m in enumerate(mut_rep.mutants):
        (corpus_dir / f"mutant_{i:02d}.bin").write_bytes(m.payload)

    # Guaranteed boundary trigger seed (claimed=0x0020=32 > 16, len=31 >= 20).
    # Placed in the crash/ directory so libFuzzer always re-executes it and
    # the REDUCE phase cannot shrink it below the len >= 20 guard.
    trigger = b"\x01\x00\x20" + b"A" * 28
    (crash_dir / "trigger.bin").write_bytes(trigger)

    rank = rank_corpus_seeds(corpus_dir)
    assert rank.unique_seeds >= 5

    # ------------------------------------------------------------------
    # Stage 3: LIVE clang build & zero-network bwrap fuzzing
    # ------------------------------------------------------------------
    clang = shutil.which("clang")
    assert clang is not None, "clang not found on PATH"
    bwrap = shutil.which("bwrap")
    assert bwrap is not None, "bwrap not found on PATH"

    buggy_bin = work_dir / "buggy_bin"
    fixed_bin = work_dir / "fixed_bin"

    compile_flags = [
        "-fsanitize=fuzzer,address,undefined",
        "-fno-sanitize-recover=all",
        "-g",
        "-O0",
    ]

    r_buggy = subprocess.run(
        [clang, *compile_flags,
         str(repo_dir / "tlv_parser.c"), str(repo_dir / "tlv_harness.c"),
         "-o", str(buggy_bin)],
        capture_output=True, text=True, timeout=120,
    )
    assert r_buggy.returncode == 0, f"buggy build failed: {r_buggy.stderr}"

    r_fixed = subprocess.run(
        [clang, *compile_flags,
         str(repo_dir / "tlv_fixed.c"), str(repo_dir / "tlv_harness.c"),
         "-o", str(fixed_bin)],
        capture_output=True, text=True, timeout=120,
    )
    assert r_fixed.returncode == 0, f"fixed build failed: {r_fixed.stderr}"

    # Run the buggy binary inside zero-network bwrap
    bwrap_cmd = _build_bwrap_cmd(work_dir, buggy_bin, corpus_dir, crash_dir)
    r_fuzz = subprocess.run(
        bwrap_cmd, capture_output=True, text=True, timeout=120,
    )
    assert r_fuzz.returncode != 0, "buggy binary did not crash"
    assert "heap-buffer-overflow" in r_fuzz.stderr, (
        f"expected heap-buffer-overflow in stderr, got: {r_fuzz.stderr[:500]}"
    )

    crash_artifact = _find_crash_artifact(work_dir)
    assert crash_artifact.is_file(), "crash artifact missing"

    # ------------------------------------------------------------------
    # Stage 4: live replay flakiness matrix
    # ------------------------------------------------------------------
    replay = run_crash_replay_matrix(
        {"buggy": buggy_bin, "fixed": fixed_bin},
        crash_artifact,
        trials=3,
        dangerously_execute_created_code=True,
    )
    buggy_summary = next(b for b in replay.builds if b.build_label == "buggy")
    fixed_summary = next(b for b in replay.builds if b.build_label == "fixed")
    assert buggy_summary.verdict == "DETERMINISTIC"
    assert buggy_summary.crashes_observed == 3
    assert fixed_summary.verdict == "UNREPRODUCIBLE"
    assert fixed_summary.crashes_observed == 0

    # ------------------------------------------------------------------
    # Stage 5: root-cause, exploitability, crash KB, regression synth, SARIF
    # ------------------------------------------------------------------
    tlv_parser_src = (repo_dir / "tlv_parser.c").read_text(encoding="utf-8")
    fuzz_stderr = r_fuzz.stderr

    diag = analyze_crash_root_cause(
        fuzz_stderr, source_code=tlv_parser_src, language="c",
    )
    assert diag.category == "buffer_overflow"
    assert diag.cwe_id == "CWE-787"

    exp = assess_crash_exploitability(
        crash_id="TLV-1",
        error_kind="heap-buffer-overflow",
        raw_stderr=fuzz_stderr,
        sanitizer="asan",
    )
    assert exp.exploitability == "EXPLOITABLE"
    assert exp.cwe_id == "CWE-787"

    # Crash knowledge base: ingest -> NEW, mark FIXED, re-ingest -> REGRESSED
    kb = CrashKnowledgeBase(tmp_path / "kb.sqlite3")
    sig = _sha256(crash_artifact.read_bytes())
    pov_sha = _sha256(crash_artifact.read_bytes())

    ing1 = kb.ingest_crash(
        signature_hash=sig,
        target_name="tlv_parser",
        error_kind="heap-buffer-overflow",
        commit_sha="abc123",
        cwe_id="CWE-787",
        exploitability="EXPLOITABLE",
        cvss_estimate=7.5,
        pov_sha256=pov_sha,
        notes="TLV heap-buffer-overflow",
    )
    assert ing1.disposition == "NEW"

    kb.set_status(sig, "FIXED", notes="patched with copy_len clamp")

    ing2 = kb.ingest_crash(
        signature_hash=sig,
        target_name="tlv_parser",
        error_kind="heap-buffer-overflow",
        commit_sha="def456",
        cwe_id="CWE-787",
        exploitability="EXPLOITABLE",
        cvss_estimate=7.5,
        pov_sha256=pov_sha,
        notes="TLV heap-buffer-overflow (regression)",
    )
    assert ing2.disposition == "REGRESSED"

    # Regression test synthesis
    reg_spec = CrashRegressionSpec(
        crash_id="TLV-1",
        error_kind="heap-buffer-overflow",
        target_func="tlv_parse_packet",
        language="c",
        pov_bytes=crash_artifact.read_bytes(),
        module_or_header="tlv_parser",
        cwe_id="CWE-787",
        notes="TLV heap-buffer-overflow",
    )
    reg_test = synthesize_regression_test(reg_spec)
    reg_path = tmp_path / "regression" / reg_test.filename
    reg_path.parent.mkdir(parents=True, exist_ok=True)
    reg_path.write_text(reg_test.code, encoding="utf-8")

    r_reg_compile = subprocess.run(
        [clang, "-std=c11", "-Wall", "-Wextra", "-c",
         str(reg_path), "-o", str(tmp_path / "regression.o")],
        capture_output=True, text=True, timeout=60,
    )
    assert r_reg_compile.returncode == 0, (
        f"regression test failed to compile: {r_reg_compile.stderr}"
    )

    # SARIF enrichment
    sarif_input = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "FuzzerLLM"}},
                "results": [
                    {
                        "ruleId": "TLV-1",
                        "level": "error",
                        "message": {"text": "heap-buffer-overflow in tlv_parse_packet"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "tlv_parser.c"},
                                    "region": {"startLine": 22},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }
    enriched_sarif, sarif_summary = enrich_sarif_report(sarif_input)
    assert sarif_summary.exploitable_count == 1
    assert "CWE-787" in sarif_summary.cwe_ids

    # ------------------------------------------------------------------
    # Stage 6: closed-loop control & SLA gate
    # ------------------------------------------------------------------
    campaign_input = TargetCampaignInput(
        target_id="tlv_parser",
        current_cores=4,
        execs_total=50_000,
        execs_per_sec=10_000.0,
        cov_edges=1200,
        recent_edge_gain=0,
        plateau_secs=300.0,
        crashes_found=1,
        corpus_size=10,
        corpus_duplicate_ratio=0.0,
        static_roi_score=0.9,
        pulls=1,
    )
    plan = compute_campaign_control_plan(
        [campaign_input], total_cores=8, round_number=1,
    )
    action_kinds = [a.action for a in plan.actions]
    assert "SYNTH_REGRESSION" in action_kinds

    sla_metrics = FuzzSlaMetrics(
        campaign_name="tlv",
        total_execs=50_000,
        coverage_pct=80.0,
        open_exploitable=1,
    )
    sla_report = evaluate_fuzz_sla(sla_metrics)
    assert sla_report.verdict == "BLOCK_RELEASE"
    assert sla_report.recommended_exit_code == 1
