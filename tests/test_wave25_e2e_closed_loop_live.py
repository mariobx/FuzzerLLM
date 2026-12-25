"""Full Wave 25 closed-loop live bwrap proof chaining all six SOTA modules.

End-to-end pipeline on a realistic CRC32-guarded C heap-overflow target:
concolic constraint solving -> differential patch verification (live clang +
zero-net bwrap) -> coverage-guided minimization -> seed lineage tracing ->
differential telemetry -> offline campaign dossier.
"""

from __future__ import annotations

import json
from pathlib import Path

from fuzzer_llm.export.fuzzing_campaign_report import (
    CampaignFindingSummary,
    CampaignReportInput,
    generate_campaign_report,
)
from fuzzer_llm.verification.concolic_constraint_solver import (
    BufferConstraint,
    solve_buffer_constraints,
)
from fuzzer_llm.verification.corpus_seed_lineage import (
    SeedLineageNode,
    analyze_seed_lineage,
)
from fuzzer_llm.verification.coverage_guided_minimizer import (
    SeedCoverageProfile,
    minimize_corpus_set_cover,
)
from fuzzer_llm.verification.differential_patch_harness import (
    verify_c_security_patch,
)
from fuzzer_llm.verification.fuzzbench_telemetry_exporter import (
    compare_fuzzer_trials,
)

PRE_PATCH_C = """\
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    if (Size < 24) return 0;
    if (memcmp(Data, "PKT9", 4) != 0) return 0;
    if ((uint8_t)(Data[6] + Data[7]) != 0xCC) return 0;
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < 20; i++) {
        crc ^= Data[i];
        for (int k = 0; k < 8; k++) {
            crc = (crc & 1u) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
        }
    }
    crc ^= 0xFFFFFFFFu;
    uint32_t want = ((uint32_t)Data[20] << 24) | ((uint32_t)Data[21] << 16) | ((uint32_t)Data[22] << 8) | (uint32_t)Data[23];
    if (crc != want) return 0;
    char *buf = malloc(8);
    memcpy(buf, Data, Size);
    volatile char c = buf[0];
    (void)c;
    free(buf);
    return 0;
}
"""

POST_PATCH_C = """\
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    if (Size < 24) return 0;
    if (memcmp(Data, "PKT9", 4) != 0) return 0;
    if ((uint8_t)(Data[6] + Data[7]) != 0xCC) return 0;
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < 20; i++) {
        crc ^= Data[i];
        for (int k = 0; k < 8; k++) {
            crc = (crc & 1u) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
        }
    }
    crc ^= 0xFFFFFFFFu;
    uint32_t want = ((uint32_t)Data[20] << 24) | ((uint32_t)Data[21] << 16) | ((uint32_t)Data[22] << 8) | (uint32_t)Data[23];
    if (crc != want) return 0;
    char *buf = malloc(8);
    size_t copy_len = Size < 8 ? Size : 8;
    memcpy(buf, Data, copy_len);
    volatile char c = buf[0];
    (void)c;
    free(buf);
    return 0;
}
"""


def test_wave25_full_closed_loop_crc32_solve_patch_verify_and_report(
    tmp_path: Path,
) -> None:
    # Stage 1: concolic constraint solving for the 24-byte PKT9/CRC32 frame.
    solved = solve_buffer_constraints(
        [
            BufferConstraint(kind="magic_bytes", offset=0, value=b"PKT9"),
            BufferConstraint(kind="u16_be", offset=4, value=0x0010),
            BufferConstraint(kind="byte_sum", offset=6, span_start=7, value=0xCC),
            BufferConstraint(kind="crc32_be", offset=20, span_start=0, span_end=20),
        ],
        base_length=24,
    )
    assert solved.satisfiable is True
    assert len(solved.payload) == 24

    # Stage 2: live clang + zero-net bwrap differential patch verification.
    patch_rep = verify_c_security_patch(
        pre_patch_source=PRE_PATCH_C,
        post_patch_source=POST_PATCH_C,
        poc_seed=solved.payload,
        benign_seeds=[b"hi", b"PKT9\x00\x01"],
        dangerously_execute_created_code=True,
    )
    assert patch_rep.verdict == "PATCH_VERIFIED"
    assert patch_rep.pre_patch_poc.crashed is True
    assert patch_rep.post_patch_poc.crashed is False
    assert patch_rep.benign_passed == 2

    # Stage 3: coverage-guided corpus minimization (set-cover).
    min_rep = minimize_corpus_set_cover(
        profiles=[
            SeedCoverageProfile(seed_id="s0", size_bytes=24, covered_edges={1, 2, 3, 4, 5}),
            SeedCoverageProfile(seed_id="s1", size_bytes=8, covered_edges={1, 2, 3}),
            SeedCoverageProfile(seed_id="s2", size_bytes=8, covered_edges={4, 5, 6}),
        ],
    )
    assert min_rep.coverage_retention_pct == 100.0
    assert min_rep.pruned_seeds == 1

    # Stage 4: seed lineage tracing across the closed loop.
    lin_rep = analyze_seed_lineage(
        [
            SeedLineageNode(
                seed_id="root",
                parent_id=None,
                operator="initial",
                new_edges=3,
                is_crash=False,
                size_bytes=8,
            ),
            SeedLineageNode(
                seed_id="concolic",
                parent_id="root",
                operator="concolic",
                new_edges=2,
                is_crash=False,
                size_bytes=24,
            ),
            SeedLineageNode(
                seed_id="crash",
                parent_id="concolic",
                operator="crash",
                new_edges=1,
                is_crash=True,
                size_bytes=24,
            ),
        ]
    )
    assert lin_rep.crash_count == 1
    assert "flowchart TD" in lin_rep.to_mermaid()

    # Stage 5: differential fuzzbench telemetry comparison.
    stat_rep = compare_fuzzer_trials(
        "pkt9_crc32",
        "fuzzerllm",
        [95, 98, 97, 99, 96, 100],
        "baseline",
        [12, 15, 11, 14, 13, 16],
    )
    assert stat_rep.statistically_significant is True
    assert stat_rep.winner == "fuzzerllm"

    # Stage 6: offline HTML + Markdown + JSON campaign dossier.
    campaign = generate_campaign_report(
        CampaignReportInput(
            campaign_name="wave25_pkt9_crc32",
            sla_verdict="PASS",
            total_execs=1000,
            peak_edges=42,
            corpus_size=10,
            duration_secs=120.0,
            findings=(
                CampaignFindingSummary(
                    crash_id="heap-buffer-overflow-fixed",
                    target="PKT9 CRC32 frame memcpy",
                    cwe_id="CWE-787",
                    cvss_score=7.5,
                    exploitability="high",
                    summary="IEEE CRC32-guarded PKT9 frame memcpy overflow fixed.",
                ),
            ),
            recommendations=(
                "Add bounds checks on all memcpy destinations.",
                "Gate release behind SLA verification.",
            ),
        )
    )
    written = campaign.write(tmp_path)
    assert (tmp_path / "campaign_report.html").is_file()
    assert (tmp_path / "campaign_report.md").is_file()
    assert (tmp_path / "campaign_report.json").is_file()
    assert len(written) == 3
    json.dumps(campaign.to_dict())
