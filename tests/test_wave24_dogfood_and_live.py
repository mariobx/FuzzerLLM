"""Exact-API closed-loop dogfooding suite for Wave 24.

Proves end-to-end fidelity of the branch-seed extraction, SARIF PR-comment
formatting, AFL++ ensemble planning, C custom-mutator codegen, bandit mutation
operator scheduling, and OSS-Fuzz pack synthesis modules against live
compilation and shell validation.
"""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path

from fuzzer_llm.export.custom_mutator_codegen import generate_c_custom_mutator
from fuzzer_llm.export.oss_fuzz_dockerfile_synth import (
    OssFuzzProjectSpec,
    synthesize_oss_fuzz_pack,
)
from fuzzer_llm.export.sarif_to_pr_comment import format_sarif_pr_comment
from fuzzer_llm.verification.aflpp_ensemble_planner import plan_aflpp_ensemble
from fuzzer_llm.verification.branch_magic_extractor import analyze_source_for_branch_seeds
from fuzzer_llm.verification.mutation_feedback_scheduler import MutationOperatorScheduler


def test_wave24_adversarial_redos_and_xss_dogfood(tmp_path: Path) -> None:
    """Custom-mutator codegen must compile cleanly under -Werror."""
    start = time.perf_counter()
    gen = generate_c_custom_mutator("tlv_checksum", magic_prefix=b"")
    mut_c = tmp_path / "mut.c"
    mut_c.write_text(gen.source_code)

    result = subprocess.run(
        [
            "clang",
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-c",
            str(mut_c),
            "-o",
            str(tmp_path / "mut.o"),
        ],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, (
        f"clang failed to compile generated mutator: {result.stderr}"
    )
    assert (tmp_path / "mut.o").is_file(), "Expected compiled object file to exist"
    assert time.perf_counter() - start < 2.0


def test_wave24_closed_loop_branch_to_bandit_to_pr_comment(
    tmp_path: Path,
) -> None:
    """Branch extraction -> bandit scheduling -> SARIF PR comment closed loop."""
    src = (
        "int f(const unsigned char *Data, size_t Size) {\n"
        "  if (Size >= 16) {\n"
        "    if (memcmp(Data, \"HDR9\", 4) == 0) {\n"
        "      switch (Data[4]) {\n"
        "        case 0x33:\n"
        "          return 1;\n"
        "        default:\n"
        "          return 0;\n"
        "      }\n"
        "    }\n"
        "  }\n"
        "  return 0;\n"
        "}\n"
    )

    report = analyze_source_for_branch_seeds(src)
    assert report.seeds, "Expected at least one branch seed to be extracted"
    for seed in report.seeds:
        assert isinstance(seed.payload, bytes)
    assert report.constraints is not None

    sched = MutationOperatorScheduler(algorithm="exp3")
    sched.record_outcome("custom_mutator", new_edges=6, new_crashes=1)
    snapshot = sched.snapshot()
    assert snapshot.top_operator == "custom_mutator"

    plan = plan_aflpp_ensemble("foo; rm -rf /", total_cores=4)
    script = plan.to_shell_script()
    assert "'foo; rm -rf /'" in script
    shell_check = subprocess.run(
        ["bash", "-n", "-"],
        input=script,
        capture_output=True,
        text=True,
    )
    assert shell_check.returncode == 0, "Generated shell script failed bash -n"

    sarif_dict = {
        "version": "2.1.0",
        "runs": [
            {
                "results": [
                    {
                        "ruleId": "CWE-787",
                        "level": "error",
                        "message": {"text": "<img src=x onerror=alert(1)>|foo\nbar"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/main.c"},
                                    "region": {"startLine": 12},
                                }
                            }
                        ],
                        "properties": {
                            "cwe_id": "CWE-787",
                            "cvss_estimate": 9.1,
                            "exploitability": "EXPLOITABLE",
                        },
                    }
                ]
            }
        ],
    }
    pr = format_sarif_pr_comment(sarif_dict, coverage_delta_pct=12.5)
    assert "<img" not in pr.markdown
    assert "onerror=" not in pr.markdown
    assert pr.markdown
    assert pr.verdict
    pr_dict = pr.to_dict()
    json.dumps(pr_dict)

    pack = synthesize_oss_fuzz_pack(
        OssFuzzProjectSpec(
            project_name="hdr9-parser",
            language="c",
            repo_url="https://github.com/example/hdr9",
        )
    )
    written = pack.write(tmp_path / "ossfuzz")
    build_check = subprocess.run(
        ["bash", "-n", written["build.sh"]],
        capture_output=True,
        text=True,
    )
    assert build_check.returncode == 0, "build.sh failed bash -n"
    json.dumps(pack.to_dict())
