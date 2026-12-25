"""M292 Realistic Multi-Parser Live Full-Stack Integration Proof.

Runs FuzzerLLM's entire modern stack end-to-end on a realistic mini C HTTP
header parser repo, proving every module from Waves 10-18 works seamlessly
together: static intelligence, super-seed corpus, build recipes, live
zero-network bwrap fuzzing, false-crash triage, clustering, regression
synthesis, and live fix proof.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from fuzzer_llm.export.build_recipe_synth import (
    BuildTargetSpec,
    synthesize_build_recipes,
    write_build_recipes,
)
from fuzzer_llm.ingestion.callgraph_centrality import build_callgraph_report
from fuzzer_llm.ingestion.repo_readiness import assess_repo_readiness
from fuzzer_llm.remediation.regression_synth import (
    CrashRegressionSpec,
    synthesize_regression_test,
    write_regression_test,
)
from fuzzer_llm.verification.crash_clusterer import RawCrashInput, cluster_crashes
from fuzzer_llm.verification.false_crash_reducer import analyze_crash_context
from fuzzer_llm.verification.fleet_planner import (
    HostSpec,
    TargetWeight,
    plan_fleet_deployment,
)
from fuzzer_llm.verification.harness_grader import grade_harness_file
from fuzzer_llm.verification.seed_pipeline import build_super_corpus


def _have_clang() -> bool:
    return shutil.which("clang") is not None


def _have_bwrap() -> bool:
    return shutil.which("bwrap") is not None


def _write_http_parser(repo: Path) -> None:
    """Create a realistic mini C HTTP header parser with a real ASan bug."""
    repo.mkdir(parents=True, exist_ok=True)

    (repo / "CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.10)\n"
        "project(http_parser C)\n"
        "add_executable(http_parser_asan http_parser.c)\n"
        "target_compile_options(http_parser_asan PRIVATE -fsanitize=address -O0)\n"
        "target_link_options(http_parser_asan PRIVATE -fsanitize=address)\n",
        encoding="utf-8",
    )

    (repo / "http_parser.c").write_text(
        "#include <stdio.h>\n"
        "#include <string.h>\n"
        "\n"
        "int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size) {\n"
        "    if (size >= 12 && memcmp(data, \"GET \", 4) == 0 && data[4] == '/' && data[5] == '!') {\n"
        "        char hdr[4];\n"
        "        memcpy(hdr, data, size);\n"
        "        volatile char s = hdr[0];\n"
        "        (void)s;\n"
        "    }\n"
        "    return 0;\n"
        "}\n",
        encoding="utf-8",
    )

    (repo / "build_asan.sh").write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "mkdir -p build\n"
        "clang -fsanitize=address -O0 -o build/http_parser_asan http_parser.c\n",
        encoding="utf-8",
    )
    (repo / "build_asan.sh").chmod(0o755)


def _write_fixed_http_parser(repo: Path) -> Path:
    """Write a bounds-checked fixed version of the HTTP parser."""
    fixed = repo / "http_fixed.c"
    fixed.write_text(
        "#include <stdio.h>\n"
        "#include <string.h>\n"
        "\n"
        "int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size) {\n"
        "    if (size >= 12 && memcmp(data, \"GET \", 4) == 0 && data[4] == '/' && data[5] == '!') {\n"
        "        char hdr[4];\n"
        "        size_t copy_len = size < 4 ? size : 4;\n"
        "        memcpy(hdr, data, copy_len);\n"
        "        volatile char s = hdr[0];\n"
        "        (void)s;\n"
        "    }\n"
        "    return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    return fixed


def _run_bwrap_fuzz(
    seeds_dir: Path,
    crashes_dir: Path,
    work_dir: Path,
    max_time: int = 6,
) -> tuple[int, str]:
    """Run the ASan binary inside a zero-network bwrap sandbox."""
    crashes_dir.mkdir(parents=True, exist_ok=True)
    work_dir.mkdir(parents=True, exist_ok=True)

    cmd = [
        "bwrap",
        "--unshare-all",
        "--unshare-net",
        "--die-with-parent",
        "--cap-drop", "ALL",
        "--clearenv",
        "--ro-bind", "/usr", "/usr",
        "--ro-bind-try", "/lib", "/lib",
        "--ro-bind-try", "/lib64", "/lib64",
        "--ro-bind-try", "/bin", "/bin",
        "--bind", str(work_dir), "/work",
        "--ro-bind", str(seeds_dir), "/seeds",
        "--bind", str(crashes_dir), "/crashes",
        "--proc", "/proc",
        "--dev", "/dev",
        "--setenv", "ASAN_OPTIONS", "detect_leaks=0:abort_on_error=1",
        "--chdir", "/work",
        "/work/build/http_parser_asan",
        "/seeds",
        "-artifact_prefix=/crashes/",
        f"-max_total_time={max_time}",
    ]
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=120,
    )
    return proc.returncode, proc.stderr


def _run_bwrap_fixed(
    work_dir: Path,
) -> int:
    """Run the fixed binary on the PoV inside a zero-network bwrap sandbox."""
    work_dir.mkdir(parents=True, exist_ok=True)
    cmd = [
        "bwrap",
        "--unshare-all",
        "--unshare-net",
        "--die-with-parent",
        "--cap-drop", "ALL",
        "--clearenv",
        "--ro-bind", "/usr", "/usr",
        "--ro-bind-try", "/lib", "/lib",
        "--ro-bind-try", "/lib64", "/lib64",
        "--ro-bind-try", "/bin", "/bin",
        "--bind", str(work_dir), "/work",
        "--proc", "/proc",
        "--dev", "/dev",
        "--setenv", "ASAN_OPTIONS", "detect_leaks=0:abort_on_error=1",
        "--chdir", "/work",
        "/work/fixed_http_parser",
        "/work/pov.bin",
    ]
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=60,
    )
    return proc.returncode


def test_full_stack_mini_http_parser_find_triage_cluster_regress_in_bwrap(
    tmp_path: Path,
) -> None:
    """End-to-end: static intel -> super-seed -> build -> live fuzz -> triage -> cluster -> regression -> fix proof."""
    if not _have_clang():
        pytest.skip("clang not available")
    if not _have_bwrap():
        pytest.skip("bwrap not available")

    repo = tmp_path / "repo"
    _write_http_parser(repo)

    # ------------------------------------------------------------------
    # Stage 1: Static Intelligence
    # ------------------------------------------------------------------
    readiness = assess_repo_readiness(repo)
    assert "c" in readiness.detected_languages, (
        f"Expected 'c' in detected_languages, got {readiness.detected_languages}"
    )
    assert readiness.readiness_score > 0, (
        f"Expected readiness_score > 0, got {readiness.readiness_score}"
    )

    cg = build_callgraph_report(repo)
    assert len(cg.ranked_targets) >= 1, (
        f"Expected at least 1 ranked target, got {len(cg.ranked_targets)}"
    )

    grade = grade_harness_file(repo / "http_parser.c")
    assert grade.total_score > 0, (
        f"Expected total_score > 0, got {grade.total_score}"
    )

    fleet = plan_fleet_deployment(
        "http-audit",
        [HostSpec("ananke", 8, 32.0)],
        [TargetWeight("http_parser", "c", "build/http_parser_asan", 9.0)],
    )
    assert len(fleet.assignments) >= 1, (
        f"Expected at least 1 fleet assignment, got {len(fleet.assignments)}"
    )

    # ------------------------------------------------------------------
    # Stage 2: Super-Seed Corpus + Build Recipes
    # ------------------------------------------------------------------
    super_rep = build_super_corpus(repo, tmp_path / "super")
    assert super_rep.minimized_seeds_total >= 1, (
        f"Expected minimized_seeds_total >= 1, got {super_rep.minimized_seeds_total}"
    )

    recipes = synthesize_build_recipes(
        BuildTargetSpec(
            name="http_parser",
            language="c",
            harness_path="http_parser.c",
            sanitizers=["asan"],
        )
    )
    write_build_recipes(recipes, repo)

    build_proc = subprocess.run(
        ["bash", "build_asan.sh"],
        cwd=repo,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert build_proc.returncode == 0, (
        f"build_asan.sh failed (rc={build_proc.returncode}): {build_proc.stderr}"
    )
    assert (repo / "build" / "http_parser_asan").is_file(), (
        "Expected build/http_parser_asan to exist after build"
    )

    # ------------------------------------------------------------------
    # Stage 3: Live Zero-Network bwrap Fuzzing
    # ------------------------------------------------------------------
    seeds_dir = tmp_path / "super" / "corpus"
    crashes_dir = tmp_path / "crashes"
    work_dir = tmp_path / "work"

    work_dir.mkdir(parents=True, exist_ok=True)
    (work_dir / "build").mkdir(parents=True, exist_ok=True)
    shutil.copy2(repo / "build" / "http_parser_asan", work_dir / "build" / "http_parser_asan")

    rc, stderr = _run_bwrap_fuzz(
        seeds_dir=seeds_dir,
        crashes_dir=crashes_dir,
        work_dir=work_dir,
        max_time=6,
    )

    assert rc != 0, (
        f"Expected non-zero exit from fuzzer (crash detected), got rc={rc}"
    )
    assert "AddressSanitizer" in stderr, (
        f"Expected 'AddressSanitizer' in stderr, got: {stderr[:500]}"
    )

    crash_files = sorted(crashes_dir.iterdir())
    assert len(crash_files) >= 1, (
        f"Expected at least 1 crash artifact in {crashes_dir}, found {len(crash_files)}"
    )

    # ------------------------------------------------------------------
    # Stage 4: False-Crash Triage + Clustering + Regression + Fix Proof
    # ------------------------------------------------------------------
    harness_code = (repo / "http_parser.c").read_text(encoding="utf-8")
    verdict = analyze_crash_context(
        error_kind="stack-buffer-overflow",
        stack_trace=stderr,
        harness_code=harness_code,
    )
    assert verdict.verdict != "likely_false_crash", (
        f"Expected a real crash verdict, got '{verdict.verdict}'"
    )

    clusters = cluster_crashes(
        [
            RawCrashInput(
                crash_id="http-1",
                error_kind="stack-buffer-overflow",
                stack_trace=stderr,
                sanitizer="asan",
            )
        ]
    )
    assert len(clusters.clusters) == 1, (
        f"Expected exactly 1 cluster, got {len(clusters.clusters)}"
    )

    junit_xml = clusters.to_junit_xml()
    ET.fromstring(junit_xml)

    sarif_str = clusters.to_sarif()
    json.dumps(sarif_str)

    pov_bytes = crash_files[0].read_bytes()
    reg = synthesize_regression_test(
        CrashRegressionSpec(
            crash_id="http-1",
            error_kind="stack-buffer-overflow",
            target_func="LLVMFuzzerTestOneInput",
            language="c",
            pov_bytes=pov_bytes,
        )
    )
    reg_path = write_regression_test(reg, tmp_path / "reg")
    assert reg_path.is_file(), f"Expected regression test file at {reg_path}"

    # ------------------------------------------------------------------
    # Live Fix Proof: compile fixed parser + regression, run in bwrap
    # ------------------------------------------------------------------
    fixed_src = _write_fixed_http_parser(repo)

    fixed_binary = tmp_path / "fixed_http_parser"
    compile_proc = subprocess.run(
        ["clang", "-fsanitize=address", "-O0", "-o", str(fixed_binary), str(reg_path), str(fixed_src)],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert compile_proc.returncode == 0, (
        f"Failed to compile fixed parser: {compile_proc.stderr}"
    )

    reg_binary = tmp_path / "reg_test"
    reg_compile = subprocess.run(
        [
            "clang",
            "-fsanitize=address",
            "-O0",
            "-o",
            str(reg_binary),
            str(reg_path),
            str(fixed_src),
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert reg_compile.returncode == 0, (
        f"Failed to compile regression test: {reg_compile.stderr}"
    )

    fix_work = tmp_path / "fix_work"
    fix_work.mkdir(parents=True, exist_ok=True)
    shutil.copy2(fixed_binary, fix_work / "fixed_http_parser")
    (fix_work / "pov.bin").write_bytes(pov_bytes)

    fix_rc = _run_bwrap_fixed(work_dir=fix_work)
    assert fix_rc == 0, (
        f"Expected fixed parser to exit 0 on PoV, got rc={fix_rc}"
    )
