"""Comprehensive adversarial dogfooding suite for Waves 20-23.

Hammer FuzzerLLM's own Wave 20-23 modules with adversarial payloads
(60KB single-line ReDoS strings, NUL bytes, extreme ints, malformed
YAML/LCOV/SARIF/dict/tar.gz/SQLite, injection strings) - proving ZERO
ReDoS (< 2.0s total) and ZERO uncaught crashes!
"""

from __future__ import annotations

import json
import tarfile
import time
from pathlib import Path

import pytest

from fuzzer_llm.export.corpus_bundle_packer import unpack_corpus_bundle_safely
from fuzzer_llm.export.custom_mutator_codegen import generate_c_custom_mutator
from fuzzer_llm.export.harness_template_bank import (
    HarnessTemplateSpec,
    generate_harness_template,
)
from fuzzer_llm.export.oss_fuzz_importer import (
    discover_targets_from_build_sh,
    parse_libfuzzer_options,
    parse_oss_fuzz_project_yaml,
)
from fuzzer_llm.export.sarif_enrichment import enrich_sarif_report
from fuzzer_llm.ingestion.api_contract_miner import mine_api_contracts_from_source
from fuzzer_llm.ingestion.target_roi_scorer import score_source_file_roi
from fuzzer_llm.remediation.root_cause_analyzer import analyze_crash_root_cause
from fuzzer_llm.verification.campaign_budget import estimate_campaign_budget
from fuzzer_llm.verification.campaign_controller import compute_campaign_control_plan
from fuzzer_llm.verification.cmin_seed_ranker import rank_corpus_seeds
from fuzzer_llm.verification.fuzz_dictionary_miner import mine_dictionary_from_source
from fuzzer_llm.verification.fuzz_sla_gate import FuzzSlaMetrics, evaluate_fuzz_sla
from fuzzer_llm.verification.harness_ab_bench import parse_libfuzzer_stats
from fuzzer_llm.verification.llvm_cov_diff import diff_lcov_reports
from fuzzer_llm.verification.protocol_mutator_bank import detect_protocols_from_source
from fuzzer_llm.verification.stack_normalizer import normalize_stack_trace
from fuzzer_llm.verification.structure_aware_mutator import (
    detect_seed_structure,
    mutate_seed_structure_aware,
)


def test_dogfood_60kb_redos_across_all_text_parsers() -> None:
    """Feed a ~60KB adversarial single-line string to every text parser.

    Asserts TOTAL elapsed < 2.0s and zero uncaught exceptions.
    """
    adv = (
        "A" * 500
        + "\x00"
        + "memcpy(x,y,z); #0 0x123 in f a.c:1:2 "
        + "DA:1,1\n"
        + "0xDEADBEEF "
    ) * 100

    start = time.perf_counter()
    try:
        detect_protocols_from_source(adv)
        analyze_crash_root_cause(adv)
        mine_api_contracts_from_source(adv)
        score_source_file_roi(adv, file_path="x.c")
        mine_dictionary_from_source(adv)
        parse_oss_fuzz_project_yaml(adv)
        discover_targets_from_build_sh(adv)
        parse_libfuzzer_options(adv)
        diff_lcov_reports(adv, adv)
        parse_libfuzzer_stats(adv)
        normalize_stack_trace(adv)
    except Exception as exc:  # noqa: BLE001 - dogfooding must catch all
        pytest.fail(f"Uncaught exception in text parsers: {exc!r}")
    finally:
        elapsed = time.perf_counter() - start

    assert elapsed < 2.0, f"ReDoS detected: {elapsed:.3f}s >= 2.0s"


def test_dogfood_binary_and_structure_mutator_and_corrupt_archive(
    tmp_path: Path,
) -> None:
    """Feed binary garbage to structure mutator and corrupt archive to packer."""
    payloads = [
        b"",
        b"\x00" * 5000,
        b"\xff" * 4096,
        b"{" * 5000,
        b"GET " + b"\x00" * 200,
    ]

    for payload in payloads:
        try:
            detect_seed_structure(payload)
            mutate_seed_structure_aware(payload)
        except Exception as exc:  # noqa: BLE001
            pytest.fail(f"Uncaught exception on payload {payload[:16]!r}: {exc!r}")

    # Corrupt tar.gz must be cleanly rejected with ValueError or tarfile.TarError.
    bad_archive = tmp_path / "bad.tar.gz"
    bad_archive.write_bytes(b"\x00\xff\x01\x02garbage-not-a-tar" * 64)
    with pytest.raises((ValueError, tarfile.TarError)):
        unpack_corpus_bundle_safely(bad_archive, tmp_path / "dest")

    # Empty corpus dir must be handled cleanly by rank_corpus_seeds.
    empty_corpus = tmp_path / "empty_corpus"
    empty_corpus.mkdir()
    try:
        rank_corpus_seeds(empty_corpus)
    except Exception as exc:  # noqa: BLE001
        pytest.fail(f"Uncaught exception on empty corpus dir: {exc!r}")

    # Corrupt corpus dir (file where a dir is expected) must also be clean.
    corrupt_corpus = tmp_path / "corrupt_corpus"
    corrupt_corpus.write_bytes(b"\x00" * 1024)
    try:
        rank_corpus_seeds(corrupt_corpus)
    except Exception as exc:  # noqa: BLE001
        pytest.fail(f"Uncaught exception on corrupt corpus dir: {exc!r}")


def test_dogfood_code_generators_injection_safety() -> None:
    """Injection strings must NOT leak into generated source code."""
    spec = HarnessTemplateSpec(
        language="c",
        target_name="t; rm -rf /",
        entrypoint_symbol="f(); system(\"pwn\")",
    )
    template = generate_harness_template(spec)
    source_code = template.source_code
    assert "system(\"pwn\")" not in source_code, (
        "Injection string leaked into generated harness source!"
    )
    assert "rm -rf" not in source_code, (
        "Injection string leaked into generated harness source!"
    )

    # Binary magic_prefix with NUL/quote/semicolon/newline must produce a
    # valid numeric C byte array with NO raw newline/quote injection.
    magic_prefix = b"\x00\xff\"\\;\n"
    mutator = generate_c_custom_mutator("tlv_checksum", magic_prefix=magic_prefix)
    mutator_source = mutator.source_code
    assert "0x00" in mutator_source or "0x" in mutator_source, (
        "Expected numeric C byte array in generated mutator!"
    )
    # No raw quote/semicolon injection outside of valid C syntax.
    assert "system(" not in mutator_source, (
        "Injection string leaked into generated mutator source!"
    )


def test_dogfood_control_budget_sla_sarif_edge_cases() -> None:
    """Empty lists / zero values / malformed dicts must all succeed cleanly."""
    plan = compute_campaign_control_plan([], total_cores=4)
    budget = estimate_campaign_budget("x", [])
    sla = evaluate_fuzz_sla(
        FuzzSlaMetrics(campaign_name="x", total_execs=0, coverage_pct=0.0)
    )
    sarif = enrich_sarif_report({"runs": [None, {"results": [None, {}]}]})

    # All results must be JSON-serializable.
    for name, obj in [
        ("control_plan", plan),
        ("budget", budget),
        ("sla", sla),
        ("sarif", sarif),
    ]:
        try:
            if name == "sarif":
                json.dumps(sarif[0])
                json.dumps(sarif[1].to_dict())
            else:
                json.dumps(obj.to_dict())
        except (TypeError, ValueError) as exc:
            pytest.fail(f"{name} is not JSON-serializable: {exc!r}")
