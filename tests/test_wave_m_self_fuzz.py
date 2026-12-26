"""Wave M M587: Adversarial Self-Fuzzing Suite v4."""
from __future__ import annotations

import random
import time

import pytest

from fuzzer_llm.harness_synthesis.boundary_seed_gen import extract_constraints, synthesize_boundary_seeds
from fuzzer_llm.target_ingestion.protocol_sniffer import ProtocolDetection, recommend_strategy, sniff_bytes
from fuzzer_llm.verification.oss_fuzz_build_linter import lint_build_sh, lint_dockerfile, lint_project_yaml


def _has_em_dash(s: str) -> bool:
    return "\u2014" in s


def _hostile_strings() -> list[str]:
    rng = random.Random(42)
    return [
        "", "A" * 200_000, "RUN " * 10_000, "\x00" * 4096, "\ud800\udfff",
        *["".join(chr(rng.randint(32, 0x2FFFF)) for _ in range(rng.randint(0, 60))) for _ in range(30)],
    ]


def _hostile_bytes() -> list[bytes]:
    rng = random.Random(99)
    return [b"", b"\x00" * 8192, b"\xff" * 8192, *[bytes(rng.randrange(256) for _ in range(rng.randint(0, 2048))) for _ in range(50)]]


def _hostile_sources() -> list[str]:
    rng = random.Random(7)
    return [
        "A" * 200_000,
        "if (size < 99999999999999999999999999999)",
        "0x" + "f" * 500,
        "\ud800\udfff",
        *["".join(chr(rng.randint(32, 0x2FFFF)) for _ in range(rng.randint(0, 80))) for _ in range(30)],
    ]


class TestLintersHostile:
    @pytest.mark.parametrize("payload", _hostile_strings())
    def test_lint_dockerfile_no_crash(self, payload: str) -> None:
        findings = lint_dockerfile(payload)
        for f in findings:
            assert not _has_em_dash(f.message)
            assert not _has_em_dash(f.fix_hint)

    @pytest.mark.parametrize("payload", _hostile_strings())
    def test_lint_build_sh_no_crash(self, payload: str) -> None:
        findings = lint_build_sh(payload)
        for f in findings:
            assert not _has_em_dash(f.message)
            assert not _has_em_dash(f.fix_hint)

    @pytest.mark.parametrize("payload", _hostile_strings())
    def test_lint_project_yaml_no_crash(self, payload: str) -> None:
        findings = lint_project_yaml(payload)
        for f in findings:
            assert not _has_em_dash(f.message)
            assert not _has_em_dash(f.fix_hint)


class TestSnifferHostile:
    @pytest.mark.parametrize("blob", _hostile_bytes())
    def test_sniff_bytes_valid_detection(self, blob: bytes) -> None:
        det = sniff_bytes(blob)
        assert isinstance(det, ProtocolDetection)
        assert 0.0 <= det.confidence <= 1.0
        assert len(det.recommended_mutators) > 0

    @pytest.mark.parametrize("blob", _hostile_bytes())
    def test_recommend_strategy_valid(self, blob: bytes) -> None:
        result = recommend_strategy(blob)
        assert 0.0 <= result["confidence"] <= 1.0
        assert len(result["mutators"]) > 0
        assert isinstance(result["protocol"], str)


class TestBoundarySeedHostile:
    @pytest.mark.parametrize("src", _hostile_sources())
    @pytest.mark.parametrize("lang", ["c", "rust", "python", "go"])
    def test_extract_constraints_no_crash(self, src: str, lang: str) -> None:
        constraints = extract_constraints(src, language=lang)
        assert isinstance(constraints, list)
        assert len(constraints) <= 256

    @pytest.mark.parametrize("src", _hostile_sources())
    @pytest.mark.parametrize("lang", ["c", "rust", "python", "go"])
    def test_seeds_are_bytes_and_bounded(self, src: str, lang: str) -> None:
        constraints = extract_constraints(src, language=lang)
        max_seeds = 64
        seeds = synthesize_boundary_seeds(constraints, max_seeds=max_seeds)
        assert len(seeds) <= max_seeds
        for s in seeds:
            assert isinstance(s, bytes)


class TestTotalBudget:
    def test_all_under_two_seconds(self) -> None:
        start = time.perf_counter()
        for p in _hostile_strings():
            lint_dockerfile(p)
            lint_build_sh(p)
            lint_project_yaml(p)
        for b in _hostile_bytes():
            sniff_bytes(b)
            recommend_strategy(b)
        for s in _hostile_sources():
            c = extract_constraints(s, language="c")
            synthesize_boundary_seeds(c, max_seeds=64)
        elapsed = time.perf_counter() - start
        assert elapsed < 2.0, f"Total elapsed {elapsed:.3f}s exceeds 2.0s budget"