"""Tests for the M275 repo readiness wizard."""
from __future__ import annotations

import json
from pathlib import Path

from fuzzer_llm.ingestion.repo_readiness import (
    RepoReadinessReport,
    assess_repo_readiness,
)


def test_assess_synthetic_multilang_repo(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nversion = "0.1.0"\n'
    )
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "demo"\nversion = "0.1.0"\n'
    )
    src = tmp_path / "src"
    src.mkdir()
    (src / "parser.py").write_text(
        "import json\nimport zipfile\n\n\n"
        "def parse_payload(data: bytes):\n"
        "    return json.loads(data)\n"
    )
    (src / "lib.rs").write_text(
        "pub unsafe fn raw_copy(p: *const u8) -> u8 { unsafe { *p } }\n"
    )
    (src / "net.c").write_text(
        "#include <string.h>\n"
        "void copy_pkt(char *d, const char *s) { memcpy(d, s, 4); }\n"
    )

    report = assess_repo_readiness(tmp_path)

    assert isinstance(report, RepoReadinessReport)
    assert "python" in report.detected_languages
    assert "rust" in report.detected_languages
    assert "c" in report.detected_languages
    assert report.rust_unsafe_sites >= 1
    assert 0 <= report.readiness_score <= 100
    assert report.tier in {"READY", "PARTIAL", "NEEDS_SETUP", "PRODUCTION_READY"}

    payload = report.to_dict()
    json.dumps(payload)

    markdown = report.to_markdown()
    assert "Readiness" in markdown or "Tier" in markdown


def test_assess_empty_dir_safe(tmp_path: Path) -> None:
    report = assess_repo_readiness(tmp_path)

    assert report.detected_languages == []
    assert report.build_systems == []
    assert report.top_targets == []
    assert report.rust_unsafe_sites == 0
    assert report.tier in {"READY", "PARTIAL", "NEEDS_SETUP", "PRODUCTION_READY"}


def test_assess_self_fuzzerllm_repo_smoke() -> None:
    report = assess_repo_readiness(Path("."), max_files=60)

    assert report.readiness_score > 0
    assert len(report.detected_languages) >= 1
    assert len(report.toolchains) >= 1
    assert len(report.onboarding_commands) >= 1
