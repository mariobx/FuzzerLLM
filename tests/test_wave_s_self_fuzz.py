"""Wave S M635: Unit Tests + CLI Tests + Adversarial Self-Fuzz Suite v10."""

from __future__ import annotations

import json
import random
import time
from pathlib import Path

import typer
from typer.testing import CliRunner

from fuzzer_llm.cli.wave_s_cmd import register_wave_s_cmds
from fuzzer_llm.target_ingestion.build_system_detector import (
    detect_all_build_systems,
    detect_build_system,
)
from fuzzer_llm.verification.corpus_clusterer import (
    cluster_corpus_seeds,
)


def _make_http_seed(marker: bytes) -> bytes:
    """Build a near-identical HTTP seed with a small varying marker."""
    base = (
        b"GET /api/v1/resource HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"User-Agent: fuzzer-llm/1.0\r\n"
        b"Accept: application/json\r\n"
        b"X-Trace-Id: 0123456789abcdef\r\n"
        b"Connection: keep-alive\r\n\r\n"
    )
    return base + marker


def _make_elf_seed() -> bytes:
    """Build a large, structurally distinct ELF-like seed."""
    header = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8
    body = bytes(
        (i * 37 + 11) % 256 for i in range(2048)
    )
    return header + body


def test_simhash_clusterer_dedups_near_dups() -> None:
    seeds = {
        "http_a": _make_http_seed(b"\x00\x01"),
        "http_b": _make_http_seed(b"\x00\x02"),
        "http_c": _make_http_seed(b"\x00\x03"),
        "elf_big": _make_elf_seed(),
    }
    report = cluster_corpus_seeds(seeds, max_hamming=12)

    # Near-identical HTTP seeds collapse into one cluster; ELF stays separate.
    assert report.total_seeds == 4
    assert report.cluster_count == 2
    assert report.duplicate_count == 2

    # Smallest seed in the HTTP cluster is the representative.
    http_clusters = [
        c for c in report.clusters
        if any(m.startswith("http_") for m in c.member_ids)
    ]
    assert len(http_clusters) == 1
    http_cluster = http_clusters[0]
    assert set(http_cluster.member_ids) == {"http_a", "http_b", "http_c"}
    assert http_cluster.representative_id == "http_a"

    # ELF seed cluster is standalone.
    elf_clusters = [
        c for c in report.clusters if "elf_big" in c.member_ids
    ]
    assert len(elf_clusters) == 1
    assert elf_clusters[0].member_ids == ("elf_big",)

    # Empty & tiny seeds are handled without error.
    tiny = cluster_corpus_seeds({"empty": b"", "one": b"x", "two": b"yz"})
    assert tiny.total_seeds == 3
    assert tiny.cluster_count >= 1
    assert cluster_corpus_seeds({}).total_seeds == 0


def test_build_system_detector_all_ecosystems(tmp_path: Path) -> None:
    cases = {
        "Cargo.toml": ("cargo", "rust"),
        "CMakeLists.txt": ("cmake", "c_cpp"),
        "go.mod": ("go_mod", "go"),
        "pyproject.toml": ("pyproject", "python"),
        "package.json": ("npm", "ts"),
    }
    for marker, (expected_system, expected_lang) in cases.items():
        repo = tmp_path / f"repo_{expected_system}"
        repo.mkdir()
        (repo / marker).write_text("")
        spec = detect_build_system(repo)
        assert spec.build_system == expected_system
        assert spec.language == expected_lang
        assert spec.offline_build_cmd, f"{expected_system} missing build cmd"
        assert spec.sanitizer_flags, f"{expected_system} missing san flags"

    # Unknown empty dir yields unknown spec.
    unknown = tmp_path / "unknown"
    unknown.mkdir()
    spec = detect_build_system(unknown)
    assert spec.build_system == "unknown"
    assert spec.language == "unknown"

    # Multi-language repo detects all systems.
    multi = tmp_path / "multi"
    multi.mkdir()
    (multi / "Cargo.toml").write_text("")
    (multi / "go.mod").write_text("module x\n")
    (multi / "pyproject.toml").write_text("")
    detected = detect_all_build_systems(multi)
    detected_names = {s.build_system for s in detected}
    assert {"cargo", "go_mod", "pyproject"} <= detected_names


def test_wave_s_cli_round_trips(tmp_path: Path) -> None:
    app = typer.Typer()
    register_wave_s_cmds(app)
    runner = CliRunner()

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Cargo.toml").write_text("")
    (repo / "go.mod").write_text("module example.com/m\n")

    # Single detection -> valid JSON, exit 0.
    res_single = runner.invoke(app, ["detect-build-system", str(repo)])
    assert res_single.exit_code == 0, res_single.stdout
    payload_single = json.loads(res_single.stdout)
    assert isinstance(payload_single, dict)
    assert payload_single["build_system"] == "cargo"

    # --all detection -> valid JSON list, exit 0.
    res_all = runner.invoke(
        app, ["detect-build-system", str(repo), "--all"]
    )
    assert res_all.exit_code == 0, res_all.stdout
    payload_all = json.loads(res_all.stdout)
    assert isinstance(payload_all, list)
    assert {item["build_system"] for item in payload_all} >= {
        "cargo",
        "go_mod",
    }

    # cluster-corpus -> valid JSON, exit 0.
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "http_a").write_bytes(_make_http_seed(b"\x00\x01"))
    (corpus / "http_b").write_bytes(_make_http_seed(b"\x00\x02"))
    (corpus / "elf_big").write_bytes(_make_elf_seed())

    res_cluster = runner.invoke(
        app, ["cluster-corpus", str(corpus)]
    )
    assert res_cluster.exit_code == 0, res_cluster.stdout
    payload_cluster = json.loads(res_cluster.stdout)
    assert isinstance(payload_cluster, dict)
    assert payload_cluster["total_seeds"] == 3
    assert payload_cluster["cluster_count"] >= 1

    # Missing dir -> non-zero exit code.
    res_missing = runner.invoke(
        app, ["detect-build-system", str(tmp_path / "nope")]
    )
    assert res_missing.exit_code != 0

    res_missing_cluster = runner.invoke(
        app, ["cluster-corpus", str(tmp_path / "nope_cluster")]
    )
    assert res_missing_cluster.exit_code != 0


def test_wave_s_adversarial_torture_under_budget() -> None:
    rng = random.Random(0x5A17_C0DE)
    blobs: dict[str, bytes] = {
        "empty": b"",
        "zeros": b"\x00" * 4096,
    }
    for i in range(60):
        length = rng.randint(0, 512)
        blobs[f"rand_{i:03d}"] = bytes(
            rng.randrange(256) for _ in range(length)
        )

    start = time.monotonic()
    for max_hamming in (-5, 0, 64, 999):
        report = cluster_corpus_seeds(blobs, max_hamming=max_hamming)
        assert report.total_seeds == len(blobs)
        assert report.cluster_count >= 1
        assert report.duplicate_count >= 0

    # Nonexistent directory is tolerated without raising.
    spec = detect_build_system(Path("/nonexistent/path/repo"))
    assert spec.build_system == "unknown"
    assert detect_all_build_systems(Path("/nonexistent/path/repo")) == []

    elapsed = time.monotonic() - start
    assert elapsed < 2.0, f"torture took too long: {elapsed:.3f}s"