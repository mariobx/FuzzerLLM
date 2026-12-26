"""M659: Wave V Self-Fuzz v13 + Integration Tests.

Integration surface covering the harness determinism auditor, the smart seed
synthesizer, the Wave V typer CLI, and the AnomalyWatch frontend contract.
Pure pytest + stdlib, no network, fully deterministic.
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path

import typer
from typer.testing import CliRunner

from fuzzer_llm.cli.wave_v_cmd import register_wave_v_cmds
from fuzzer_llm.target_ingestion.smart_seed_synthesizer import (
    SUPPORTED_PROTOCOLS,
    write_seed_pack,
)
from fuzzer_llm.verification.harness_determinism_audit import (
    audit_harness_determinism,
)

ARENA_SRC = Path("arena/web/src/components")

CLEAN_PYTHON = """\
def add(a: int, b: int) -> int:
    return a + b
"""

FLAKY_PYTHON = """\
import random
import socket
import time


def compute() -> str:
    clock = time.time()
    value = random.random()
    sock = socket.socket()
    return repr((clock, value, sock))
"""

FLAKY_RUST = """\
use std::time::SystemTime;

fn main() {
    let now = SystemTime::now();
    let n = rand::thread_rng().gen_range(0..100);
    println!("{:?} {}", now, n);
}
"""


def _findings_categories(report: object) -> list[str]:
    return [f["category"] for f in report["findings"]]


def test_harness_determinism_audit_multilang_and_redos(tmp_path: Path) -> None:
    clean = tmp_path / "clean.py"
    clean.write_text(CLEAN_PYTHON, encoding="utf-8")

    clean_report = audit_harness_determinism(
        clean.read_text(encoding="utf-8"),
        language="auto",
        file_path=str(clean),
    )
    assert clean_report.is_deterministic is True
    assert clean_report.determinism_score >= 90.0

    flaky = tmp_path / "flaky.py"
    flaky.write_text(FLAKY_PYTHON, encoding="utf-8")
    flaky_report = audit_harness_determinism(
        flaky.read_text(encoding="utf-8"),
        language="auto",
        file_path=str(flaky),
    )
    assert flaky_report.is_deterministic is False
    categories = _findings_categories(flaky_report.to_dict())
    assert "wall_clock" in categories
    assert "unseeded_rng" in categories
    assert "network_io" in categories

    flaky_rust = tmp_path / "flaky.rs"
    flaky_rust.write_text(FLAKY_RUST, encoding="utf-8")
    flaky_rust_report = audit_harness_determinism(
        flaky_rust.read_text(encoding="utf-8"),
        language="auto",
        file_path=str(flaky_rust),
    )
    assert flaky_rust_report.is_deterministic is False

    pattern = r"(a+)+$"
    adversarial_input = "a" * (120 * 1024)
    deadline = time.monotonic() + 5.0
    audit_harness_determinism(
        pattern + "\n" + adversarial_input,
        language="python",
        file_path="<redos>",
    )
    assert time.monotonic() < deadline
    assert time.monotonic() - (deadline - 5.0) < 1.0


def test_smart_seed_synthesizer_all_protocols_and_manifest(tmp_path: Path) -> None:
    protocols = list(SUPPORTED_PROTOCOLS) + ["all", "bogus_proto"]
    assert "all" in protocols
    assert "bogus_proto" in protocols

    for proto in protocols:
        out_dir = tmp_path / proto
        out_dir.mkdir(parents=True, exist_ok=True)

        manifest = write_seed_pack(proto, out_dir)
        assert manifest.seed_count >= 3

        manifest_file = out_dir / "manifest.json"
        assert manifest_file.is_file()

        payload = json.loads(manifest_file.read_text(encoding="utf-8"))
        entries = payload["entries"]
        assert len(entries) >= 3
        for entry in entries:
            seed_bytes = (out_dir / entry["filename"]).read_bytes()
            assert entry["sha256"] == __import__("hashlib").sha256(seed_bytes).hexdigest()


def test_wave_v_cli_round_trips(tmp_path: Path) -> None:
    app = typer.Typer()
    register_wave_v_cmds(app)
    runner = CliRunner()

    harness = tmp_path / "harness.py"
    harness.write_text(CLEAN_PYTHON, encoding="utf-8")

    audit_result = runner.invoke(app, ["audit-harness-determinism", str(harness)])
    assert audit_result.exit_code == 0
    payload = json.loads(audit_result.stdout)
    assert "determinism_score" in payload

    out_dir = tmp_path / "tlv_corpus"
    synth_result = runner.invoke(app, ["synth-seed-pack", "tlv", str(out_dir)])
    assert synth_result.exit_code == 0
    synth_payload = json.loads(synth_result.stdout)
    assert synth_payload["seed_count"] >= 4


def test_wave_v_anomaly_card_antislop_and_mount() -> None:
    card_path = ARENA_SRC / "AnomalyWatchCard.tsx"
    card_text = card_path.read_text(encoding="utf-8")

    hex_literal = re.compile(r"#[0-9a-fA-F]{6}\b|#[0-9a-fA-F]{3}\b")
    assert hex_literal.search(card_text) is None

    assert "\u2014" not in card_text
    assert "\u2013" not in card_text

    assert "dangerouslySetInnerHTML" not in card_text

    overview_path = ARENA_SRC / "OverviewView.tsx"
    overview_text = overview_path.read_text(encoding="utf-8")
    assert "AnomalyWatchCard" in overview_text
    assert "<AnomalyWatchCard" in overview_text