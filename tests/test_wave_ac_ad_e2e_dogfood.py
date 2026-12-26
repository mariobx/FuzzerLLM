import json
import sqlite3
import struct
from pathlib import Path

from fuzzer_llm.benchmarks.fuzzbench_rank_sbom import (
    build_corpus_sbom,
    rank_engines_friedman,
)
from fuzzer_llm.benchmarks.release_gate import (
    evaluate_release_gate,
    load_campaign_metrics,
    render_release_gate_markdown,
)
from fuzzer_llm.ingestion.introspector_blocker import score_introspector_blockers
from fuzzer_llm.verification.format_profiler import (
    format_profile_to_afl_dict,
    profile_corpus_format,
)


def test_corpus_profile_to_afl_dict_and_sbom_chain(tmp_path: Path) -> None:
    """Test the chain from raw corpus profiling to AFL dictionary and SBOM generation."""
    corpus_dir = tmp_path / "corpus"
    corpus_dir.mkdir()

    # 1. PNG magic file
    png_file = corpus_dir / "img_01.png"
    png_file.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 10)

    # 2. u16 BE length-framed packets
    packet_file = corpus_dir / "pkt_01.bin"
    packet_data = struct.pack(">H", 4) + b"DATA"
    packet_file.write_bytes(packet_data)

    # 3. HTTP request seeds
    http_file = corpus_dir / "req_01.txt"
    http_file.write_text("GET /index.html HTTP/1.1\r\nHost: localhost\r\n\r\n")

    # Run profiling chain
    profile = profile_corpus_format(corpus_dir)
    afl_dict = format_profile_to_afl_dict(profile)
    sbom = build_corpus_sbom(corpus_dir, campaign_id="dogfood_test")

    # Verifications
    assert len(afl_dict.strip().split("\n")) > 0
    assert "magic_0" in afl_dict or "tok_0" in afl_dict
    assert sbom["total_files"] == 3
    assert sbom["corpus_digest"] != ""

    # Determinism check
    sbom_again = build_corpus_sbom(corpus_dir, campaign_id="dogfood_test")
    assert sbom["corpus_digest"] == sbom_again["corpus_digest"]


def test_two_sqlite_campaigns_to_signed_release_gate_and_friedman_ranking(tmp_path: Path) -> None:
    """Test the chain from SQLite metrics to signed release gates and Friedman ranking."""
    def create_db(path: Path, cov: int, tps: float, crit: int) -> None:
        conn = sqlite3.connect(path)
        conn.execute("CREATE TABLE telemetry_snapshots (id INTEGER, aggregate_json TEXT)")
        conn.execute("CREATE TABLE crashes (signature TEXT, severity TEXT)")
        agg = json.dumps({"cov_edges": cov, "execs_per_sec": tps, "total_execs": 1000, "stability_pct": 95.0})
        conn.execute("INSERT INTO telemetry_snapshots VALUES (1, ?)", (agg,))
        if crit > 0:
            conn.execute("INSERT INTO crashes VALUES ('sig_crit', 'critical')")
        for i in range(crit):
            conn.execute("INSERT INTO crashes VALUES (?, 'critical')", (f"crit_{i}",))
        conn.commit()
        conn.close()

    base_db = tmp_path / "baseline.db"
    cand_db = tmp_path / "candidate.db"

    # Baseline: 1200 cov, 5000 tps, 1 medium crash (not critical)
    create_db(base_db, 1200, 5000.0, 0)
    # Candidate: 1450 cov, 5800 tps, 0 critical crashes
    create_db(cand_db, 1450, 5800.0, 0)

    # 1. Release Gate Chain
    base_metrics = load_campaign_metrics(base_db)
    cand_metrics = load_campaign_metrics(cand_db)
    report = evaluate_release_gate(base_metrics, cand_metrics)

    assert report["verdict"] == "PASS"
    assert len(report["signature_sha256"]) == 64
    md = render_release_gate_markdown(report)
    assert "Verdict: PASS" in md
    assert "—" not in md and "–" not in md  # No em/en dashes

    # 2. Friedman + Introspector Loop
    # Mock engine scores for Friedman
    engine_scores = {
        "engine_a": [100.0, 110.0, 105.0],
        "engine_b": [120.0, 130.0, 125.0],
    }
    rank_res = rank_engines_friedman(engine_scores)
    assert "engine_b" in rank_res["engines"]

    # Mock introspector summary
    summary = {
        "functions": [
            {"function": "main_loop", "cyclomatic_complexity": 60, "reachable": True, "branch_count": 150, "sanitizer_distance": 2},
            {"function": "dead_code", "cyclomatic_complexity": 10, "reachable": False, "branch_count": 5, "sanitizer_distance": 50},
        ]
    }
    blocker_res = score_introspector_blockers(summary)
    assert blocker_res["total_functions"] == 2
    assert blocker_res["findings"][0]["function"] == "main_loop"