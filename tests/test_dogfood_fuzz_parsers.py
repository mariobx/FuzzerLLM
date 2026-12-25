"""M285 dogfooding adversarial fuzz tests for FuzzerLLM's own parsers and defenses."""
from __future__ import annotations

import json
import random
import xml.etree.ElementTree as ET
from pathlib import Path

from fuzzer_llm.ingestion.callgraph_centrality import build_callgraph_report
from fuzzer_llm.ingestion.rust_unsafe_scanner import scan_rust_unsafe_surface
from fuzzer_llm.remediation.regression_synth import (
    CrashRegressionSpec,
    synthesize_regression_test,
    write_regression_test,
)
from fuzzer_llm.verification.branch_solver import (
    extract_branch_predicates,
    solve_predicates_to_seeds,
)
from fuzzer_llm.verification.crash_clusterer import RawCrashInput, cluster_crashes
from fuzzer_llm.verification.false_crash_reducer import analyze_crash_context, filter_crash_batch
from fuzzer_llm.verification.format_seed_bank import export_format_seeds
from fuzzer_llm.verification.grammar_miner import mine_corpus_grammar, synthesize_infilled_seeds
from fuzzer_llm.verification.harness_grader import grade_harness
from fuzzer_llm.verification.stall_detector import TelemetryPoint, analyze_telemetry_series

rng = random.Random(20261225)


def _render_junit(report) -> str:
    return report.to_junit_xml()


def _render_sarif(report) -> str:
    return json.dumps(report.to_sarif())


def test_fuzz_branch_solver_never_crashes(tmp_path: Path) -> None:
    adversarial = [
        "",
        "\x00" * 16,
        "A" * 50000,
        "if (memcmp(buf, \"x\", 4) == 0) {",
        "0x" + "FF" * 64,
        "-" + "9" * 100,
        "".join(chr(rng.randint(0x20, 0x7E)) for _ in range(200)),
        "".join(chr(rng.randint(0x20, 0x7E)) for _ in range(200)),
        "".join(chr(rng.randint(0x20, 0x7E)) for _ in range(200)),
        "".join(chr(rng.randint(0x20, 0x7E)) for _ in range(200)),
        "".join(chr(rng.randint(0x20, 0x7E)) for _ in range(200)),
        "".join(chr(rng.randint(0x20, 0x7E)) for _ in range(200)),
        "".join(chr(rng.randint(0x20, 0x7E)) for _ in range(200)),
        "".join(chr(rng.randint(0x20, 0x7E)) for _ in range(200)),
        "".join(chr(rng.randint(0x20, 0x7E)) for _ in range(200)),
        "".join(chr(rng.randint(0x20, 0x7E)) for _ in range(200)),
        "".join(chr(rng.randint(0x20, 0x7E)) for _ in range(200)),
        "".join(chr(rng.randint(0x20, 0x7E)) for _ in range(200)),
        "".join(chr(rng.randint(0x20, 0x7E)) for _ in range(200)),
        "".join(chr(rng.randint(0x20, 0x7E)) for _ in range(200)),
        "".join(chr(rng.randint(0x20, 0x7E)) for _ in range(200)),
        "".join(chr(rng.randint(0x20, 0x7E)) for _ in range(200)),
        "".join(chr(rng.randint(0x20, 0x7E)) for _ in range(200)),
        "".join(chr(rng.randint(0x20, 0x7E)) for _ in range(200)),
        "".join(chr(rng.randint(0x20, 0x7E)) for _ in range(200)),
        "".join(chr(rng.randint(0x20, 0x7E)) for _ in range(200)),
        "".join(chr(rng.randint(0x20, 0x7E)) for _ in range(200)),
        "".join(chr(rng.randint(0x20, 0x7E)) for _ in range(200)),
        "".join(chr(rng.randint(0x20, 0x7E)) for _ in range(200)),
        "".join(chr(rng.randint(0x20, 0x7E)) for _ in range(200)),
        "".join(chr(rng.randint(0x20, 0x7E)) for _ in range(200)),
        "".join(chr(rng.randint(0x20, 0x7E)) for _ in range(200)),
        "".join(chr(rng.randint(0x20, 0x7E)) for _ in range(200)),
    ]
    for src in adversarial:
        preds = extract_branch_predicates(src, language="c")
        seeds = solve_predicates_to_seeds(preds)
        assert isinstance(preds, list)
        assert isinstance(seeds, list)


def test_fuzz_callgraph_and_rust_scanner_never_crash(tmp_path: Path) -> None:
    samples = [
        ("a.py", "def f():\n  return 1\n"),
        ("b.py", "def g():\n  x = 1\n  return x\n"),
        ("c.c", "int f(int x){ if(x>0){ return 1; } return 0; }\n"),
        ("d.c", "int g(int x){ if(x<0){ return -1; } return 0; }\n"),
        ("e.rs", "pub fn f(x: u32) -> u32 { unsafe { x + 1 } }\n"),
        ("f.rs", "pub fn g(x: u32) -> u32 { unsafe { unsafe { x } } }\n"),
        ("g.go", "package main\nfunc f(x int) int { return x }\n"),
        ("h.go", "package main\nfunc g(x int) int { return x }\n"),
        ("i.py", "def h():\n  pass\n"),
        ("j.c", "int h(int x){ return x; }\n"),
    ]
    for name, content in samples:
        (tmp_path / name).write_text(content, encoding="utf-8", errors="replace")
    cg = build_callgraph_report(tmp_path, max_files=50)
    assert cg.to_dict() is not None
    json.dumps(cg.to_dict())
    rs = scan_rust_unsafe_surface(tmp_path, max_files=50)
    assert rs.to_dict() is not None
    json.dumps(rs.to_dict())


def test_fuzz_crash_clusterer_and_false_crash_reducer_never_crash() -> None:
    traces = [
        "",
        "\x00" * 32,
        "<![CDATA[ ]]>]]>&<\"'",
        "frame1\nframe2\nframe3\n" * 500,
        "missing keys",
        "ERROR: SEGV at 0x0\n  at main (main.c:10)\n  at parse (parse.c:20)\n",
        "ERROR: SEGV at 0x0\n  at main (main.c:10)\n  at parse (parse.c:20)\n",
        "ERROR: SEGV at 0x0\n  at main (main.c:10)\n  at parse (parse.c:20)\n",
        "ERROR: SEGV at 0x0\n  at main (main.c:10)\n  at parse (parse.c:20)\n",
        "ERROR: SEGV at 0x0\n  at main (main.c:10)\n  at parse (parse.c:20)\n",
        "ERROR: SEGV at 0x0\n  at main (main.c:10)\n  at parse (parse.c:20)\n",
        "ERROR: SEGV at 0x0\n  at main (main.c:10)\n  at parse (parse.c:20)\n",
        "ERROR: SEGV at 0x0\n  at main (main.c:10)\n  at parse (parse.c:20)\n",
        "ERROR: SEGV at 0x0\n  at main (main.c:10)\n  at parse (parse.c:20)\n",
        "ERROR: SEGV at 0x0\n  at main (main.c:10)\n  at parse (parse.c:20)\n",
        "ERROR: SEGV at 0x0\n  at main (main.c:10)\n  at parse (parse.c:20)\n",
        "ERROR: SEGV at 0x0\n  at main (main.c:10)\n  at parse (parse.c:20)\n",
        "ERROR: SEGV at 0x0\n  at main (main.c:10)\n  at parse (parse.c:20)\n",
        "ERROR: SEGV at 0x0\n  at main (main.c:10)\n  at parse (parse.c:20)\n",
        "ERROR: SEGV at 0x0\n  at main (main.c:10)\n  at parse (parse.c:20)\n",
        "ERROR: SEGV at 0x0\n  at main (main.c:10)\n  at parse (parse.c:20)\n",
        "ERROR: SEGV at 0x0\n  at main (main.c:10)\n  at parse (parse.c:20)\n",
        "ERROR: SEGV at 0x0\n  at main (main.c:10)\n  at parse (parse.c:20)\n",
        "ERROR: SEGV at 0x0\n  at main (main.c:10)\n  at parse (parse.c:20)\n",
        "ERROR: SEGV at 0x0\n  at main (main.c:10)\n  at parse (parse.c:20)\n",
    ]
    crashes = [
        RawCrashInput(crash_id=f"c{i}", error_kind="SEGV", stack_trace=t, sanitizer="asan")
        for i, t in enumerate(traces)
    ]
    report = cluster_crashes(crashes, similarity_threshold=0.5)
    assert report is not None
    ET.fromstring(_render_junit(report))
    json.loads(_render_sarif(report))
    for t in traces:
        v = analyze_crash_context(stack_trace=t, harness_code="", target_source="", error_kind="SEGV", language="c")
        assert v is not None
        assert 0.0 <= v.false_crash_score <= 1.0
    batch = filter_crash_batch([c.to_dict() for c in crashes])
    assert isinstance(batch, dict)


def test_fuzz_harness_grader_and_grammar_miner_and_stall_detector(tmp_path: Path) -> None:
    harness_samples = [
        "",
        "\x00" * 64,
        "A" * 10000,
        "def main():\n  pass\n",
        "int main(){ return 0; }\n",
        "fn main(){}\n",
        "package main\nfunc main(){}\n",
        "function main(){}\n",
        "def f():\n  x = 1\n  return x\n",
        "int f(int x){ return x; }\n",
        "pub fn f(x: u32) -> u32 { x }\n",
        "func f(x int) int { return x }\n",
        "function f(x){ return x; }\n",
        "def g():\n  pass\n",
        "int g(int x){ return x; }\n",
        "pub fn g(x: u32) -> u32 { x }\n",
        "func g(x int) int { return x }\n",
        "function g(x){ return x; }\n",
        "def h():\n  pass\n",
        "int h(int x){ return x; }\n",
    ]
    for i, code in enumerate(harness_samples):
        rep = grade_harness(code, language=None, filename=f"h{i}")
        assert 0 <= rep.total_score <= 100

    seeds_dir = tmp_path / "seeds"
    seeds_dir.mkdir(parents=True, exist_ok=True)
    seed_files = [
        ("empty.bin", b""),
        ("binary.bin", bytes(rng.getrandbits(8) for _ in range(256))),
        ("data.json", b'{"a": 1, "b": "x"}'),
        ("data.xml", b"<root><item>1</item></root>"),
        ("data.csv", b"a,b,c\n1,2,3\n"),
        ("kv.txt", b"key1=val1\nkey2=val2\n"),
        ("http.txt", b"GET /path HTTP/1.1\nHost: x\n\nbody"),
        ("frame.bin", b"\x00\x01\x02\x03" * 16),
        ("text.txt", b"hello world\n" * 10),
        ("hex.txt", b"0x" + b"AB" * 32),
        ("json2.json", b'{"nested": {"a": [1,2,3]}}'),
        ("xml2.xml", b"<a><b>text</b></a>"),
    ]
    for name, data in seed_files:
        (seeds_dir / name).write_bytes(data)
    grammar = mine_corpus_grammar(seeds_dir, extra_tokens=None, max_seeds=50)
    assert grammar is not None
    assert grammar.to_dict() is not None
    infilled = synthesize_infilled_seeds(grammar, count=5, seed=1337)
    assert isinstance(infilled, list)

    for pts in ([], [TelemetryPoint(1.0, 10, 10.0, 5)], [TelemetryPoint(-1.0, 0, 0.0, 0)], [TelemetryPoint(1e9, 1e9, 1e9, 1e9)]):
        prof = analyze_telemetry_series(pts, plateau_threshold_secs=60.0, leak_slope_threshold_mb_per_min=10.0)
        assert prof is not None
        assert 0.0 <= prof.efficiency_score <= 100.0


def test_fuzz_path_traversal_defenses(tmp_path: Path) -> None:
    evil_names = ["../../../etc/evil", "..\\..\\win", "a/b; rm -rf /", "", "\x00evil"]
    for i, name in enumerate(evil_names):
        spec = CrashRegressionSpec(
            crash_id=f"crash_{i}",
            error_kind="SEGV",
            target_func=name,
            language="c",
            pov_bytes=b"\x00" * 8,
            module_or_header="target",
            cwe_id=None,
            notes="",
        )
        artifact = synthesize_regression_test(spec)
        out = write_regression_test(artifact, tmp_path)
        resolved = out.resolve()
        assert tmp_path.resolve() in resolved.parents or resolved == tmp_path.resolve(), f"Escaped: {resolved}"

    for i in range(len(evil_names)):
        p = tmp_path / f"seed_{i}.bin"
        p.write_bytes(b"\x00" * 4)
    export_format_seeds(["png", "zip"], tmp_path)
    for f in tmp_path.iterdir():
        assert tmp_path.resolve() in f.resolve().parents or f.resolve() == tmp_path.resolve()
