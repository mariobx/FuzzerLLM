"""Wave E integration and unit tests (M141-M147)."""

from __future__ import annotations

import asyncio
import json
import shutil
import types
from pathlib import Path

import pytest
from aiohttp.test_utils import TestClient, TestServer
from typer.testing import CliRunner

from fuzzer_llm.cli.app import app
from fuzzer_llm.multilang_pipeline import _extract_history_text
from fuzzer_llm.verification.crash_validator import (
    compute_crash_signature,
    deduplicate_validations,
    minimize_crash_in_bwrap,
    parse_top_frame,
    validate_crash_result,
)
from fuzzer_llm.verification.evolve_loop import evolve_harness
from fuzzer_llm.verification.seed_synth import (
    run_seed_generator_in_bwrap,
    validate_seed_generator_ast,
)
from fuzzer_llm.verification.smoke_runner import SmokeResult
from fuzzer_llm.verification.uncovered_lines import (
    collect_python_coverage_gaps,
    compute_python_executable_lines,
    format_gap_prompt_block,
)
from fuzzer_llm.visualizer.server import create_app


def _smoke(
    *,
    bundle_dir: str = "/tmp/b",
    language: str = "python",
    status: str = "crash_candidate",
    execs: int = 10,
    cov_edges: int = 5,
    features: int = 5,
    error_kind: str = "",
    stdout_tail: str = "",
    stderr_tail: str = "",
) -> SmokeResult:
    return SmokeResult(
        status=status,  # type: ignore[arg-type]
        language=language,
        bundle_dir=bundle_dir,
        sandbox_tier="bwrap",
        execs=execs,
        cov_edges=cov_edges,
        features=features,
        error_kind=error_kind,
        stdout_tail=stdout_tail,
        stderr_tail=stderr_tail,
    )


def test_parse_top_frame_prefers_src_python() -> None:
    tb = (
        "Traceback (most recent call last):\n"
        '  File "/work/atheris_harness.py", line 9, in TestOneInput\n'
        '  File "/src/pkg.py", line 12, in parse\n'
    )
    loc, origin = parse_top_frame("", tb)
    assert loc == "/src/pkg.py:12"
    assert origin == "target"


def test_parse_top_frame_falls_back_to_work_python() -> None:
    loc, origin = parse_top_frame("", '  File "/work/atheris_harness.py", line 9, in f\n')
    assert loc == "/work/atheris_harness.py:9"
    assert origin == "harness"


def test_parse_top_frame_prefers_src_asan() -> None:
    asan = (
        "    #0 0x1234 in helper /work/fuzz_target.c:8:5\n"
        "    #1 0x5678 in parse_hdr /src/foo.c:17:22\n"
    )
    loc, origin = parse_top_frame("", asan)
    assert loc == "/src/foo.c:17:22"
    assert origin == "target"


def test_validate_crash_scoring_and_dedup() -> None:
    asan_res = _smoke(
        language="c",
        execs=50,
        error_kind="AddressSanitizer",
        stderr_tail="    #0 0x1234 in fn /src/foo.c:17:22\n",
    )
    v_asan = validate_crash_result(asan_res)
    assert v_asan.confidence == "high"
    assert v_asan.is_likely_false_positive is False
    assert v_asan.origin == "target"

    assert_res = _smoke(
        execs=20,
        error_kind="AssertionError",
        stderr_tail='  File "/work/atheris_harness.py", line 42, in TestOneInput\n',
    )
    v_assert = validate_crash_result(assert_res)
    assert v_assert.confidence == "low"
    assert v_assert.is_likely_false_positive is True

    domain_res = _smoke(
        execs=1,
        error_kind="ExprEvalError",
        stderr_tail='  File "/src/expr.py", line 10, in eval_expr\n',
    )
    v_domain = validate_crash_result(domain_res)
    assert v_domain.confidence == "low"
    assert v_domain.is_likely_false_positive is True

    idx_res = _smoke(
        execs=10,
        error_kind="IndexError",
        stderr_tail='  File "/src/tlv.py", line 24, in parse_tlv\n',
    )
    v_idx = validate_crash_result(idx_res, has_public_callers=True)
    assert v_idx.confidence == "high"
    assert v_idx.is_likely_false_positive is False

    # Deduplication keeps highest confidence per signature_hash.
    assert compute_crash_signature("IndexError", "/src/tlv.py:24") == v_idx.signature_hash
    low_dup = validate_crash_result(
        _smoke(
            execs=10,
            error_kind="IndexError",
            stderr_tail='  File "/src/tlv.py", line 24, in parse_tlv\n',
        )
    )
    object.__setattr__(low_dup, "confidence", "low")
    deduped = deduplicate_validations([low_dup, v_idx])
    assert len(deduped) == 1
    assert deduped[0].confidence == "high"


@pytest.mark.skipif(
    shutil.which("bwrap") is None or shutil.which("clang") is None,
    reason="requires bwrap and clang with libFuzzer",
)
def test_minimize_crash_in_bwrap_c(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    (bundle / "fuzz_target.c").write_text(
        "#include <stdint.h>\n"
        "#include <stddef.h>\n"
        "#include <stdlib.h>\n"
        "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n"
        "    if (size >= 2 && data[0] == 'X' && data[1] == 'Y') abort();\n"
        "    return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    crash_bytes = b"XY" + b"A" * 38
    minimized, saved = minimize_crash_in_bwrap(
        bundle,
        crash_bytes,
        language="c",
        src_dir=src_dir,
        max_total_time=10,
    )
    assert minimized is not None
    assert saved is not None and saved.is_file()
    assert 2 <= len(minimized) < len(crash_bytes)
    assert minimized.startswith(b"XY")


def test_compute_python_executable_lines_exact() -> None:
    src = "def f(x):\n    if x:\n        return 1\n    return 2\n"
    assert compute_python_executable_lines(src) == [1, 2, 3, 4]


@pytest.mark.skipif(shutil.which("bwrap") is None, reason="requires bwrap")
def test_collect_python_coverage_gaps_in_bwrap(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    (src_dir / "sample.py").write_text(
        "def f(data: bytes) -> int:\n"
        "    if data == b'hit':\n"
        "        return 1\n"
        "    else:\n"
        "        return 2\n",
        encoding="utf-8",
    )
    bundle = tmp_path / "bundle"
    (bundle / "seeds").mkdir(parents=True)
    (bundle / "seeds" / "s1").write_bytes(b"hit")
    (bundle / "atheris_harness.py").write_text(
        "import sample\n"
        "def TestOneInput(data: bytes) -> None:\n"
        "    sample.f(data)\n",
        encoding="utf-8",
    )
    report = collect_python_coverage_gaps(bundle, src_dir, max_seeds=8, timeout_seconds=10)
    assert report.error == ""
    assert report.files
    gap = report.files[0]
    assert gap.rel_path == "sample.py"
    assert 3 in gap.covered_lines
    assert 5 in gap.uncovered_lines
    block = format_gap_prompt_block(report)
    assert "sample.py" in block


def test_validate_seed_generator_ast() -> None:
    assert validate_seed_generator_ast("import subprocess\n")
    assert validate_seed_generator_ast("import os\n")
    assert validate_seed_generator_ast("eval('1')\n")
    assert validate_seed_generator_ast("import pathlib\nimport struct\n") == []


@pytest.mark.skipif(shutil.which("bwrap") is None, reason="requires bwrap")
def test_run_seed_generator_in_bwrap(tmp_path: Path) -> None:
    script = (
        "import pathlib, struct\n"
        "def generate_seeds(out_dir):\n"
        "    p = pathlib.Path(out_dir)\n"
        "    (p / 'a.bin').write_bytes(struct.pack('<I', 1))\n"
        "    (p / 'b.bin').write_bytes(struct.pack('<I', 1))\n"  # dup
        "    (p / 'c.bin').write_bytes(b'unique')\n"
        "    (p / 'empty.bin').write_bytes(b'')\n"  # skipped
    )
    out = tmp_path / "seeds"
    res = run_seed_generator_in_bwrap(script, out, max_seeds=8, timeout_seconds=10)
    assert res.ok is True
    assert res.seeds_written == 2
    assert len(list(out.iterdir())) == 2


def test_evolve_harness_restores_best_champion(tmp_path: Path) -> None:
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    harness = bundle / "atheris_harness.py"
    harness.write_text("x = 0\n", encoding="utf-8")

    cov_by_src = {"x = 0\n": (5, 5), "x = 1\n": (12, 12), "x = 2\n": (3, 3)}
    mutants = iter(["x = 1\n", "x = 2\n", "def broken(:\n"])

    def _verify(_bdir: Path) -> SmokeResult:
        text = harness.read_text(encoding="utf-8")
        cov, feat = cov_by_src[text]
        return _smoke(bundle_dir=str(bundle), status="passed_with_cov", cov_edges=cov, features=feat)

    res = evolve_harness(
        bundle,
        harness_filename="atheris_harness.py",
        verify_fn=_verify,
        mutate_fn=lambda _s, _r, _g: next(mutants),
        gap_fn=lambda _b: "L99: uncovered",
        generations=3,
    )
    assert res.initial_cov == 5
    assert res.final_cov == 12
    assert res.accepted_count == 1
    assert res.improved is True
    # Gen 2 regression and gen 3 syntax error must keep gen 1 champion, NOT baseline.
    assert harness.read_text(encoding="utf-8") == "x = 1\n"
    hist_path = bundle / "reports" / "evolution_history.json"
    assert hist_path.is_file()
    hist = json.loads(hist_path.read_text(encoding="utf-8"))
    assert len(hist["history"]) == 4  # baseline + 3 gens


def test_evolve_cli_requires_dangerous_flag(tmp_path: Path) -> None:
    runner = CliRunner()
    res = runner.invoke(app, ["evolve", str(tmp_path)])
    assert res.exit_code == 2


def test_extract_history_text_prefers_reasoning_content() -> None:
    lm = types.SimpleNamespace(
        history=[
            {"response": {"choices": [{"message": {"content": "", "reasoning_content": '{"ok": true}'}}]}},
        ]
    )
    assert _extract_history_text(lm) == '{"ok": true}'


def test_visualizer_wave_e_endpoints(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    slug = "py_sample"
    reports = run_dir / slug / "reports"
    reports.mkdir(parents=True)
    (run_dir / "metadata_index.json").write_text(
        json.dumps({"runs": [{"target_id": "python:sample.py:f:1", "slug": slug, "language": "python"}]}),
        encoding="utf-8",
    )
    (run_dir / "smoke_summary.json").write_text(
        json.dumps({"total": 1, "passed_with_cov": 1, "total_execs": 123}),
        encoding="utf-8",
    )
    (reports / "crash_validation.json").write_text(
        json.dumps({"confidence": "high", "is_likely_false_positive": False}),
        encoding="utf-8",
    )
    (reports / "evolution_history.json").write_text(
        json.dumps({"initial_cov": 5, "final_cov": 14, "history": []}),
        encoding="utf-8",
    )

    async def _run() -> None:
        server = TestServer(create_app(run_dir))
        client = TestClient(server)
        await client.start_server()
        try:
            sm_resp = await client.get("/api/smoke-summary")
            assert sm_resp.status == 200
            sm = await sm_resp.json()
            assert sm["total_execs"] == 123

            tab_resp = await client.get("/api/tab/1")
            assert tab_resp.status == 200
            tab = await tab_resp.json()
            assert tab["crash_validation"]["confidence"] == "high"
            assert tab["evolution_history"]["final_cov"] == 14
        finally:
            await client.close()

    asyncio.run(_run())
