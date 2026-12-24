"""Live end-to-end Atheris harness generation matrix (no mocks of subprocesses).

Each test builds a real TargetCandidate + AtherisHarnessSpec, emits a real
harness bundle, runs the real preflight gate / bounded fuzz / repair loop,
and grades the quality tier with the real trajectory exporter.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from atheris_llm.code_generation.harness_emitter import write_harness_bundle
from atheris_llm.intermediate_representation.harness_ast_validator import (
    validate_harness_spec,
)
from atheris_llm.intermediate_representation.harness_spec import AtherisHarnessSpec
from atheris_llm.system_config import SYSTEM_CONFIG, StageLLMConfig
from atheris_llm.target_ingestion.target_discovery import TargetCandidate
from atheris_llm.verification_engine import repair_loop
from atheris_llm.verification_engine.fuzz_runner import run_bounded_fuzz
from atheris_llm.verification_engine.preflight_gate import run_preflight_check
from atheris_llm.verification_engine.trajectory_exporter import grade_quality_tier


def _llm_cfg() -> StageLLMConfig:
    return StageLLMConfig(
        stage="repair",
        model="test-model",
        asked_model="test-model",
        temperature=0.0,
        max_tokens=4096,
    )


def _make_candidate(tf: Path, src_root: Path, *, module: str, code: str) -> TargetCandidate:
    mod = f"{module}"
    return TargetCandidate(
        target_id=f"{tf.stem}_target",
        slug=tf.stem,
        entity_type="function",
        name=tf.stem,
        file_path=str(tf),
        module_import=mod,
        source_root=str(src_root),
        signature="def target(data: bytes) -> bytes: ...",
        code=code,
        context_code=code,
    )


# ---------------------------------------------------------------------------
# 1. stateless_function clean path
# ---------------------------------------------------------------------------

def test_stateless_function_clean_is_gold(tmp_path: Path) -> None:
    src_root = tmp_path / "pkg"
    src_root.mkdir()
    (src_root / "stateless_target.py").write_text(
        "def parse(data: bytes) -> bytes:\n"
        "    if len(data) > 0 and data[0] == 65:\n"
        "        return data[:8]\n"
        "    if len(data) > 2:\n"
        "        return data[:4]\n"
        "    return data[:16]\n"
    )
    tf = src_root / "stateless_target.py"
    candidate = _make_candidate(tf, src_root, module="stateless_target", code=tf.read_text(encoding="utf-8"))

    spec = AtherisHarnessSpec(
        target_id=candidate.target_id,
        strategy="stateless_function",
        target_import_module="stateless_target",
        target_callable="parse",
        extra_imports=[],
        expected_exceptions=[],
        helper_code="",
        test_one_input_body="raw = fdp.ConsumeBytes(16)\nout = parse(raw)",
        invariants=["assert isinstance(out, bytes)"],
    )

    validate_harness_spec(spec)
    harness_dir = tmp_path / "harness"
    written = write_harness_bundle(spec, candidate, harness_dir)
    harness_path = written["harness"]

    preflight = run_preflight_check(
        harness_path,
        source_root=src_root,
        target_file=tf,
        python_executable=sys.executable,
        runs=50,
        timeout_seconds=20,
    )
    assert preflight.classification == "CLEAN", preflight

    crashes_dir = tmp_path / "crashes"
    crashes_dir.mkdir()
    fuzz = run_bounded_fuzz(
        harness_path,
        source_root=src_root,
        target_file=tf,
        crashes_dir=crashes_dir,
        max_total_time=3,
        max_runs=200,
        python_executable=sys.executable,
    )
    assert fuzz.cov_edges > 0

    ast_res = validate_harness_spec(spec)
    tier, issues = grade_quality_tier(preflight, fuzz, spec, ast_res)
    assert tier == "GOLD", issues


# ---------------------------------------------------------------------------
# 2. stateless_function with planted AssertionError bug
# ---------------------------------------------------------------------------

def test_stateless_function_planted_assertion_is_target_bug(tmp_path: Path) -> None:
    src_root = tmp_path / "pkg"
    src_root.mkdir()
    (src_root / "buggy_target.py").write_text(
        "def parse(data: bytes) -> bytes:\n"
        "    assert len(data) > 0, 'fdp: empty input not guarded'\n"
        "    return data[:16]\n"
    )
    tf = src_root / "buggy_target.py"
    candidate = _make_candidate(tf, src_root, module="buggy_target", code=tf.read_text(encoding="utf-8"))

    spec = AtherisHarnessSpec(
        target_id=candidate.target_id,
        strategy="stateless_function",
        target_import_module="buggy_target",
        target_callable="parse",
        extra_imports=[],
        expected_exceptions=[],
        helper_code="",
        test_one_input_body="out = parse(data)",
        invariants=[],
    )

    validate_harness_spec(spec)
    harness_dir = tmp_path / "harness"
    written = write_harness_bundle(spec, candidate, harness_dir)
    harness_path = written["harness"]

    crashes_dir = tmp_path / "crashes"
    crashes_dir.mkdir()
    fuzz = run_bounded_fuzz(
        harness_path,
        source_root=src_root,
        target_file=tf,
        crashes_dir=crashes_dir,
        max_total_time=3,
        max_runs=100,
        python_executable=sys.executable,
    )
    assert fuzz.has_target_bug is True

    report_path = crashes_dir / "triage_report.json"
    assert report_path.exists(), list(crashes_dir.iterdir())
    report_text = report_path.read_text()
    assert "TARGET_BUG" in report_text


# ---------------------------------------------------------------------------
# 3. stateful_class with planted invalid-transition AssertionError
# ---------------------------------------------------------------------------

def test_stateful_class_invalid_transition_is_target_bug(tmp_path: Path) -> None:
    src_root = tmp_path / "pkg"
    src_root.mkdir()
    (src_root / "stateful_target.py").write_text(
        "class Session:\n"
        "    def __init__(self) -> None:\n"
        "        self.state = 'locked'\n"
        "\n"
        "    def advance(self, data: bytes) -> str:\n"
        "        if data[:1] == b'u':\n"
        "            self.state = 'unlocked'\n"
        "        elif data[:1] == b'r':\n"
        "            self.state = 'running'\n"
        "        assert self.state != 'locked', 'invalid transition from locked'\n"
        "        return self.state\n"
    )
    tf = src_root / "stateful_target.py"
    candidate = TargetCandidate(
        target_id="session_target",
        slug="stateful-target",
        entity_type="class",
        name="Session",
        file_path=str(tf),
        module_import="stateful_target",
        source_root=str(src_root),
        signature="class Session: ...",
        code="class Session: ...",
        context_code="class Session: ...",
    )

    spec = AtherisHarnessSpec(
        target_id="session_target",
        strategy="stateful_class",
        target_import_module="stateful_target",
        target_callable="Session",
        extra_imports=[],
        expected_exceptions=[],
        helper_code="",
        test_one_input_body=(
            "session = Session()\n"
            "session.advance(data)\n"
            "session.advance(data)\n"
        ),
        invariants=[],
    )

    validate_harness_spec(spec)
    harness_dir = tmp_path / "harness"
    written = write_harness_bundle(spec, candidate, harness_dir)
    harness_path = written["harness"]

    preflight = run_preflight_check(
        harness_path,
        source_root=src_root,
        target_file=tf,
        python_executable=sys.executable,
        runs=50,
        timeout_seconds=20,
    )

    crashes_dir = tmp_path / "crashes"
    crashes_dir.mkdir()
    fuzz = run_bounded_fuzz(
        harness_path,
        source_root=src_root,
        target_file=tf,
        crashes_dir=crashes_dir,
        max_total_time=3,
        max_runs=100,
        python_executable=sys.executable,
    )

    assert fuzz.has_target_bug is True or preflight.classification == "TARGET_BUG"


# ---------------------------------------------------------------------------
# 4. file_io_sandbox leaves no temp dirs behind
# ---------------------------------------------------------------------------

def test_file_io_sandbox_is_clean_with_no_leftover_temps(tmp_path: Path) -> None:
    import tempfile

    before = set(Path(tempfile.gettempdir()).iterdir())

    src_root = tmp_path / "pkg"
    src_root.mkdir()
    (src_root / "io_target.py").write_text(
        "def process_file(path: str) -> bytes:\n"
        "    with open(path, 'rb') as fh:\n"
        "        return fh.read()\n"
    )
    tf = src_root / "io_target.py"
    candidate = _make_candidate(tf, src_root, module="io_target", code=tf.read_text(encoding="utf-8"))

    spec = AtherisHarnessSpec(
        target_id=candidate.target_id,
        strategy="file_io_sandbox",
        target_import_module="io_target",
        target_callable="process_file",
        extra_imports=["import os", "import tempfile"],
        expected_exceptions=[],
        helper_code="",
        test_one_input_body=(
            "import os, tempfile\n"
            "d = tempfile.mkdtemp()\n"
            "try:\n"
            "    p = os.path.join(d, 'sample.bin')\n"
            "    with open(p, 'wb') as fh:\n"
            "        fh.write(data)\n"
            "    out = process_file(p)\n"
            "finally:\n"
            "    import shutil; shutil.rmtree(d, ignore_errors=True)\n"
        ),
        invariants=["assert isinstance(out, bytes)"],
    )

    validate_harness_spec(spec)
    harness_dir = tmp_path / "harness"
    written = write_harness_bundle(spec, candidate, harness_dir)
    harness_path = written["harness"]

    preflight = run_preflight_check(
        harness_path,
        source_root=src_root,
        target_file=tf,
        python_executable=sys.executable,
        runs=50,
        timeout_seconds=20,
    )
    assert preflight.classification == "CLEAN", preflight

    after = set(Path(tempfile.gettempdir()).iterdir())
    leftover = after - before
    assert not leftover, f"leftover temp dirs: {leftover}"


# ---------------------------------------------------------------------------
# 5. async_coroutine driven via asyncio loop
# ---------------------------------------------------------------------------

def test_async_coroutine_is_clean(tmp_path: Path) -> None:
    src_root = tmp_path / "pkg"
    src_root.mkdir()
    (src_root / "async_target.py").write_text(
        "async def fetch(x: str) -> str:\n"
        "    return x.strip().lower()\n"
    )
    tf = src_root / "async_target.py"
    candidate = _make_candidate(tf, src_root, module="async_target", code=tf.read_text(encoding="utf-8"))
    candidate.entity_type = "async_function"

    spec = AtherisHarnessSpec(
        target_id=candidate.target_id,
        strategy="async_coroutine",
        target_import_module="async_target",
        target_callable="fetch",
        extra_imports=["import asyncio"],
        expected_exceptions=[],
        helper_code="",
        test_one_input_body=(
            "import asyncio\n"
            "_LOOP = asyncio.new_event_loop()\n"
            "try:\n"
            "    out = _LOOP.run_until_complete(fetch(data.decode('utf-8', 'replace')))\n"
            "finally:\n"
            "    _LOOP.close()\n"
        ),
        invariants=["assert isinstance(out, str)"],
    )

    validate_harness_spec(spec)
    harness_dir = tmp_path / "harness"
    written = write_harness_bundle(spec, candidate, harness_dir)
    harness_path = written["harness"]

    preflight = run_preflight_check(
        harness_path,
        source_root=src_root,
        target_file=tf,
        python_executable=sys.executable,
        runs=50,
        timeout_seconds=20,
    )
    assert preflight.classification == "CLEAN", preflight


# ---------------------------------------------------------------------------
# 6. mock_isolated with urlopen patched offline
# ---------------------------------------------------------------------------

def test_mock_isolated_urlopen_patch_is_clean(tmp_path: Path) -> None:
    src_root = tmp_path / "pkg"
    src_root.mkdir()
    (src_root / "net_target.py").write_text(
        "import urllib.request\n"
        "\n"
        "def load(url: str) -> bytes:\n"
        "    with urllib.request.urlopen(url) as resp:\n"
        "        return resp.read()\n"
    )
    tf = src_root / "net_target.py"
    candidate = _make_candidate(tf, src_root, module="net_target", code=tf.read_text(encoding="utf-8"))

    spec = AtherisHarnessSpec(
        target_id=candidate.target_id,
        strategy="mock_isolated",
        target_import_module="net_target",
        target_callable="load",
        extra_imports=["import unittest.mock"],
        expected_exceptions=[],
        helper_code="",
        test_one_input_body=(
            "from unittest import mock\n"
            "class _Resp:\n"
            "    def read(self):\n"
            "        return data[:8]\n"
            "    def __enter__(self):\n"
            "        return self\n"
            "    def __exit__(self, *a):\n"
            "        return False\n"
            "with mock.patch('urllib.request.urlopen', return_value=_Resp()):\n"
            "    out = load('http://offline.invalid/x')\n"
        ),
        invariants=["assert isinstance(out, bytes)"],
    )

    validate_harness_spec(spec)
    harness_dir = tmp_path / "harness"
    written = write_harness_bundle(spec, candidate, harness_dir)
    harness_path = written["harness"]

    preflight = run_preflight_check(
        harness_path,
        source_root=src_root,
        target_file=tf,
        python_executable=sys.executable,
        runs=50,
        timeout_seconds=20,
    )
    assert preflight.classification == "CLEAN", preflight


# ---------------------------------------------------------------------------
# 7. custom_mutator with CustomMutator helper
# ---------------------------------------------------------------------------

def test_custom_mutator_is_clean(tmp_path: Path) -> None:
    src_root = tmp_path / "pkg"
    src_root.mkdir()
    (src_root / "mut_target.py").write_text(
        "def mutate(data: bytes) -> bytes:\n"
        "    return data[::-1]\n"
    )
    tf = src_root / "mut_target.py"
    candidate = _make_candidate(tf, src_root, module="mut_target", code=tf.read_text(encoding="utf-8"))

    spec = AtherisHarnessSpec(
        target_id=candidate.target_id,
        strategy="custom_mutator",
        target_import_module="mut_target",
        target_callable="mutate",
        extra_imports=[],
        expected_exceptions=[],
        helper_code=(
            "def CustomMutator(data: bytes, max_size: int, seed: int) -> bytes:\n"
            "    return data[:max_size]\n"
        ),
        test_one_input_body="out = mutate(data)",
        invariants=["assert isinstance(out, bytes)"],
    )

    validate_harness_spec(spec)
    harness_dir = tmp_path / "harness"
    written = write_harness_bundle(spec, candidate, harness_dir)
    harness_path = written["harness"]

    preflight = run_preflight_check(
        harness_path,
        source_root=src_root,
        target_file=tf,
        python_executable=sys.executable,
        runs=50,
        timeout_seconds=20,
    )
    assert preflight.classification == "CLEAN", preflight


# ---------------------------------------------------------------------------
# 8. Self-healing recovery loop with monkeypatched repair step
# ---------------------------------------------------------------------------

def test_self_healing_repair_loop_recovers_bad_spec(tmp_path: Path, monkeypatch) -> None:
    src_root = tmp_path / "pkg"
    src_root.mkdir()
    (src_root / "heal_target.py").write_text(
        "def transform(data: bytes) -> bytes:\n"
        "    if len(data) > 0 and data[0] == 66:\n"
        "        return data + b'!!'\n"
        "    if len(data) > 2:\n"
        "        return data[:2]\n"
        "    return data + b'!'\n"
    )
    tf = src_root / "heal_target.py"
    candidate = _make_candidate(tf, src_root, module="heal_target", code=tf.read_text(encoding="utf-8"))

    bad_spec = AtherisHarnessSpec(
        target_id=candidate.target_id,
        strategy="stateless_function",
        target_import_module="heal_target",
        target_callable="transform",
        extra_imports=[],
        expected_exceptions=[],
        helper_code="",
        # wrong arg count: transform takes exactly one arg
        test_one_input_body="out = transform(data, data, data)",
        invariants=[],
    )
    fixed_spec = AtherisHarnessSpec(
        target_id=candidate.target_id,
        strategy="stateless_function",
        target_import_module="heal_target",
        target_callable="transform",
        extra_imports=[],
        expected_exceptions=[],
        helper_code="",
        test_one_input_body="raw = fdp.ConsumeBytes(16)\nout = transform(raw)",
        invariants=["assert isinstance(out, bytes)"],
    )

    def _fake_repair(*args, **kwargs):
        return fixed_spec

    monkeypatch.setattr(repair_loop, "repair_harness_spec", _fake_repair)

    harness_dir = tmp_path / "harness"
    result = repair_loop.run_self_healing_repair_loop(
        bad_spec,
        candidate,
        harness_dir,
        _llm_cfg(),
        max_attempts=3,
        preflight_runs=30,
        preflight_timeout=20,
        lm_override=object(),
        python_executable=sys.executable,
    )

    final_spec = result.final_spec
    assert isinstance(final_spec, AtherisHarnessSpec)
    assert "transform(raw)" in final_spec.test_one_input_body
    assert "transform(data, data, data)" not in final_spec.test_one_input_body

    spec_for_emit = final_spec
    written = write_harness_bundle(spec_for_emit, candidate, harness_dir)
    harness_path = written["harness"]

    preflight = run_preflight_check(
        harness_path,
        source_root=src_root,
        target_file=tf,
        python_executable=sys.executable,
        runs=50,
        timeout_seconds=20,
    )
    assert preflight.classification == "CLEAN", preflight

    crashes_dir = tmp_path / "crashes"
    crashes_dir.mkdir()
    fuzz = run_bounded_fuzz(
        harness_path,
        source_root=src_root,
        target_file=tf,
        crashes_dir=crashes_dir,
        max_total_time=3,
        max_runs=200,
        python_executable=sys.executable,
    )
    ast_res = validate_harness_spec(spec_for_emit)
    tier, issues = grade_quality_tier(preflight, fuzz, spec_for_emit, ast_res)
    assert tier == "GOLD", issues


# ---------------------------------------------------------------------------
# 9. Non-repo cwd: SYSTEM_CONFIG.resolve_runtime_paths still works
# ---------------------------------------------------------------------------

def test_resolve_runtime_paths_from_foreign_cwd(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)

    resolved = SYSTEM_CONFIG.resolve_runtime_paths()
    assert resolved is not None

    prompts_dir = resolved["prompts_dir"]
    kb_dir = resolved["kb_dir"]

    assert prompts_dir.is_dir(), prompts_dir
    assert kb_dir.is_dir(), kb_dir

    # json import kept for potential debug dumps of resolved config
    _ = json.dumps({"prompts": str(prompts_dir), "kb": str(kb_dir)})
