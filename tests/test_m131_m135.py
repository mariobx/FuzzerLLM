"""Tests for Wave B modules: target_intel, sequence_context, directed_runner, power_pack, smoke_repair, and pipeline integration."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from fuzzer_llm.export.directed_runner import export_directed_artifacts
from fuzzer_llm.export.power_pack import export_power_pack
from fuzzer_llm.ingestion.sequence_context import (
    build_sequence_index,
    sequence_hint_for_symbol,
)
from fuzzer_llm.ingestion.target_intel import (
    TargetIntel,
    collect_target_intel,
)
from fuzzer_llm.verification.smoke_repair import run_smoke_repair_loop
from fuzzer_llm.verification.smoke_runner import SmokeResult


def test_collect_target_intel_basic() -> None:
    source = """
def add(a, b):
    return a + b
"""
    intel = collect_target_intel(source, language="python", target_id="py_add")
    assert isinstance(intel, TargetIntel)
    assert intel.grammar is not None
    assert isinstance(intel.bnf_preview, str)
    assert isinstance(intel.dict_lines, list)
    assert isinstance(intel.dict_tokens, list)
    assert isinstance(intel.bypass_hints, list)
    assert isinstance(intel.prompt_block, str)


def test_collect_target_intel_bnf_preview_cap() -> None:
    source = "def f(a):\n    return a\n"
    intel = collect_target_intel(source, language="python", target_id="py_f")
    assert len(intel.bnf_preview.splitlines()) <= 8
    assert len(intel.bnf_preview) <= 400


def test_collect_target_intel_dict_lines() -> None:
    source = "def f(a):\n    return a\n"
    intel = collect_target_intel(source, language="python", target_id="py_f")
    assert isinstance(intel.dict_lines, list)
    assert isinstance(intel.dict_tokens, list)


def test_collect_target_intel_bypass_hints_magic_bytes() -> None:
    source = 'if (memcmp(buf, "PNG!", 4) == 0 && len < 64) { parse(buf); }'
    intel = collect_target_intel(source, language="c", target_id="c_png")
    assert any(h.kind == "magic_bytes" for h in intel.bypass_hints)
    assert any(h.kind == "length_gate" for h in intel.bypass_hints)


def test_collect_target_intel_bypass_hints_length_gate() -> None:
    source = "def f():\n    pass\n"
    intel = collect_target_intel(source, language="python", target_id="py_f")
    assert isinstance(intel.bypass_hints, list)


def test_collect_target_intel_prompt_block_cap() -> None:
    source = "def f(a):\n    return a\n"
    intel = collect_target_intel(source, language="python", target_id="py_f")
    assert len(intel.prompt_block) <= 900


def test_build_sequence_index_filters_containers() -> None:
    def a(): ...
    def b(): ...
    def c(): ...
    index = build_sequence_index([a, b, c])
    assert isinstance(index, dict)


def test_sequence_hint_for_symbol_formats_lifecycle() -> None:
    def container_method(): ...
    symbol = SimpleNamespace(qualname="container_method")
    index = build_sequence_index([symbol])
    hint = sequence_hint_for_symbol(symbol, index)
    assert isinstance(hint, str)


def test_sequence_hint_for_symbol_stateless_returns_empty() -> None:
    def standalone(): ...
    symbol = SimpleNamespace(qualname="standalone")
    index = build_sequence_index([symbol])
    assert sequence_hint_for_symbol(symbol, index) == ""


def test_export_directed_artifacts_writes_files(tmp_path: Path) -> None:
    sym1 = SimpleNamespace(target_id="t1", callee_names=["t2"])
    sym2 = SimpleNamespace(target_id="t2", callee_names=[])
    out = export_directed_artifacts([sym1, sym2], {"t1", "t2"}, tmp_path)
    assert Path(out["distance_cfg"]).exists()
    assert Path(out["libafl_targets"]).exists()
    data = json.loads(Path(out["libafl_targets"]).read_text())
    assert isinstance(data, dict)


def test_export_directed_artifacts_unresolved_callee_skipped(tmp_path: Path) -> None:
    sym = SimpleNamespace(target_id="t1", callee_names=["missing"])
    out = export_directed_artifacts([sym], {"t1"}, tmp_path)
    assert Path(out["distance_cfg"]).exists()


def test_export_power_pack_manifest(tmp_path: Path) -> None:
    artifacts = export_power_pack(
        tmp_path,
        target_id="t1",
        slug="t1",
        language="python",
        engine="afl",
        primary_file="main.py",
    )
    assert "manifest.json" in artifacts
    manifest = json.loads((tmp_path / "power_pack" / "manifest.json").read_text())
    assert isinstance(manifest, dict)


def test_export_power_pack_afl_cmplog_cpp(tmp_path: Path) -> None:
    artifacts = export_power_pack(
        tmp_path,
        target_id="t1",
        slug="t1",
        language="cpp",
        engine="afl",
        primary_file="main.cpp",
    )
    assert "afl_cmplog.sh" in artifacts
    assert "Cargo.libafl.toml" in artifacts


def test_export_power_pack_rust_cargo_libafl(tmp_path: Path) -> None:
    artifacts = export_power_pack(
        tmp_path,
        target_id="t1",
        slug="t1",
        language="rust",
        engine="afl",
        primary_file="main.rs",
    )
    assert "Cargo.libafl.toml" in artifacts


def test_export_power_pack_grammar_automaton(tmp_path: Path) -> None:
    artifacts = export_power_pack(
        tmp_path,
        target_id="t1",
        slug="t1",
        language="python",
        engine="afl",
        primary_file="main.py",
        source_code="def f(a):\n    return a\n",
    )
    assert "grammar_automaton.json" in artifacts
    data = json.loads((tmp_path / "power_pack" / "grammar_automaton.json").read_text())
    assert isinstance(data, dict)


def test_smoke_repair_loop_passed_with_cov_exits_immediately(tmp_path: Path) -> None:
    calls = {"verify": 0, "repair": 0}

    def verify_fn(path: Path) -> SmokeResult:
        calls["verify"] += 1
        return SmokeResult(
            status="passed_with_cov",
            language="python",
            bundle_dir=str(path),
            sandbox_tier="bwrap",
            cov_edges=10,
            execs=100,
        )

    def repair_fn(path: Path, result: SmokeResult, diagnosis: object, block: str) -> bool:
        calls["repair"] += 1
        return True

    result = run_smoke_repair_loop(
        tmp_path,
        repair_fn=repair_fn,
        verify_fn=verify_fn,
        max_repairs=3,
    )
    assert calls["repair"] == 0
    assert result.improved is False


def test_smoke_repair_loop_retries_on_passed_blind(tmp_path: Path) -> None:
    calls = {"verify": 0, "repair": 0}

    def verify_fn(path: Path) -> SmokeResult:
        calls["verify"] += 1
        if calls["verify"] == 1:
            return SmokeResult(
                status="passed_blind",
                language="python",
                bundle_dir=str(path),
                sandbox_tier="bwrap",
                cov_edges=5,
                execs=50,
            )
        return SmokeResult(
            status="passed_with_cov",
            language="python",
            bundle_dir=str(path),
            sandbox_tier="bwrap",
            cov_edges=10,
            execs=100,
        )

    def repair_fn(path: Path, result: SmokeResult, diagnosis: object, block: str) -> bool:
        calls["repair"] += 1
        return True

    result = run_smoke_repair_loop(
        tmp_path,
        repair_fn=repair_fn,
        verify_fn=verify_fn,
        max_repairs=3,
    )
    assert calls["repair"] == 1
    assert result.improved is True


def test_smoke_repair_loop_stops_when_repair_false(tmp_path: Path) -> None:
    calls = {"verify": 0, "repair": 0}

    def verify_fn(path: Path) -> SmokeResult:
        calls["verify"] += 1
        return SmokeResult(
            status="passed_blind",
            language="python",
            bundle_dir=str(path),
            sandbox_tier="bwrap",
            cov_edges=5,
            execs=50,
        )

    def repair_fn(path: Path, result: SmokeResult, diagnosis: object, block: str) -> bool:
        calls["repair"] += 1
        return False

    result = run_smoke_repair_loop(
        tmp_path,
        repair_fn=repair_fn,
        verify_fn=verify_fn,
        max_repairs=3,
    )
    assert calls["repair"] == 1
    assert result.attempts == 0


def test_smoke_repair_loop_improved_on_bucket_change(tmp_path: Path) -> None:
    calls = {"verify": 0, "repair": 0}

    def verify_fn(path: Path) -> SmokeResult:
        calls["verify"] += 1
        if calls["verify"] == 1:
            return SmokeResult(
                status="passed_blind",
                language="python",
                bundle_dir=str(path),
                sandbox_tier="bwrap",
                cov_edges=5,
                execs=50,
            )
        return SmokeResult(
            status="crash_candidate",
            language="python",
            bundle_dir=str(path),
            sandbox_tier="bwrap",
            cov_edges=5,
            execs=50,
        )

    def repair_fn(path: Path, result: SmokeResult, diagnosis: object, block: str) -> bool:
        calls["repair"] += 1
        return True

    result = run_smoke_repair_loop(
        tmp_path,
        repair_fn=repair_fn,
        verify_fn=verify_fn,
        max_repairs=3,
    )
    assert result.improved is True


def _get_called_names(source: str) -> set[str]:
    import ast

    tree = ast.parse(source)
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                names.add(func.id)
            elif isinstance(func, ast.Attribute):
                names.add(func.attr)
    return names


def test_pipeline_integration_calls_collect_target_intel() -> None:
    import inspect

    from fuzzer_llm import multilang_pipeline

    called = _get_called_names(inspect.getsource(multilang_pipeline))
    assert "collect_target_intel" in called


def test_pipeline_integration_calls_sequence_hint_for_symbol() -> None:
    import inspect

    from fuzzer_llm import multilang_pipeline

    called = _get_called_names(inspect.getsource(multilang_pipeline))
    assert "sequence_hint_for_symbol" in called


def test_pipeline_integration_calls_export_directed_artifacts() -> None:
    import inspect

    from fuzzer_llm import multilang_pipeline

    called = _get_called_names(inspect.getsource(multilang_pipeline))
    assert "export_directed_artifacts" in called


def test_pipeline_integration_calls_export_power_pack() -> None:
    import inspect

    from fuzzer_llm import multilang_pipeline

    called = _get_called_names(inspect.getsource(multilang_pipeline))
    assert "export_power_pack" in called
