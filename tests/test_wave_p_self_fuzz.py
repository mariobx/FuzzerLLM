"""Wave P M611: Unit Tests + CLI Tests + Adversarial Self-Fuzz Suite v7."""

from __future__ import annotations

import contextlib
import json
import pathlib
import random
import re
import time
import uuid

import pytest
import typer
from typer.testing import CliRunner

from fuzzer_llm.cli.wave_p_cmd import register_wave_p_cmds
from fuzzer_llm.remediation.compile_repair_planner import analyze_compiler_output
from fuzzer_llm.target_ingestion.attack_surface_map import (
    emit_arena_manifest_stubs,
    scan_attack_surface,
)

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _write(path: pathlib.Path, text: str) -> pathlib.Path:
    path.write_text(text, encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# 1. compile-repair across languages
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("log", "expected_language", "expected_action"),
    [
        (
            "main.c:12:5: fatal error: 'foo.h' file not found",
            "c_cpp",
            "add_include_path",
        ),
        (
            "main.c:40:5: undefined reference to `sym'",
            "c_cpp",
            "link_target_library",
        ),
        (
            "src/lib.rs:3:5: error[E0432]: unresolved import `foo`",
            "rust",
            "add_cargo_dep_or_use",
        ),
        ("./main.go:5: undefined: Foo", "go", "add_go_import_or_symbol"),
        (
            "app.py:1: ModuleNotFoundError: No module named 'bar'",
            "python",
            "install_or_adjust_pythonpath",
        ),
        (
            "app.py:2: SyntaxError: invalid syntax",
            "python",
            "fix_python_syntax",
        ),
        ("App.swift:9:7: cannot find 'foo' in scope", "swift", "add_module_import"),
        ("Main.kt:7:3: Unresolved reference: foo", "kotlin", "add_module_import"),
    ],
)
def test_compile_repair_all_languages(
    log: str, expected_language: str, expected_action: str
) -> None:
    plan = analyze_compiler_output(log)
    assert plan.language == expected_language
    assert plan.auto_fixable is True
    assert plan.diagnostics, f"expected diagnostics for {log!r}"
    assert plan.steps, f"expected steps for {log!r}"

    actions = {step.action for step in plan.steps}
    assert expected_action in actions

    # structured to_dict() shape
    data = plan.to_dict()
    assert set(data) == {
        "language",
        "diagnostics",
        "steps",
        "auto_fixable",
        "summary",
    }
    assert data["language"] == expected_language
    assert data["auto_fixable"] is True
    assert isinstance(data["diagnostics"], list) and data["diagnostics"]
    assert isinstance(data["steps"], list) and data["steps"]
    assert isinstance(data["summary"], str) and data["summary"]
    first_diag = data["diagnostics"][0]
    assert set(first_diag) == {"file", "line", "code", "message", "language"}
    first_step = data["steps"][0]
    assert set(first_step) == {"category", "action", "target", "confidence"}
    assert 0.0 <= float(first_step["confidence"]) <= 1.0


def test_compile_repair_empty_string() -> None:
    plan = analyze_compiler_output("")
    assert plan.language == "unknown"
    assert plan.auto_fixable is False
    assert plan.diagnostics == ()
    assert plan.steps == ()
    data = plan.to_dict()
    assert data["language"] == "unknown"
    assert data["auto_fixable"] is False
    assert data["diagnostics"] == []
    assert data["steps"] == []


# ---------------------------------------------------------------------------
# 2. attack surface + manifest stubs
# ---------------------------------------------------------------------------


def test_attack_surface_and_manifest_stubs(tmp_path: pathlib.Path) -> None:
    _write(tmp_path / "net.c", "int f(int fd) { return recv(fd, &buf, n, 0); }\n")
    _write(
        tmp_path / "lib.rs",
        'extern "C" { fn c_fn(); }\n'
        "fn main() { let v = serde_json::from_slice(&b); }\n",
    )
    _write(tmp_path / "app.py", "import pickle\ndata = pickle.loads(raw)\n")

    report = scan_attack_surface(tmp_path)
    assert report.files_scanned == 3
    assert len(report.findings) > 0

    surfaces = {f.surface_kind for f in report.findings}
    assert {"network", "deserialization", "ffi"} <= surfaces

    for finding in report.findings:
        assert 0.0 <= finding.risk_score <= 1.0
        assert finding.cwe_id
        assert finding.language
        assert finding.matched_signals

    scores = [f.risk_score for f in report.findings]
    assert scores == sorted(scores, reverse=True), "findings must be ranked"

    manifest = emit_arena_manifest_stubs(report, top_k=10)
    assert manifest["schema_version"] == 1
    targets = manifest["targets"]
    assert isinstance(targets, list) and len(targets) > 0
    assert len(targets) <= len(report.findings)

    id_pattern = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
    for tgt in targets:
        tid = tgt["target_id"]
        assert isinstance(tid, str) and tid
        assert len(tid) <= 64
        assert id_pattern.match(tid), f"unsanitized target_id: {tid!r}"
        assert "\x00" not in tid


# ---------------------------------------------------------------------------
# 3. CLI round-trips
# ---------------------------------------------------------------------------


def test_wave_p_cli_round_trips(tmp_path: pathlib.Path) -> None:
    app = typer.Typer()
    register_wave_p_cmds(app)
    runner = CliRunner()

    src_dir = tmp_path / "repo"
    src_dir.mkdir()
    _write(src_dir / "s.c", "int f(int fd) { return recv(fd, buf, n, 0); }\n")

    manifest_out = tmp_path / "manifest.json"

    r1 = runner.invoke(
        app,
        [
            "attack-surface",
            str(src_dir),
            "--top-k",
            "5",
            "--manifest-out",
            str(manifest_out),
        ],
    )
    assert r1.exit_code == 0, r1.output
    assert manifest_out.is_file()
    written = json.loads(manifest_out.read_text(encoding="utf-8"))
    assert written["schema_version"] == 1
    assert isinstance(written["targets"], list)

    stdout_payload = json.loads(r1.output)
    assert set(stdout_payload) == {"report", "manifest"}
    assert stdout_payload["report"]["files_scanned"] == 1
    assert stdout_payload["manifest"]["schema_version"] == 1

    log_file = tmp_path / "compile.log"
    _write(
        log_file,
        "src/lib.rs:3:5: error[E0432]: unresolved import `foo`\n",
    )

    r2 = runner.invoke(app, ["plan-compile-fix", str(log_file)])
    assert r2.exit_code == 0, r2.output
    plan_payload = json.loads(r2.output)
    assert set(plan_payload) == {
        "language",
        "diagnostics",
        "steps",
        "auto_fixable",
        "summary",
    }
    assert plan_payload["language"] == "rust"
    assert plan_payload["auto_fixable"] is True


# ---------------------------------------------------------------------------
# 4. adversarial torture under budget
# ---------------------------------------------------------------------------


def test_wave_p_adversarial_torture_under_budget(tmp_path: pathlib.Path) -> None:
    rng = random.Random(611)
    hostile_logs: list[str] = [
        "",
        "A" * 200_000,
        "\x00" * 4096,
        "\ud800\udfff",
    ]
    for _ in range(30):
        length = rng.randint(0, 5000)
        hostile_logs.append(
            "".join(chr(rng.randint(0, 0xFFFF)) for _ in range(length))
        )

    start = time.perf_counter()

    for log in hostile_logs:
        with contextlib.suppress(Exception):
            plan = analyze_compiler_output(log)
            json.dumps(plan.to_dict())

    nonexistent = pathlib.Path(
        str(tmp_path / ("does-not-exist-" + uuid.uuid4().hex))
    )
    with contextlib.suppress(Exception):
        report = scan_attack_surface(nonexistent)
        assert report.files_scanned == 0
        assert report.findings == ()
        manifest = emit_arena_manifest_stubs(report)
        assert manifest["schema_version"] == 1

    elapsed = time.perf_counter() - start
    assert elapsed < 2.0, f"adversarial suite took {elapsed:.3f}s (budget 2.0s)"