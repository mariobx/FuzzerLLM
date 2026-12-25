"""Exhaustive security danger-gate matrix test for the fuzzer_llm CLI.

Proves that every live-execution subcommand refuses to run (non-zero exit)
when ``--dangerously-execute-created-code`` is omitted, and that the
``--help`` output of ``verify``, ``evolve``, and ``build`` explicitly
documents the flag.
"""

from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

from fuzzer_llm.cli.app import app

runner = CliRunner()


@pytest.mark.parametrize(
    "subcommand",
    ["verify", "evolve", "build"],
    ids=["verify", "evolve", "build"],
)
def test_help_documents_danger_flag(subcommand: str) -> None:
    """--help for verify, evolve, build must document the danger flag."""
    result = runner.invoke(app, [subcommand, "--help"], env={"COLUMNS": "200"})
    assert result.exit_code == 0, (
        f"{subcommand} --help should exit 0; "
        f"got exit_code={result.exit_code}, output={result.output!r}"
    )
    assert "--dangerously-execute-created-code" in result.output, (
        f"{subcommand} --help must document --dangerously-execute-created-code; "
        f"got output={result.output!r}"
    )


def test_arena_refuses_without_danger_flag(tmp_path) -> None:
    """arena <target_path> must exit non-zero without the danger flag."""
    result = runner.invoke(app, ["arena", str(tmp_path)])
    assert result.exit_code != 0, (
        f"arena must refuse without --dangerously-execute-created-code; "
        f"got exit_code={result.exit_code}, output={result.output!r}"
    )
    assert (
        "dangerously-execute-created-code" in result.output.lower()
        or "danger" in result.output.lower()
    ), (
        f"arena must refuse via the danger gate, not a usage error; "
        f"got output={result.output!r}"
    )


def test_bench_refuses_without_danger_flag() -> None:
    """bench must exit non-zero without the danger flag."""
    result = runner.invoke(app, ["bench"])
    assert result.exit_code != 0, (
        f"bench must refuse without --dangerously-execute-created-code; "
        f"got exit_code={result.exit_code}, output={result.output!r}"
    )
    assert (
        "dangerously-execute-created-code" in result.output.lower()
        or "danger" in result.output.lower()
    ), (
        f"bench must refuse via the danger gate, not a usage error; "
        f"got output={result.output!r}"
    )


def test_ablation_bench_refuses_without_danger_flag() -> None:
    """ablation-bench --max-runs 10 must exit non-zero without the danger flag."""
    result = runner.invoke(app, ["ablation-bench", "--max-runs", "10"])
    assert result.exit_code != 0, (
        f"ablation-bench must refuse without --dangerously-execute-created-code; "
        f"got exit_code={result.exit_code}, output={result.output!r}"
    )
    assert (
        "dangerously-execute-created-code" in result.output.lower()
        or "danger" in result.output.lower()
    ), (
        f"ablation-bench must refuse via the danger gate, not a usage error; "
        f"got output={result.output!r}"
    )


def test_ab_bench_refuses_without_danger_flag(tmp_path) -> None:
    """ab-bench <a.c> <b.c> must exit non-zero without the danger flag."""
    a_c = tmp_path / "a.c"
    a_c.write_text("int main(void){return 0;}\n")
    b_c = tmp_path / "b.c"
    b_c.write_text("int main(void){return 0;}\n")
    result = runner.invoke(app, ["ab-bench", str(a_c), str(b_c)])
    assert result.exit_code != 0, (
        f"ab-bench must refuse without --dangerously-execute-created-code; "
        f"got exit_code={result.exit_code}, output={result.output!r}"
    )
    assert (
        "dangerously-execute-created-code" in result.output.lower()
        or "danger" in result.output.lower()
    ), (
        f"ab-bench must refuse via the danger gate, not a usage error; "
        f"got output={result.output!r}"
    )


def test_verify_c_patch_refuses_without_danger_flag(tmp_path) -> None:
    """verify-c-patch with pre/post/poc must exit non-zero without the flag."""
    pre = tmp_path / "a.c"
    pre.write_text("int main(void){return 0;}\n")
    post = tmp_path / "b.c"
    post.write_text("int main(void){return 0;}\n")
    poc = tmp_path / "poc.bin"
    poc.write_bytes(b"")
    result = runner.invoke(
        app,
        [
            "verify-c-patch",
            "--pre-patch", str(pre),
            "--post-patch", str(post),
            "--poc-seed", str(poc),
        ],
    )
    assert result.exit_code != 0, (
        f"verify-c-patch must refuse without --dangerously-execute-created-code; "
        f"got exit_code={result.exit_code}, output={result.output!r}"
    )
    assert (
        "dangerously-execute-created-code" in result.output.lower()
        or "danger" in result.output.lower()
    ), (
        f"verify-c-patch must refuse via the danger gate, not a usage error; "
        f"got output={result.output!r}"
    )


def test_diff_oracle_refuses_without_danger_flag(tmp_path) -> None:
    """diff-oracle <a_bin> <b_bin> <in_dir> must exit non-zero."""
    a_bin = tmp_path / "a_bin"
    a_bin.write_bytes(b"")
    b_bin = tmp_path / "b_bin"
    b_bin.write_bytes(b"")
    in_dir = tmp_path / "in_dir"
    in_dir.mkdir()
    result = runner.invoke(app, ["diff-oracle", str(a_bin), str(b_bin), str(in_dir)])
    assert result.exit_code != 0, (
        f"diff-oracle must refuse without --dangerously-execute-created-code; "
        f"got exit_code={result.exit_code}, output={result.output!r}"
    )
    assert (
        "dangerously-execute-created-code" in result.output.lower()
        or "danger" in result.output.lower()
    ), (
        f"diff-oracle must refuse via the danger gate, not a usage error; "
        f"got output={result.output!r}"
    )


def test_minimize_corpus_refuses_without_danger_flag(tmp_path) -> None:
    """minimize-corpus <in_dir> <out_dir> --binary <bin> must exit non-zero."""
    in_dir = tmp_path / "in_dir"
    in_dir.mkdir()
    out_dir = tmp_path / "out_dir"
    out_dir.mkdir()
    binary = tmp_path / "bin"
    binary.write_bytes(b"")
    result = runner.invoke(
        app,
        ["minimize-corpus", str(in_dir), str(out_dir), "--binary", str(binary)],
    )
    assert result.exit_code != 0, (
        f"minimize-corpus must refuse without --dangerously-execute-created-code; "
        f"got exit_code={result.exit_code}, output={result.output!r}"
    )
    assert (
        "dangerously-execute-created-code" in result.output.lower()
        or "danger" in result.output.lower()
    ), (
        f"minimize-corpus must refuse via the danger gate, not a usage error; "
        f"got output={result.output!r}"
    )


def test_replay_matrix_refuses_without_danger_flag(tmp_path) -> None:
    """replay-matrix <bin> <poc> must exit non-zero without the flag."""
    binary = tmp_path / "bin"
    binary.write_bytes(b"")
    poc = tmp_path / "poc.bin"
    poc.write_bytes(b"")
    result = runner.invoke(app, ["replay-matrix", str(binary), str(poc)])
    assert result.exit_code != 0, (
        f"replay-matrix must refuse without --dangerously-execute-created-code; "
        f"got exit_code={result.exit_code}, output={result.output!r}"
    )
    assert (
        "dangerously-execute-created-code" in result.output.lower()
        or "danger" in result.output.lower()
    ), (
        f"replay-matrix must refuse via the danger gate, not a usage error; "
        f"got output={result.output!r}"
    )


def test_bisect_crash_live_refuses_without_danger_flag(tmp_path) -> None:
    """bisect-crash <repo_dir> --live must exit non-zero without the danger flag."""
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    result = runner.invoke(app, ["bisect-crash", str(repo_dir), "--live"])
    assert result.exit_code != 0, (
        f"bisect-crash --live must refuse without --dangerously-execute-created-code; "
        f"got exit_code={result.exit_code}, output={result.output!r}"
    )
    assert (
        "dangerously-execute-created-code" in result.output.lower()
        or "danger" in result.output.lower()
    ), (
        f"bisect-crash --live must refuse via the danger gate, not a usage error; "
        f"got output={result.output!r}"
    )


def test_arena_bridge_refuses_without_danger_flag() -> None:
    """arena-bridge with dangerously_execute=false must return ok:False."""
    payload = json.dumps(
        {
            "action": "ai_boost",
            "target_id": "t1",
            "dangerously_execute": False,
        }
    )
    result = runner.invoke(app, ["arena-bridge"], input=payload)
    assert result.exit_code == 0, (
        f"arena-bridge should exit 0 but return ok:False; "
        f"got exit_code={result.exit_code}, output={result.output!r}"
    )
    data = json.loads(result.output)
    assert data.get("ok") is False, (
        f"arena-bridge must return ok:False when dangerously_execute is False; "
        f"got {data!r}"
    )
