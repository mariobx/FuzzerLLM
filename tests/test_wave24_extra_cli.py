"""Wave 24 extra CLI tests: oss-fuzz-pack, branch-seeds, operator-bandit, sarif-pr-comment."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from fuzzer_llm.cli.app import app

runner = CliRunner()


def test_oss_fuzz_pack_cli(tmp_path: Path) -> None:
    out = tmp_path / "pack"
    result = runner.invoke(
        app,
        [
            "oss-fuzz-pack",
            "--project-name",
            "my-c-lib",
            "--language",
            "c",
            "--repo-url",
            "https://github.com/example/my-c-lib",
            "--out-dir",
            str(out),
            "--json",
        ],
    )
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["project_name"] == "my-c-lib"
    assert (out / "Dockerfile").is_file()
    assert (out / "build.sh").is_file()
    assert (out / "project.yaml").is_file()


def test_branch_seeds_cli(tmp_path: Path) -> None:
    c_file = tmp_path / "target.c"
    c_file.write_text(
        'if (memcmp(Data, "ABCD", 4) == 0 && Size >= 16) { handle(); }\n',
        encoding="utf-8",
    )
    out = tmp_path / "seeds"
    result = runner.invoke(
        app,
        ["branch-seeds", str(c_file), "--out-dir", str(out), "--json"],
    )
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert "seeds" in data
    assert (out / "branch_magic.dict").is_file()


def test_operator_bandit_cli(tmp_path: Path) -> None:
    outcomes = [
        {"operator": "custom_mutator", "new_edges": 9, "new_features": 12, "new_crashes": 3},
        {"operator": "bitflip", "new_edges": 2, "new_features": 3, "new_crashes": 0},
        {"operator": "splice", "new_edges": 8, "new_features": 4, "new_crashes": 2},
    ]
    outcomes_path = tmp_path / "outcomes.json"
    outcomes_path.write_text(json.dumps(outcomes), encoding="utf-8")
    result = runner.invoke(
        app,
        ["operator-bandit", "--outcomes-json", str(outcomes_path), "--json"],
    )
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["top_operator"] == "custom_mutator"


def test_sarif_pr_comment_cli(tmp_path: Path) -> None:
    sarif = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "fuzzer-llm"}},
                "results": [
                    {
                        "level": "error",
                        "message": {"text": "heap-buffer-overflow in parse_header"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/parse.c"},
                                    "region": {"startLine": 42},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }
    sarif_path = tmp_path / "report.sarif"
    sarif_path.write_text(json.dumps(sarif), encoding="utf-8")
    out_md = tmp_path / "comment.md"
    result = runner.invoke(
        app,
        ["sarif-pr-comment", str(sarif_path), "--out-md", str(out_md), "--json"],
    )
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["verdict"] == "BLOCK_RELEASE"
    assert out_md.is_file()
