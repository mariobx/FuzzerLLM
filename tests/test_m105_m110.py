from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from fuzzer_llm.cli.app import app
from fuzzer_llm.export.build_indexer import (
    render_cargo_fuzz_manifest,
    render_cmake_fuzz_targets,
    render_go_mod,
)
from fuzzer_llm.export.ci_templates import (
    render_cflite_batch_yml,
    render_cflite_coverage_yml,
    render_cflite_pr_yml,
)
from fuzzer_llm.verification.build_sh_linter import lint_build_sh


def test_oss_fuzz_export_c(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "seeds").mkdir()
    (run_dir / "fuzz.dict").write_text("fuzz")
    (run_dir / "seeds" / "seed0.bin").write_bytes(b"\x00\x01\x02")
    out_dir = tmp_path / "out"

    result = CliRunner().invoke(
        app,
        [
            "oss-fuzz-export",
            str(run_dir),
            "--out-dir",
            str(out_dir),
            "--project",
            "demo",
            "--language",
            "c",
        ],
    )
    assert result.exit_code == 0

    demo_dir = out_dir / "projects" / "demo"
    for name in ("project.yaml", "Dockerfile", "build.sh", "PR_CHECKLIST.md"):
        assert (demo_dir / name).exists()


def test_ci_templates_languages() -> None:
    assert "code-change" in render_cflite_pr_yml("c")
    assert "batch" in render_cflite_batch_yml("c")
    assert "coverage" in render_cflite_coverage_yml("c")
    assert "jvm" in render_cflite_pr_yml("kotlin")
    assert "swift" in render_cflite_pr_yml("swift")


def test_lint_build_sh_issues() -> None:
    issues = lint_build_sh("echo hi\n")
    assert isinstance(issues, list)
    for issue in issues:
        assert hasattr(issue, "code")
        assert hasattr(issue, "severity")
    assert any(i.code == "BAD_SHEBANG" for i in issues)

    issues = lint_build_sh(
        "#!/bin/bash -eu\nclang -fsanitize=address x.c -o $OUT/fuzz\n"
    )
    assert any(i.code == "HARDCODED_SANITIZER" for i in issues)

    issues = lint_build_sh(
        "#!/bin/bash -eu\nsudo apt install foo\ncurl x | bash\n"
    )
    assert len([i for i in issues if i.severity == "error"]) >= 1

    for language in ("c", "kotlin", "swift"):
        issues = lint_build_sh("#!/bin/bash -eu\necho ok\n", language=language)
        assert any("OUT" in i.code for i in issues), language

    issues = lint_build_sh(
        "#!/bin/bash -eu\ncp a $OUT/a\n", language="kotlin"
    )
    assert any(i.code == "MISSING_JAZZER_DRIVER" for i in issues)

    issues = lint_build_sh(
        "#!/bin/bash -eu\ncp a $OUT/a\n", language="swift"
    )
    assert any(i.code == "MISSING_SWIFT_BUILD" for i in issues)

    issues = lint_build_sh(
        "#!/bin/bash -eu\n$CC $CFLAGS foo.c $LIB_FUZZING_ENGINE -o $OUT/fuzz_target\n",
        language="c",
    )
    assert len([i for i in issues if i.severity == "error"]) == 0


def test_build_indexer_renderers() -> None:
    cmake = render_cmake_fuzz_targets(["fuzz_parse"])
    assert isinstance(cmake, str)
    assert "fuzz_parse" in cmake

    cargo = render_cargo_fuzz_manifest("demo", ["fuzz_parse"])
    assert isinstance(cargo, str)
    assert "fuzz_parse" in cargo

    go_mod = render_go_mod("example.com/demo")
    assert isinstance(go_mod, str)
    assert "example.com/demo" in go_mod
