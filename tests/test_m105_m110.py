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
    write_ci_pack,
)
from fuzzer_llm.verification.build_sh_linter import lint_build_sh


def test_oss_fuzz_export_c(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    sub_dir = run_dir / "target_a"
    (run_dir / "seeds").mkdir(parents=True)
    (sub_dir / "harness").mkdir(parents=True)
    (sub_dir / "seeds").mkdir(parents=True)
    (run_dir / "fuzz.dict").write_text("root_tok")
    (sub_dir / "fuzz.dict").write_text("sub_tok")
    (run_dir / "seeds" / "seed0.bin").write_bytes(b"\x00\x01\x02")
    (sub_dir / "seeds" / "seed0.bin").write_bytes(b"\x03\x04")
    (sub_dir / "harness" / "fuzz_target.c").write_text("int LLVMFuzzerTestOneInput() { return 0; }")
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
    assert result.exit_code == 0, result.output

    demo_dir = out_dir / "projects" / "demo"
    for name in ("project.yaml", "Dockerfile", "build.sh", "PR_CHECKLIST.md"):
        assert (demo_dir / name).exists()
    assert (demo_dir / "fuzz_target.c").exists()
    assert (demo_dir / "fuzz.dict").read_text() == "root_tok"
    assert (demo_dir / "target_a_fuzz.dict").read_text() == "sub_tok"
    assert (demo_dir / "seeds" / "seed0.bin").read_bytes() == b"\x00\x01\x02"
    assert (demo_dir / "seeds" / "target_a_seed0.bin").read_bytes() == b"\x03\x04"


def test_oss_fuzz_export_rejects_traversal_project_name(tmp_path: Path) -> None:
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    out_dir = tmp_path / "out"
    result = CliRunner().invoke(
        app,
        [
            "oss-fuzz-export",
            str(run_dir),
            "--out-dir",
            str(out_dir),
            "--project",
            "../evil",
            "--language",
            "c",
        ],
    )
    assert result.exit_code != 0
    assert not (tmp_path / "evil").exists()


def test_ci_templates_languages(tmp_path: Path) -> None:
    assert "code-change" in render_cflite_pr_yml("c")
    assert "batch" in render_cflite_batch_yml("c")
    assert "coverage" in render_cflite_coverage_yml("c")
    assert "jvm" in render_cflite_pr_yml("kotlin")
    assert "swift" in render_cflite_pr_yml("swift")

    written = write_ci_pack(tmp_path, "cpp", "src/foo.cpp", fuzz_seconds=120)
    assert len(written) == 2
    assert written[0].exists() and "120" in written[0].read_text()
    assert written[1].exists() and "src/foo.cpp" in written[1].read_text()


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
    cmake = render_cmake_fuzz_targets(["fuzz-parse", "fuzz_parse"])
    assert "add_executable(fuzz_parse fuzz_parse.cpp)" in cmake
    assert "add_executable(fuzz_parse_2 fuzz_parse_2.cpp)" in cmake

    cargo = render_cargo_fuzz_manifest('demo"\n', ["fuzz-parse", "fuzz_parse"])
    assert 'name = "demo\\"-fuzz"' in cargo
    assert 'name = "fuzz_parse"' in cargo
    assert 'name = "fuzz_parse_2"' in cargo

    go_mod = render_go_mod("example.com/demo")
    assert go_mod == "module example.com/demo\ngo 1.22\n"
    quoted_mod = render_go_mod("example.com/bad mod\n")
    assert quoted_mod.startswith('module "example.com/bad mod"')
