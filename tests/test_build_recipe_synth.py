import json
import shutil
import subprocess
from pathlib import Path

import pytest

from fuzzer_llm.export.build_recipe_synth import (
    BuildRecipeBundle,
    BuildTargetSpec,
    sanitize_target_name,
    synthesize_build_recipes,
    write_build_recipes,
)

ALL_LANGUAGES = ["c", "cpp", "rust", "go", "python", "javascript"]


def _make_spec(name: str, language: str, harness_path: str = "target.c") -> BuildTargetSpec:
    return BuildTargetSpec(
        name=name,
        language=language,  # type: ignore[arg-type]
        harness_path=harness_path,
        extra_sources=[],
        include_dirs=[],
        link_libs=[],
        sanitizers=["asan", "ubsan", "cov"],
        corpus_dir="corpus",
        dict_path=None,
    )


def test_synthesize_all_6_languages_and_shell_quoting() -> None:
    for language in ALL_LANGUAGES:
        spec = _make_spec(name=f"target_{language}", language=language)
        bundle = synthesize_build_recipes(spec)

        assert isinstance(bundle, BuildRecipeBundle)
        assert bundle.target_name == f"target_{language}"
        assert bundle.language == language

        assert "build_asan.sh" in bundle.scripts
        assert "build_cov.sh" in bundle.scripts

        for _script_name, script_body in bundle.scripts.items():
            assert script_body.startswith("#!/usr/bin/env bash")
            assert "set -euo pipefail" in script_body

        assert bundle.arena_manifest.get("lanes")

        # JSON serialization must succeed.
        json.dumps(bundle.to_dict())

        # Markdown must be non-empty.
        assert bundle.to_markdown().strip()

    # Nasty name must be sanitized of dangerous characters.
    nasty = "../evil; rm -rf /"
    sanitized = sanitize_target_name(nasty)

    assert ".." not in sanitized
    assert "/" not in sanitized
    assert ";" not in sanitized
    assert " " not in sanitized
    assert sanitized != nasty
    assert sanitized != ""


def test_write_build_recipes_executable_and_safe(tmp_path: Path) -> None:
    spec = _make_spec(name="mylib", language="c")
    bundle = synthesize_build_recipes(spec)

    out_dir = tmp_path / "recipes"
    written = write_build_recipes(bundle, out_dir)

    assert len(written) > 0

    assert (out_dir / "build_asan.sh").is_file()
    assert (out_dir / "build_cov.sh").is_file()
    assert (out_dir / "export_cov.sh").is_file()
    assert (out_dir / "arena_manifest.json").is_file()
    assert (out_dir / "BUILD_RECIPES.md").is_file()

    for script in ("build_asan.sh", "build_cov.sh", "export_cov.sh"):
        script_path = out_dir / script
        assert script_path.exists()
        mode = script_path.stat().st_mode
        assert mode & 0o100, f"{script} is not owner-executable"


def test_live_c_build_asan_and_cov_scripts_compile_and_run_in_bwrap(tmp_path: Path) -> None:
    if not shutil.which("clang"):
        pytest.skip("clang not available")
    if not shutil.which("bwrap"):
        pytest.skip("bwrap not available")

    (tmp_path / "target.c").write_text(
        "#include <stdint.h>\n"
        "#include <stddef.h>\n"
        "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n"
        "    if (size >= 4 && data[0] == 'O' && data[1] == 'K') return 0;\n"
        "    return 0;\n"
        "}\n"
    )

    spec = _make_spec(name="mylib", language="c", harness_path="target.c")
    bundle = synthesize_build_recipes(spec)
    write_build_recipes(bundle, tmp_path)

    asan_script = tmp_path / "build_asan.sh"
    cov_script = tmp_path / "build_cov.sh"

    for script in (asan_script, cov_script):
        assert script.is_file()
        result = subprocess.run(
            ["bash", script.name],
            cwd=tmp_path,
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0, f"{script.name} failed: {result.stderr}"

    build_dir = tmp_path / "build"
    asan_binary = build_dir / "mylib_asan"
    cov_binary = build_dir / "mylib_cov"

    assert asan_binary.is_file()
    assert cov_binary.is_file()

    bwrap = shutil.which("bwrap")
    cmd = [
        bwrap,
        "--unshare-all",
        "--unshare-net",
        "--die-with-parent",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--ro-bind",
        "/usr",
        "/usr",
        "--ro-bind-try",
        "/lib",
        "/lib",
        "--ro-bind-try",
        "/lib64",
        "/lib64",
        "--ro-bind-try",
        "/bin",
        "/bin",
        "--bind",
        str(tmp_path),
        "/work",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--setenv",
        "ASAN_OPTIONS",
        "detect_leaks=0:abort_on_error=1",
        "/work/build/mylib_asan",
        "-runs=5",
    ]
    result = subprocess.run(cmd, cwd=tmp_path, capture_output=True, text=True)
    assert result.returncode == 0, f"bwrap run failed: {result.stderr}"
