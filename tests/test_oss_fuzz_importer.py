"""Tests for oss_fuzz_importer module."""

import json
import time
from pathlib import Path

from fuzzer_llm.export.oss_fuzz_importer import (
    discover_targets_from_build_sh,
    import_oss_fuzz_project,
    render_import_report_markdown,
)


def test_import_realistic_oss_fuzz_c_project(tmp_path: Path) -> None:
    """Test importing a realistic OSS-Fuzz C++ project."""
    proj_dir = tmp_path / "libxml_mini"
    proj_dir.mkdir()

    project_yaml = """\
homepage: https://example.com/libxml
language: c++
main_repo: https://github.com/example/libxml
primary_contact: dev@example.com
sanitizers:
  - address
  - undefined
  - memory
fuzzing_engines:
  - libfuzzer
  - afl
"""
    (proj_dir / "project.yaml").write_text(project_yaml)

    build_sh = """\
#!/bin/bash
set -euo pipefail

$CXX $CXXFLAGS -o $OUT/xml_fuzzer xml_fuzzer.cc
$CXX $CXXFLAGS -o "$OUT/xpath_fuzzer" xpath_fuzzer.cc
cp $OUT/xml_fuzzer.dict $OUT/
"""
    (proj_dir / "build.sh").write_text(build_sh)

    (proj_dir / "xml_fuzzer.options").write_text(
        "[libfuzzer]\nmax_len = 8192\ndict = xml_fuzzer.dict\n"
    )
    (proj_dir / "xml_fuzzer.dict").write_text('"<?xml"\n')

    config, manifest = import_oss_fuzz_project(proj_dir)

    assert config.language == "cpp"
    assert "xml_fuzzer" in config.discovered_targets
    assert "xpath_fuzzer" in config.discovered_targets
    assert "xml_fuzzer.dict" not in config.discovered_targets
    assert config.options_by_target["xml_fuzzer"]["max_len"] == "8192"

    assert manifest["schema_version"] == 1
    assert len(manifest["targets"]) == 2

    # Sanitizer lanes derived from config.sanitizers.
    sanitizers = {lane["sanitizer"] for lane in manifest["targets"][0]["lanes"]}
    assert "address" in sanitizers and "undefined" in sanitizers and "memory" in sanitizers

    json.dumps(manifest)

    report = render_import_report_markdown(config, manifest)
    assert "xml_fuzzer" in report
    assert "xpath_fuzzer" in report


def test_import_python_and_go_build_sh_and_empty_dir_safe(tmp_path: Path) -> None:
    """Test Python/Go build.sh detection and empty dir handling."""
    python_go_build_sh = """\
#!/bin/bash
set -euo pipefail

compile_python_fuzzer $SRC/my_py_fuzzer.py
compile_go_fuzzer github.com/example/pkg FuzzParse go_parse_fuzzer
"""
    targets = discover_targets_from_build_sh(python_go_build_sh)
    assert "my_py_fuzzer" in targets
    assert "go_parse_fuzzer" in targets

    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()

    config, manifest = import_oss_fuzz_project(empty_dir)
    assert config.discovered_targets == []
    assert manifest["schema_version"] == 1
    assert manifest["targets"] == []
    assert isinstance(config.warnings, list)

    big_line = "x" * 50000
    adversarial_dir = tmp_path / "adversarial"
    adversarial_dir.mkdir()
    (adversarial_dir / "build.sh").write_text(f"{big_line}\n")
    (adversarial_dir / "project.yaml").write_text(f"homepage: {big_line}\n")

    start = time.perf_counter()
    import_oss_fuzz_project(adversarial_dir)
    elapsed = time.perf_counter() - start
    assert elapsed < 0.5
