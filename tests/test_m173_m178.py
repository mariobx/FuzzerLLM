from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from fuzzer_llm.cli.app import app
from fuzzer_llm.ingestion.build_system_detector import (
    detect_build_systems,
    primary_build_system,
)
from fuzzer_llm.ingestion.compile_commands import load_compile_commands
from fuzzer_llm.verification.cmake_agent_repair import suggest_build_repair_args
from fuzzer_llm.verification.sandbox_builder import build_project_in_bwrap
from fuzzer_llm.verification.static_lib_linker import link_harness_with_static_libs

_MANIFESTS: dict[str, tuple[str, str]] = {
    "cmake": ("CMakeLists.txt", "cmake_minimum_required(VERSION 3.10)\nproject(x)\n"),
    "meson": ("meson.build", "project('x', 'c')\n"),
    "autotools": ("configure.ac", "AC_INIT([x], [1.0])\n"),
    "make": ("Makefile", "all:\n\ttrue\n"),
    "cargo": ("Cargo.toml", '[package]\nname = "x"\nversion = "0.1.0"\n'),
    "go": ("go.mod", "module example.com/x\n\ngo 1.21\n"),
    "npm": ("package.json", '{"name": "x"}\n'),
    "gradle": ("build.gradle.kts", "// gradle build\n"),
    "swiftpm": ("Package.swift", "// swift-tools-version:5.7\n"),
}

_BUILD_SYSTEM_KINDS = list(_MANIFESTS)


@pytest.mark.parametrize("kind", _BUILD_SYSTEM_KINDS)
def test_detect_each_build_system(tmp_path: Path, kind: str) -> None:
    manifest_name, content = _MANIFESTS[kind]
    (tmp_path / manifest_name).write_text(content, encoding="utf-8")

    infos = detect_build_systems(tmp_path)

    assert len(infos) == 1
    assert infos[0].kind == kind
    assert infos[0].manifest_path == str(tmp_path / manifest_name)
    assert infos[0].root_dir == str(tmp_path)


def test_empty_dir_reports_unknown(tmp_path: Path) -> None:
    info = primary_build_system(tmp_path)
    assert info.kind == "unknown"
    assert info.manifest_path == ""
    assert detect_build_systems(tmp_path) == []


def test_cmake_add_library_targets_extracted(tmp_path: Path) -> None:
    (tmp_path / "CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.10)\n"
        "project(demo)\n"
        "add_library(alpha STATIC alpha.c)\n"
        "add_library(beta SHARED beta.c)\n",
        encoding="utf-8",
    )

    infos = detect_build_systems(tmp_path)

    assert infos[0].kind == "cmake"
    assert infos[0].detected_targets == ["alpha", "beta"]


def test_meson_static_library_targets_extracted(tmp_path: Path) -> None:
    (tmp_path / "meson.build").write_text(
        "project('demo', 'c')\n"
        "static_library('corelib', 'core.c')\n"
        'shared_library(\'shlib\', \'sh.c\')\n',
        encoding="utf-8",
    )

    infos = detect_build_systems(tmp_path)

    assert infos[0].kind == "meson"
    assert infos[0].detected_targets == ["corelib", "shlib"]


def test_go_module_target_extracted(tmp_path: Path) -> None:
    (tmp_path / "go.mod").write_text(
        "module github.com/example/mymod\n\ngo 1.21\n",
        encoding="utf-8",
    )

    infos = detect_build_systems(tmp_path)

    assert infos[0].kind == "go"
    assert infos[0].detected_targets == ["github.com/example/mymod"]


def test_npm_package_name_target_extracted(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "mypackage", "version": "1.0.0"}),
        encoding="utf-8",
    )

    infos = detect_build_systems(tmp_path)

    assert infos[0].kind == "npm"
    assert infos[0].detected_targets == ["mypackage"]


def test_swiftpm_library_targets_extracted(tmp_path: Path) -> None:
    (tmp_path / "Package.swift").write_text(
        "// swift-tools-version:5.7\n"
        "import PackageDescription\n"
        "let package = Package(\n"
        '    name: "Demo",\n'
        "    products: [\n"
        '        .library(name: "DemoCore", targets: ["DemoCore"]),\n'
        "    ]\n"
        ")\n",
        encoding="utf-8",
    )

    infos = detect_build_systems(tmp_path)

    assert infos[0].kind == "swiftpm"
    assert infos[0].detected_targets == ["DemoCore"]


def test_cmake_and_make_both_detected(tmp_path: Path) -> None:
    (tmp_path / "CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.10)\nproject(x)\n",
        encoding="utf-8",
    )
    (tmp_path / "Makefile").write_text("all:\n\ttrue\n", encoding="utf-8")

    infos = detect_build_systems(tmp_path)
    kinds = {info.kind for info in infos}

    assert kinds == {"cmake", "make"}
    assert primary_build_system(tmp_path).kind == "cmake"


def test_compile_commands_parses_command_and_arguments(tmp_path: Path) -> None:
    db_path = tmp_path / "compile_commands.json"
    db_path.write_text(
        json.dumps(
            [
                {
                    "directory": "/proj",
                    "file": "a.c",
                    "command": "clang -Iinclude -DDEBUG -std=c11 -c a.c",
                },
                {
                    "directory": "/proj",
                    "file": "b.c",
                    "arguments": ["clang", "-Isrc", "-DFLAG=1", "-std=c99", "-c", "b.c"],
                },
            ]
        ),
        encoding="utf-8",
    )

    summary = load_compile_commands(db_path)

    assert summary.entry_count == 2
    assert summary.all_include_dirs == ["include", "src"]
    assert summary.all_defines == ["DEBUG", "FLAG=1"]
    assert summary.standards == ["c11", "c99"]

    entry_a = summary.entries[0]
    assert entry_a.file == "a.c"
    assert entry_a.include_dirs == ["include"]
    assert entry_a.defines == ["DEBUG"]
    assert entry_a.standards == ["c11"]

    entry_b = summary.entries[1]
    assert entry_b.include_dirs == ["src"]
    assert entry_b.defines == ["FLAG=1"]
    assert entry_b.standards == ["c99"]


def test_compile_commands_handles_invalid_json(tmp_path: Path) -> None:
    db_path = tmp_path / "compile_commands.json"
    db_path.write_text("{ not valid json ]", encoding="utf-8")

    summary = load_compile_commands(db_path)

    assert summary.entry_count == 0
    assert summary.entries == []


def test_compile_commands_handles_missing_file(tmp_path: Path) -> None:
    summary = load_compile_commands(tmp_path / "does_not_exist.json")

    assert summary.entry_count == 0
    assert summary.entries == []
    assert summary.all_include_dirs == []


def test_repair_cmake_test_failure() -> None:
    stderr = (
        "CMake Error at test/CMakeLists.txt:3 (add_executable):\n"
        "  could not build gtest-based unit tests\n"
    )

    hint = suggest_build_repair_args("cmake", stderr)

    assert hint.suggested_args
    assert "-DBUILD_TESTING=OFF" in hint.suggested_args
    assert hint.reasons


def test_repair_cmake_shared_library_failure() -> None:
    stderr = (
        "CMake Error at CMakeLists.txt:12 (add_library):\n"
        "  cannot produce SHARED library for target 'demo'; "
        "linkage tests for shared objects failed\n"
    )

    hint = suggest_build_repair_args("cmake", stderr)

    assert hint.suggested_args
    assert hint.reasons


def test_repair_cmake_policy_version_failure() -> None:
    stderr = (
        "CMake Deprecation Warning at CMakeLists.txt:1 (cmake_minimum_required):\n"
        "  Compatibility with CMake < 3.5 will be removed from a future version of "
        "CMake.\n"
        "  Update the VERSION argument <min> value or use a ...<max> suffix to tell "
        "CMake that the project does not need compatibility with older versions, or "
        "set cmake_policy_version_minimum.\n"
    )

    hint = suggest_build_repair_args("cmake", stderr)

    assert hint.suggested_args
    assert "-DCMAKE_POLICY_VERSION_MINIMUM=3.5" in hint.suggested_args


def test_repair_cmake_missing_package_failure() -> None:
    stderr = (
        "CMake Error at CMakeLists.txt:5 (find_package):\n"
        "  By not providing \"FindGTest.cmake\" in CMAKE_MODULE_PATH this project "
        "has asked CMake to find a package configuration file provided by "
        "\"GTest\", but CMake did not find one.\n"
        "  Could not find a package configuration file provided by \"GTest\" "
        "(missing: GTEST_LIBRARIES) with any of the following names:\n"
    )

    hint = suggest_build_repair_args("cmake", stderr)

    assert hint.suggested_args
    assert hint.reasons


def test_repair_cmake_werror_failure() -> None:
    stderr = (
        "error: unused variable 'x' [-Werror,-Wunused-variable]\n"
        "1 error generated.\n"
    )

    hint = suggest_build_repair_args("cmake", stderr)

    assert "-DCMAKE_C_FLAGS=-Wno-error" in hint.suggested_args
    assert "-DCMAKE_CXX_FLAGS=-Wno-error" in hint.suggested_args


def test_repair_unknown_stderr_returns_empty() -> None:
    hint = suggest_build_repair_args("cmake", "Segmentation fault (core dumped)")

    assert hint.suggested_args == []
    assert hint.reasons == []


def test_build_help_exits_zero() -> None:
    result = CliRunner().invoke(app, ["build", "--help"])

    assert result.exit_code == 0


def test_build_requires_dangerous_flag(tmp_path: Path) -> None:
    result = CliRunner().invoke(app, ["build", str(tmp_path)])

    assert result.exit_code == 2


def test_build_nonexistent_dir_exits_two(tmp_path: Path) -> None:
    result = CliRunner().invoke(
        app,
        ["build", str(tmp_path / "no_such_dir"), "--dangerously-execute-created-code"],
    )

    assert result.exit_code == 2


_BWRAP_TOOLS_MISSING = any(
    shutil.which(tool) is None for tool in ("bwrap", "cmake", "clang")
)

_TINY_H = """\
#ifndef TINY_H
#define TINY_H

#include <stddef.h>
#include <stdint.h>

void tiny_process(const uint8_t *data, size_t size);

#endif
"""

_TINY_C = """\
#include "tiny.h"

void tiny_process(const uint8_t *data, size_t size) {
    (void)data;
    (void)size;
}
"""

_FUZZ_TARGET_C = """\
#include <stddef.h>
#include <stdint.h>

#include "tiny.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size > 0) {
        tiny_process(data, size);
    }
    return 0;
}
"""


@pytest.mark.skipif(
    _BWRAP_TOOLS_MISSING,
    reason="requires bwrap, cmake, and clang on PATH",
)
def test_bwrap_cmake_build_and_link_end_to_end(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    (src_dir / "CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.10)\n"
        "project(tiny C)\n"
        "add_library(tiny STATIC tiny.c)\n",
        encoding="utf-8",
    )
    (src_dir / "tiny.h").write_text(_TINY_H, encoding="utf-8")
    (src_dir / "tiny.c").write_text(_TINY_C, encoding="utf-8")

    out_dir = tmp_path / "out"
    res = build_project_in_bwrap(src_dir, out_dir, build_system="cmake")

    assert res.ok, res.stderr_tail
    assert Path(res.compile_commands_path).is_file()
    assert any(Path(lib).suffix == ".a" for lib in res.static_libs)
    assert not (src_dir / "build").exists()
    assert not (src_dir / "compile_commands.json").exists()

    summary = load_compile_commands(Path(res.compile_commands_path))
    assert summary.entry_count >= 1

    harness_path = tmp_path / "fuzz_target.c"
    harness_path.write_text(_FUZZ_TARGET_C, encoding="utf-8")

    link_res = link_harness_with_static_libs(
        harness_path,
        [Path(lib) for lib in res.static_libs],
        tmp_path / "link",
        src_dir=src_dir,
    )

    assert link_res.ok, link_res.stderr_tail
    binary_path = Path(link_res.binary_path)
    assert binary_path.is_file()
    assert binary_path.name == "fuzz_bin"
