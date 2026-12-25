"""Build-recipe synthesizer for FuzzerLLM Arena targets.

This module is a pure static/offline generator. It never executes any target
code; it only produces shell scripts, coverage-export scripts, Arena manifests,
and documentation describing how a user could build and fuzz a target.
"""

from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

RecipeLanguage = Literal["c", "cpp", "rust", "go", "python", "javascript"]
SanitizerProfile = Literal["asan", "ubsan", "msan", "cov", "tsan"]

_SANITIZER_BASE = {
    "asan": "address",
    "ubsan": "undefined",
    "msan": "memory",
    "tsan": "thread",
}

_ENGINE_BY_LANGUAGE: dict[RecipeLanguage, str] = {
    "c": "libfuzzer",
    "cpp": "libfuzzer",
    "rust": "cargo_fuzz",
    "go": "go_fuzz",
    "python": "atheris",
    "javascript": "jazzer",
}

_NON_COV_SANITIZERS: tuple[SanitizerProfile, ...] = ("asan", "ubsan", "msan", "tsan")


def sanitize_target_name(raw: str) -> str:
    """Return a safe ``[A-Za-z0-9_-]`` identifier, stripping traversal chars."""
    cleaned = re.sub(r"[^A-Za-z0-9_-]", "", raw)
    return cleaned or "fuzz_target"


@dataclass
class BuildTargetSpec:
    name: str
    language: RecipeLanguage
    harness_path: str
    extra_sources: list[str] = field(default_factory=list)
    include_dirs: list[str] = field(default_factory=list)
    link_libs: list[str] = field(default_factory=list)
    sanitizers: list[SanitizerProfile] = field(
        default_factory=lambda: ["asan", "ubsan", "cov"]
    )
    corpus_dir: str = "corpus"
    dict_path: str | None = None


@dataclass
class BuildRecipeBundle:
    target_name: str
    language: RecipeLanguage
    scripts: dict[str, str] = field(default_factory=dict)
    arena_manifest: dict[str, Any] = field(default_factory=dict)
    run_cov_export_script: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_name": self.target_name,
            "language": self.language,
            "scripts": self.scripts,
            "arena_manifest": self.arena_manifest,
            "run_cov_export_script": self.run_cov_export_script,
        }

    def to_markdown(self) -> str:
        lines: list[str] = []
        lines.append(f"# Build recipes for `{self.target_name}`")
        lines.append("")
        lines.append(f"- Language: `{self.language}`")
        lines.append(f"- Sanitizers: {', '.join(sorted(self.scripts))}")
        lines.append("")
        lines.append("## Generated scripts")
        lines.append("")
        for filename in sorted(self.scripts):
            lines.append(f"- `{filename}`")
        lines.append("")
        lines.append("## Arena manifest")
        lines.append("")
        lines.append("```json")
        lines.append(json.dumps(self.arena_manifest, indent=2))
        lines.append("```")
        lines.append("")
        return "\n".join(lines)


def _quote(value: str) -> str:
    return shlex.quote(value)


def _c_flags(spec: BuildTargetSpec, sanitizer: SanitizerProfile) -> list[str]:
    flags: list[str] = ["-g", "-O1", "-fno-omit-frame-pointer"]
    if sanitizer == "cov":
        flags.append("-fsanitize=fuzzer")
        flags.append("-fprofile-instr-generate")
        flags.append("-fcoverage-mapping")
    elif sanitizer == "asan":
        flags.append("-fsanitize=fuzzer,address")
    elif sanitizer == "ubsan":
        flags.append("-fsanitize=fuzzer,undefined")
        flags.append("-fno-sanitize-recover=all")
    elif sanitizer == "msan":
        flags.append("-fsanitize=fuzzer,memory")
        flags.append("-fsanitize-memory-track-origins=2")
    elif sanitizer == "tsan":
        flags.append("-fsanitize=fuzzer,thread")
    return flags


def _c_compile_line(spec: BuildTargetSpec, sanitizer: SanitizerProfile) -> str:
    cc = "${CC:-clang}"
    if spec.language == "cpp":
        cc = "${CXX:-clang++}"
    parts = [cc, "-std=c++17" if spec.language == "cpp" else ""]
    parts.extend(_c_flags(spec, sanitizer))
    parts.append("-o")
    parts.append(f"build/{_quote(f'{sanitize_target_name(spec.name)}_{sanitizer}')}")
    parts.append(_quote(spec.harness_path))
    for src in spec.extra_sources:
        parts.append(_quote(src))
    for inc in spec.include_dirs:
        parts.append(f"-I{_quote(inc)}")
    for lib in spec.link_libs:
        parts.append(f"-l{_quote(lib)}")
    return " ".join(part for part in parts if part)


def _shell_header() -> list[str]:
    return ["#!/usr/bin/env bash", "set -euo pipefail"]


def _c_build_script(spec: BuildTargetSpec, sanitizer: SanitizerProfile) -> str:
    lines = _shell_header()
    lines.append("mkdir -p build")
    lines.append(_c_compile_line(spec, sanitizer))
    return "\n".join(lines) + "\n"


def _rust_build_script(spec: BuildTargetSpec, sanitizer: SanitizerProfile) -> str:
    lines = _shell_header()
    if sanitizer == "cov":
        lines.append("cargo +nightly fuzz coverage " + _quote(sanitize_target_name(spec.name)))
    else:
        cargo_sanitizer = "address" if sanitizer == "asan" else sanitizer
        lines.append(
            "cargo +nightly fuzz build "
            + _quote(sanitize_target_name(spec.name))
            + f" --sanitizer {cargo_sanitizer}"
        )
    return "\n".join(lines) + "\n"


def _go_build_script(spec: BuildTargetSpec, sanitizer: SanitizerProfile) -> str:
    lines = _shell_header()
    if sanitizer == "cov":
        lines.append(
            "go test -coverprofile="
            + _quote(f"build/{sanitize_target_name(spec.name)}.cover")
            + " ./..."
        )
    else:
        lines.append(
            "go test -c -fuzz=. -race -o "
            + _quote(f"build/{sanitize_target_name(spec.name)}_go_fuzz")
        )
    return "\n".join(lines) + "\n"


def _python_build_script(spec: BuildTargetSpec, sanitizer: SanitizerProfile) -> str:
    lines = _shell_header()
    if sanitizer == "cov":
        lines.append("coverage run --source=. " + _quote(spec.harness_path))
        lines.append("coverage json -o build/" + _quote(f"{sanitize_target_name(spec.name)}.cov.json"))
    else:
        lines.append("export ASAN_OPTIONS=detect_leaks=0")
        lines.append("python3 " + _quote(spec.harness_path))
    return "\n".join(lines) + "\n"


def _javascript_build_script(
    spec: BuildTargetSpec, sanitizer: SanitizerProfile
) -> str:
    lines = _shell_header()
    if sanitizer == "cov":
        lines.append("export NODE_V8_COVERAGE=build/v8_cov")
    else:
        lines.append("npx jazzer " + _quote(spec.harness_path))
    return "\n".join(lines) + "\n"


def _build_script_for(
    spec: BuildTargetSpec, sanitizer: SanitizerProfile
) -> str:
    if spec.language in ("c", "cpp"):
        return _c_build_script(spec, sanitizer)
    if spec.language == "rust":
        return _rust_build_script(spec, sanitizer)
    if spec.language == "go":
        return _go_build_script(spec, sanitizer)
    if spec.language == "python":
        return _python_build_script(spec, sanitizer)
    return _javascript_build_script(spec, sanitizer)


def _arena_lane(
    spec: BuildTargetSpec, sanitizer: SanitizerProfile
) -> dict[str, Any]:
    engine = _ENGINE_BY_LANGUAGE[spec.language]
    env: dict[str, str] = {}
    args: list[str] = []
    if spec.language in ("c", "cpp"):
        env["ASAN_OPTIONS"] = "detect_leaks=0:abort_on_error=1"
        env["UBSAN_OPTIONS"] = "halt_on_error=1:abort_on_error=1"
    if spec.language == "python":
        env["ASAN_OPTIONS"] = "detect_leaks=0"
    if spec.language == "javascript":
        args.append(spec.harness_path)
    return {
        "id": f"{sanitize_target_name(spec.name)}-{sanitizer}",
        "engine": engine,
        "binary": f"build/{sanitize_target_name(spec.name)}_{sanitizer}",
        "corpus_dir": spec.corpus_dir,
        "args": args,
        "sanitizer": sanitizer,
        "env": env,
    }


def _arena_manifest(spec: BuildTargetSpec) -> dict[str, Any]:
    lanes = [
        _arena_lane(spec, sanitizer)
        for sanitizer in spec.sanitizers
        if sanitizer in _NON_COV_SANITIZERS
    ]
    return {
        "schema_version": 1,
        "campaign_name": f"{sanitize_target_name(spec.name)}-arena",
        "lanes": lanes,
    }


def _cov_export_script(spec: BuildTargetSpec) -> str:
    if spec.language in ("c", "cpp"):
        lines = _shell_header()
        lines.append("set -a")
        lines.append(f'export LLVM_PROFILE_FILE="build/{sanitize_target_name(spec.name)}-%m.profraw"')
        lines.append("set +a")
        lines.append(f"build/{sanitize_target_name(spec.name)}_cov {spec.corpus_dir}")
        lines.append("llvm-profdata merge -sparse -o build/" + _quote(f"{sanitize_target_name(spec.name)}.profdata"))
        lines.append("llvm-cov export --format=text " + _quote(f"{sanitize_target_name(spec.name)}_cov") + " -instr-profile=build/" + _quote(f"{sanitize_target_name(spec.name)}.profdata"))
        return "\n".join(lines) + "\n"
    if spec.language == "rust":
        lines = _shell_header()
        lines.append("cargo +nightly fuzz coverage " + _quote(sanitize_target_name(spec.name)))
        return "\n".join(lines) + "\n"
    if spec.language == "go":
        lines = _shell_header()
        lines.append("go test -coverprofile=build/" + _quote(f"{sanitize_target_name(spec.name)}.cover") + " ./...")
        return "\n".join(lines) + "\n"
    if spec.language == "python":
        lines = _shell_header()
        lines.append("coverage run --source=. " + _quote(spec.harness_path))
        lines.append("coverage json -o build/" + _quote(f"{sanitize_target_name(spec.name)}.cov.json"))
        return "\n".join(lines) + "\n"
    lines = _shell_header()
    lines.append("export NODE_V8_COVERAGE=build/v8_cov")
    return "\n".join(lines) + "\n"


def synthesize_build_recipes(spec: BuildTargetSpec) -> BuildRecipeBundle:
    target_name = sanitize_target_name(spec.name)
    scripts: dict[str, str] = {}
    for sanitizer in spec.sanitizers:
        if sanitizer == "cov":
            continue
        scripts[f"build_{sanitizer}.sh"] = _build_script_for(spec, sanitizer)

    cov_requested = "cov" in spec.sanitizers
    if cov_requested and spec.language in ("c", "cpp", "rust", "go", "python", "javascript"):
        scripts["build_cov.sh"] = _build_script_for(spec, "cov")

    return BuildRecipeBundle(
        target_name=target_name,
        language=spec.language,
        scripts=scripts,
        arena_manifest=_arena_manifest(spec),
        run_cov_export_script=_cov_export_script(spec),
    )


def write_build_recipes(bundle: BuildRecipeBundle, out_dir: Path) -> list[Path]:
    resolved = out_dir.resolve()
    resolved.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []

    for filename, content in bundle.scripts.items():
        path = resolved / filename
        if not path.is_relative_to(resolved):
            raise ValueError(f"unsafe script path: {filename}")
        path.write_text(content, encoding="utf-8")
        path.chmod(0o755)
        written.append(path)

    cov_path = resolved / "export_cov.sh"
    if not cov_path.is_relative_to(resolved):
        raise ValueError("unsafe export_cov.sh path")
    cov_path.write_text(bundle.run_cov_export_script, encoding="utf-8")
    cov_path.chmod(0o755)
    written.append(cov_path)

    manifest_path = resolved / "arena_manifest.json"
    if not manifest_path.is_relative_to(resolved):
        raise ValueError("unsafe arena_manifest.json path")
    manifest_path.write_text(
        json.dumps(bundle.arena_manifest, indent=2) + "\n", encoding="utf-8"
    )
    written.append(manifest_path)

    doc_path = resolved / "BUILD_RECIPES.md"
    if not doc_path.is_relative_to(resolved):
        raise ValueError("unsafe BUILD_RECIPES.md path")
    doc_path.write_text(bundle.to_markdown(), encoding="utf-8")
    written.append(doc_path)

    return written
