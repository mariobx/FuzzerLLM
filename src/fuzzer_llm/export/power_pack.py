"""Power-pack bundle exporter wrapping static scaffold generators."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fuzzer_llm.export.build_indexer import (
    render_cargo_fuzz_manifest,
    render_cmake_fuzz_targets,
    render_go_mod,
)
from fuzzer_llm.export.custom_mutator import (
    render_aflpp_c_mutator,
    render_aflpp_python_mutator,
)
from fuzzer_llm.export.grammar_automaton import build_grammar_automaton
from fuzzer_llm.export.libafl_scaffold import (
    render_afl_cmplog_sh,
    render_harness_manifest,
    render_libafl_cargo_toml,
)
from fuzzer_llm.export.proto_mutator import render_proto_schema
from fuzzer_llm.ingestion.grammar_extractor import extract_grammar_from_source

__all__ = ["export_power_pack"]

_POWER_PACK_DIR = "power_pack"


def _write_text(bundle_dir: Path, rel_name: str, content: str) -> str:
    path = bundle_dir / _POWER_PACK_DIR / rel_name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return f"{_POWER_PACK_DIR}/{rel_name}"


def export_power_pack(
    bundle_dir: Path,
    *,
    target_id: str,
    slug: str,
    language: str,
    engine: str,
    primary_file: str,
    source_code: str = "",
    oracle_mode: str = "auto",
    spec: Any = None,
) -> dict[str, str]:
    """Write optional advanced fuzzing scaffolds into ``bundle_dir/power_pack/``.

    Returns ``{artifact_name: relative_path_str}``.
    """
    bundle_dir = Path(bundle_dir)
    artifacts: dict[str, str] = {}

    manifest = render_harness_manifest(
        target_id,
        language,
        engine,
        primary_file,
        extra_files=[],
        oracle_mode=oracle_mode,
    )
    artifacts["manifest.json"] = _write_text(
        bundle_dir,
        "manifest.json",
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
    )

    if language in {"c", "cpp"}:
        artifacts["afl_cmplog.sh"] = _write_text(
            bundle_dir,
            "afl_cmplog.sh",
            render_afl_cmplog_sh(primary_file, slug, language=language),
        )
        artifacts["CMakeLists.txt"] = _write_text(
            bundle_dir,
            "CMakeLists.txt",
            render_cmake_fuzz_targets([slug]),
        )

    if language in {"rust", "c", "cpp"}:
        artifacts["Cargo.libafl.toml"] = _write_text(
            bundle_dir,
            "Cargo.libafl.toml",
            render_libafl_cargo_toml(f"{slug}-libafl", slug),
        )

    if language == "rust":
        artifacts["Cargo.toml"] = _write_text(
            bundle_dir,
            "Cargo.toml",
            render_cargo_fuzz_manifest(slug, [slug]),
        )
    elif language == "go":
        artifacts["go.mod"] = _write_text(
            bundle_dir,
            "go.mod",
            render_go_mod(f"example.com/{slug}"),
        )

    if source_code.strip():
        grammar = extract_grammar_from_source(
            source_code,
            language=language,
            target_id=target_id,
        )
        if grammar.rules:
            automaton = build_grammar_automaton(grammar)
            artifacts["grammar_automaton.json"] = _write_text(
                bundle_dir,
                "grammar_automaton.json",
                json.dumps(automaton, indent=2, sort_keys=True) + "\n",
            )
        tokens = [str(t) for t in grammar.terminals]
        if tokens and spec is not None:
            artifacts["mutator.proto"] = _write_text(
                bundle_dir,
                "mutator.proto",
                render_proto_schema(spec, grammar),
            )
        if tokens and language == "python":
            artifacts["mutator.py"] = _write_text(
                bundle_dir,
                "mutator.py",
                render_aflpp_python_mutator(tokens),
            )
        elif tokens and language in {"c", "cpp"}:
            artifacts["mutator.c"] = _write_text(
                bundle_dir,
                "mutator.c",
                render_aflpp_c_mutator(tokens),
            )

    return artifacts
