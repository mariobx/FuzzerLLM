"""Power-Pack Bundle Exporter.

Wraps the static scaffold generators (CmpLog, LibAFL, Proto, custom
mutators, and build indexers) into a single call that emits optional
advanced fuzzing artifacts inside ``<bundle_dir>/power_pack/``.
"""

from __future__ import annotations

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

__all__ = ["export_power_pack"]

_POWER_PACK_DIR = "power_pack"


def _write_text(path: Path, content: str) -> str:
    """Write text to path, creating parents, and return the relative path."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return str(path.relative_to(path.parents[0]))


def _extract_grammar(source_code: str) -> Any | None:
    """Best-effort grammar extraction from source code without execution."""
    try:
        from fuzzer_llm.ingestion.grammar_extractor import (
            extract_grammar_from_source,
        )

        return extract_grammar_from_source(source_code)
    except Exception:
        return None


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
) -> dict[str, str]:
    """Write optional advanced fuzzing scaffolds into bundle_dir/power_pack/.

    Returns {artifact_name: relative_path_str}.
    """
    bundle_dir = Path(bundle_dir)
    power_pack_dir = bundle_dir / _POWER_PACK_DIR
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
        power_pack_dir / "manifest.json", manifest.model_dump_json(indent=2)
    )

    if language in {"c", "cpp"}:
        artifacts["afl_cmplog.sh"] = _write_text(
            power_pack_dir / "afl_cmplog.sh",
            render_afl_cmplog_sh(primary_file, slug, language=language),
        )

    if language in {"rust", "c", "cpp"}:
        crate_name = f"{slug}-libafl"
        artifacts["Cargo.libafl.toml"] = _write_text(
            power_pack_dir / "Cargo.libafl.toml",
            render_libafl_cargo_toml(crate_name, slug),
        )

    grammar = _extract_grammar(source_code)
    if grammar is not None:
        try:
            automaton = build_grammar_automaton(grammar)
            artifacts["grammar_automaton.json"] = _write_text(
                power_pack_dir / "grammar_automaton.json",
                __import__("json").dumps(automaton, indent=2, sort_keys=True),
            )
        except Exception:
            pass

    if language == "python":
        tokens: list[str] = []
        try:
            from fuzzer_llm.ingestion.grammar_extractor import (
                extract_grammar_from_source,
            )

            extracted = extract_grammar_from_source(source_code)
            if extracted is not None:
                terminals = getattr(extracted, "terminals", None)
                if terminals:
                    tokens = [str(t) for t in terminals]
        except Exception:
            tokens = []
        if tokens:
            artifacts["mutator.proto"] = _write_text(
                power_pack_dir / "mutator.proto",
                render_proto_schema(
                    __import__(
                        "fuzzer_llm.ir.harness_spec", fromlist=["HarnessSpec"]
                    ).HarnessSpec(target_id=target_id, strategy=slug),
                    grammar,
                ),
            )
            artifacts["mutator.py"] = _write_text(
                power_pack_dir / "mutator.py",
                render_aflpp_python_mutator(tokens),
            )
    elif language == "c":
        tokens = []
        try:
            from fuzzer_llm.ingestion.grammar_extractor import (
                extract_grammar_from_source,
            )

            extracted = extract_grammar_from_source(source_code)
            if extracted is not None:
                terminals = getattr(extracted, "terminals", None)
                if terminals:
                    tokens = [str(t) for t in terminals]
        except Exception:
            tokens = []
        if tokens:
            artifacts["mutator.c"] = _write_text(
                power_pack_dir / "mutator.c",
                render_aflpp_c_mutator(tokens),
            )

    try:
        cmake = render_cmake_fuzz_targets([slug])
        artifacts["CMakeLists.txt"] = _write_text(
            power_pack_dir / "CMakeLists.txt", cmake
        )
    except Exception:
        pass

    try:
        cargo = render_cargo_fuzz_manifest(slug, [slug])
        artifacts["Cargo.toml"] = _write_text(
            power_pack_dir / "Cargo.toml", cargo
        )
    except Exception:
        pass

    try:
        go_mod = render_go_mod(f"example.com/{slug}")
        artifacts["go.mod"] = _write_text(
            power_pack_dir / "go.mod", go_mod
        )
    except Exception:
        pass

    return artifacts
