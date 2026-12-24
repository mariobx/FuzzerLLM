"""End-to-end multi-language static-verified fuzz harness pipeline (M22).

Wires the full M13–M19 stack:
  ingestion (scanner -> tree-sitter CKG -> hard-reject filters -> priority ranker)
    -> per-language offline BM25 KB
    -> DSPy HarnessSpec synthesis (+ 1-shot schema self-correction)
    -> backend static verification (ZERO target execution)
    -> SHA-256 cycle-guarded DSPy repair loop with anti-weakening guard
    -> portable bundle export (harness, build.sh, run.sh, seeds, fuzz.dict, reports)
    -> metadata_index.json + pipeline_runs.csv + SSE events
"""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from fuzzer_llm.backends import get_backend, load_all_backends
from fuzzer_llm.backends.base import EmittedFile, LanguageBackend
from fuzzer_llm.cost_tracker import (
    GLOBAL_COST_TRACKER,
    CostBudgetExceededError,
    PipelineCostTracker,
)
from fuzzer_llm.export.bundle_exporter import export_bundle
from fuzzer_llm.export.directed_runner import export_directed_artifacts
from fuzzer_llm.export.power_pack import export_power_pack
from fuzzer_llm.export.repro_packager import write_bundle_checksums, write_reproduce_guide
from fuzzer_llm.ingestion.blocker_analyzer import analyze_fuzz_blockers
from fuzzer_llm.ingestion.ckg_builder import CodeKnowledgeGraph, SymbolNode, UsageSnippet, build_ckg
from fuzzer_llm.ingestion.constraints import analyze_target_constraints
from fuzzer_llm.ingestion.corpus_deduper import dedupe_and_minimize_seeds
from fuzzer_llm.ingestion.cpp_context import extract_cpp_header_context
from fuzzer_llm.ingestion.dict_miner import merge_dict_tokens, mine_dict_tokens
from fuzzer_llm.ingestion.filters import filter_symbols
from fuzzer_llm.ingestion.ranker import RankedTarget, load_ranking_weights, rank_symbols, write_ranking_outputs
from fuzzer_llm.ingestion.reachability import analyze_reachability
from fuzzer_llm.ingestion.sarif_loader import compute_sarif_boost, load_sarif_findings
from fuzzer_llm.ingestion.scanner import LanguageId, discover_source_files
from fuzzer_llm.ingestion.seed_generator import generate_format_seeds, merge_seeds
from fuzzer_llm.ingestion.sequence_context import build_sequence_index, sequence_hint_for_symbol
from fuzzer_llm.ingestion.sink_scanner import scan_dangerous_sinks, summarize_sinks
from fuzzer_llm.ingestion.target_intel import collect_target_intel
from fuzzer_llm.ir.harness_spec import HarnessSpec, SeedInputSpec
from fuzzer_llm.ir.static_checks import StaticAuditReport
from fuzzer_llm.kb.kb_loader import load_language_kb
from fuzzer_llm.logging_config import RunMetricsCSVLogger
from fuzzer_llm.pipeline_events import GLOBAL_EVENT_BUS
from fuzzer_llm.pipeline_helpers import (
    _default_import_or_header,
    _extract_cpp_class_header_context,
    _format_diagnostics,
    _format_oracle_note,
    _format_usage_snippets,
    _grade_quality_tier,
    _slugify,
    _strip_outer_entrypoint,
    parse_languages,
)
from fuzzer_llm.pipeline_reporting import (
    persist_run_records as _persist_run_records,
)
from fuzzer_llm.pipeline_reporting import (
    update_run_metadata_index,
)
from fuzzer_llm.pipeline_reporting import (
    write_run_summary as _write_run_summary,
)
from fuzzer_llm.prompt_loader import parse_llm_json, render_prompt
from fuzzer_llm.system_config import SYSTEM_CONFIG, StageLLMConfig
from fuzzer_llm.verification.false_crash_guard import check_false_crash_risks
from fuzzer_llm.verification.oracle_auditor import audit_harness_oracles
from fuzzer_llm.verification.oss_fuzz_compliance import validate_oss_fuzz_bundle
from fuzzer_llm.verification.quality_scorer import score_harness_quality
from fuzzer_llm.verification.regression_guard import audit_spec_regression
from fuzzer_llm.verification.static_engine import verify_spec_statically

logger = logging.getLogger("fuzzer_llm.multilang_pipeline")


_LANGUAGE_GUIDANCE: dict[str, str] = {
    "python": (
        "language='python', engine='atheris'. Write `harness_body` as the body of `TestOneInput(data: bytes)` "
        "AFTER `fdp = atheris.FuzzedDataProvider(data)`. Do NOT write `def TestOneInput` or `atheris.Setup`/`Fuzz`. "
        "Use `target_import_or_header` as the Python dotted module path (e.g. 'tomli._parser'). "
        "Catch only narrow expected exceptions (ValueError, TypeError, KeyError, IndexError, etc.), never Exception/BaseException. "
        "Include real postcondition assertions in `harness_body` and `invariants`."
    ),
    "c": (
        "language='c', engine='libfuzzer' (or 'aflpp'). Write `harness_body` as the body INSIDE "
        "`int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) { ... return 0; }`. "
        "Guard `size` before reading `data[]`; copy to a `malloc(size + 1)` null-terminated buffer before passing to C string APIs, and `free()` it. "
        "Do NOT include forbidden calls (system, popen, exec*, fork, dlopen, remove, unlink, mktemp) or absolute/`..` includes. "
        "`target_import_or_header` must be the relative header path (e.g. 'cJSON.h'). Always `return 0;`."
    ),
    "cpp": (
        "language='cpp', engine='libfuzzer' (or 'aflpp'). Write `harness_body` as the body INSIDE "
        "`extern \"C\" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) { ... return 0; }`. "
        "Use `FuzzedDataProvider fdp(data, size);` with ONLY the 16 real LLVM methods (ConsumeBool, ConsumeBytes, ConsumeBytesAsString, "
        "ConsumeBytesWithTerminator, ConsumeData, ConsumeEnum, ConsumeFloatingPoint, ConsumeFloatingPointInRange, ConsumeIntegral, "
        "ConsumeIntegralInRange, ConsumeProbability, ConsumeRandomLengthString, ConsumeRemainingBytes, ConsumeRemainingBytesAsString, "
        "PickValueInArray, remaining_bytes). Never write empty `catch (...) {}`. "
        "`target_import_or_header` must be the relative header path. Always `return 0;`."
    ),
    "kotlin": (
        "language='kotlin', engine='jazzer-jvm'. Write `harness_body` as the body inside `@JvmStatic fun fuzzerTestOneInput(data: FuzzedDataProvider) { ... }`. "
        "Use only bounded `consume*` methods (consumeBytes, consumeInt, consumeLong, consumeBool, etc.); never block. "
        "Catch only narrow expected exceptions, never `Throwable` or `RuntimeException`/`Exception`. "
        "Never use `Runtime.getRuntime().exec`, `ProcessBuilder`, `System.exit`, `!!`, or any process/OS execution. "
        "`target_import_or_header` must be the relative Kotlin module path. `target_callable` is the real target function invoked inside `harness_body`."
    ),
    "swift": (
        "language='swift', engine='libfuzzer'. Write `harness_body` as the body inside "
        "`@_cdecl(\"LLVMFuzzerTestOneInput\") public func LLVMFuzzerTestOneInput(_ data: UnsafePointer<UInt8>, _ size: Int) -> CInt { guard size > 0 else { return 0 } ... return 0 }`. "
        "Always `return 0`; never `try!` or `fatalError`. "
        "Never use `Process`, `exit`, or any OS/process execution. "
        "`target_import_or_header` must be the relative Swift module path. `target_callable` is the real target function invoked inside `harness_body`."
    ),
    "rust": (
        "language='rust', engine='cargo-fuzz' (or 'libafl'). Write `harness_body` as the body INSIDE `fuzz_target!(|data: &[u8]| { ... });`. "
        "Do NOT write `#![no_main]` or `fuzz_target!`. Use `Unstructured::new(data)` or return early on `Err(_)`; avoid `.unwrap()` and `unsafe`. "
        "Never use `std::process::Command`, `remove_file`, `remove_dir_all`, `set_var`, or `catch_unwind` swallowing panics. "
        "`target_import_or_header` must be the crate/module path (e.g. 'semver'). "
        "NEVER use crate:: inside cargo-fuzz targets (they are a separate crate); use <crate_name>::... instead. Always match format placeholders {} / {:?} with arguments or use {var:?}."
    ),
    "go": (
        "language='go', engine='testing-f'. Write `harness_body` as the body INSIDE `f.Fuzz(func(t *testing.T, data []byte) { ... })`. "
        "Do NOT write `func Fuzz...` or `f.Fuzz(`. Guard oversized inputs, handle returned `err != nil` cleanly, never call `os/exec`, "
        "`os.Remove`, `os.Exit`, `t.Skip`, or swallow panics with `recover()`. `target_import_or_header` must be the Go package path."
    ),
    "js": (
        "language='js', engine='jazzer-js'. Write `harness_body` as the body INSIDE `module.exports.fuzz = function (data) { ... };` where `data` is a Node.js `Buffer`. "
        "Guard `data.length`, use `FuzzedDataProvider` from `@jazzer.js/core` if structured data helps, catch only narrow expected errors (e.g. `SyntaxError`). "
        "Never use `child_process`, `eval`, `new Function`, `fs.unlinkSync`, `fs.rmSync`, `process.exit`, or empty `catch {}`. "
        "`target_import_or_header` must be the relative require path. For FuzzedDataProvider bounded integers use consumeIntegralInRange(min, max) — consumeIntegral(maxBytes) takes ONLY 1 argument."
    ),
    "ts": (
        "language='ts', engine='jazzer-js'. Write `harness_body` as the body INSIDE `export function fuzz(data: Buffer): void { ... }`. "
        "Guard `data.length`, use `FuzzedDataProvider` from `@jazzer.js/core` if structured data helps, catch only narrow expected errors (e.g. `SyntaxError`, `RangeError`). "
        "Never use `child_process`, `eval`, `new Function`, `fs.unlinkSync`, `fs.rmSync`, `process.exit`, or empty `catch {}`. "
        "`target_import_or_header` must be the relative import path. For FuzzedDataProvider bounded integers use consumeIntegralInRange(min, max) — consumeIntegral(maxBytes) takes ONLY 1 argument."
    ),
}


class MultilangTargetSummary(BaseModel):
    """Per-target outcome for the multi-language static-only pipeline."""

    target_id: str
    slug: str
    language: str
    engine: str
    status: str
    quality_tier: str = "REJECTED"
    static_status: str = "HARNESS_DEFECT"
    error_count: int = 0
    warning_count: int = 0
    skipped_count: int = 0
    first_pass_clean: bool = False
    repair_attempts: int = 0
    cycles_detected: int = 0
    calls_target: bool = False
    quality_score: float = 0.0
    oracle_mode: str = "auto"
    oracle_strength: str = "none"
    cost_usd: float = 0.0
    elapsed_seconds: float = 0.0
    bundle_dir: str | None = None
    reason: str = ""


def discover_and_rank_targets(
    src_dir: Path,
    *,
    languages: list[LanguageId] | None = None,
    min_score: float = 0.0,
    limit: int | None = None,
    all_targets: bool = False,
    ranking_weights_path: Path | None = None,
) -> tuple[list[RankedTarget], CodeKnowledgeGraph, list[dict[str, Any]]]:
    """Scan repo, build CKG, hard-reject non-targets, and rank deterministically."""
    files = discover_source_files(src_dir, languages=languages)
    ckg = build_ckg(src_dir, files)
    survivors, rejected = filter_symbols(list(ckg.symbols.values()), ckg.call_edges)
    weights = load_ranking_weights(ranking_weights_path)
    effective_limit = None if all_targets else (limit if limit is not None else 10)
    ranked = rank_symbols(
        survivors,
        ckg.usage_snippets,
        weights,
        min_score=min_score,
        limit=effective_limit,
        all_targets=all_targets,
    )
    rejected_dicts = [r.model_dump(mode="json") for r in rejected]
    return ranked, ckg, rejected_dicts


def _extract_usage(lm: Any) -> dict[str, Any]:
    history = getattr(lm, "history", None)
    if not history:
        return {}
    last = history[-1]
    usage = last.get("usage") if isinstance(last, dict) else getattr(last, "usage", None)
    if isinstance(usage, dict):
        return usage
    if hasattr(usage, "model_dump"):
        dumped = usage.model_dump()
        return dumped if isinstance(dumped, dict) else {}
    return {}


def _record_usage(
    cost_tracker: PipelineCostTracker | None,
    lm: Any,
    stage: str,
    *,
    history_len_before: int | None = None,
) -> None:
    if cost_tracker is None:
        return
    history = getattr(lm, "history", None) or []
    if history_len_before is not None and len(history) <= history_len_before:
        return
    usage = _extract_usage(lm)
    last = history[-1] if history else {}
    pt = usage.get("prompt_tokens")
    ct = usage.get("completion_tokens")
    cost_tracker.record_llm_call(
        last,
        model_name=str(getattr(lm, "model", None) or ""),
        stage=stage,
        prompt_tokens=int(pt) if pt is not None else None,
        completion_tokens=int(ct) if ct is not None else None,
    )


def _parse_and_validate_spec(
    raw_text: str,
    symbol: SymbolNode,
    engine: str,
    default_header: str,
) -> tuple[HarnessSpec | None, str | None]:
    try:
        data = parse_llm_json(raw_text)
    except ValueError as exc:
        return None, f"JSON parse error: {exc}"
    if not isinstance(data, dict):
        return None, "Expected a JSON object matching HarnessSpec schema."
    # Normalize deterministic identity fields so minor drift never breaks schema.
    data.setdefault("schema_version", "2.0")
    data["target_id"] = symbol.target_id
    data["language"] = symbol.language
    data["engine"] = engine
    data.setdefault("target_import_or_header", default_header)
    data.setdefault("target_callable", symbol.qualname)
    if not isinstance(data.get("harness_body"), str) or not data["harness_body"].strip():
        return None, "harness_body must be a non-empty string."
    data["harness_body"] = _strip_outer_entrypoint(symbol.language, data["harness_body"])
    try:
        spec = HarnessSpec.model_validate(data)
    except ValueError as exc:
        return None, f"Schema validation error: {exc}"
    return spec, None


def _extract_history_text(lm: Any) -> str:
    """Recover raw completion text or reasoning_content from lm.history[-1]."""
    history = getattr(lm, "history", None)
    if not history:
        return ""
    last = history[-1]
    if not isinstance(last, dict):
        return ""
    resp = last.get("response")
    if resp is not None:
        choices = getattr(resp, "choices", None)
        if choices is None and isinstance(resp, dict):
            choices = resp.get("choices")
        if choices:
            first = choices[0]
            msg = getattr(first, "message", None)
            if msg is None and isinstance(first, dict):
                msg = first.get("message")
            if msg is not None:
                for attr in ("content", "reasoning_content"):
                    val = getattr(msg, attr, None)
                    if val is None and isinstance(msg, dict):
                        val = msg.get(attr)
                    if isinstance(val, str) and val.strip():
                        return val
    outputs = last.get("outputs")
    if isinstance(outputs, list) and outputs:
        first_out = outputs[0]
        if isinstance(first_out, str) and first_out.strip():
            return first_out
    return ""


def _call_lm_raw(lm: Any, predictor: Any, **kwargs: Any) -> str:
    """Invoke a DSPy predictor, recovering raw text if JSONAdapter/ChatAdapter fails."""
    import dspy

    try:
        with dspy.context(lm=lm):
            pred = predictor(**kwargs)
        text = str(getattr(pred, "spec_json", "") or "")
        if text.strip():
            return text
        return _extract_history_text(lm)
    except Exception as exc:
        raw_text = getattr(exc, "lm_response", None)
        if isinstance(raw_text, str) and raw_text.strip():
            logger.debug("Recovered raw LM response from %s", type(exc).__name__)
            return raw_text
        recovered = _extract_history_text(lm)
        if recovered:
            return recovered
        raise


def _direct_json_fallback(
    lm: Any,
    symbol: SymbolNode,
    engine: str,
    instructions_text: str,
    src_block: str,
    *,
    cost_tracker: PipelineCostTracker | None = None,
) -> str:
    """Bypass DSPy JSONAdapter double-wrapping with one compact direct LM call."""
    prompt = (
        f"Return ONLY one valid JSON object matching HarnessSpec v2.0 for {symbol.language}/{engine} "
        f"target `{symbol.qualname}` (no markdown fences, no commentary).\n"
        "The `harness_body` field MUST be a non-empty string calling the target callable.\n\n"
        f"{instructions_text[:3000]}\n\n"
        f"Target:\n{src_block[:3000]}\n"
    )
    hist_before = len(getattr(lm, "history", None) or [])
    raw = lm(prompt)
    _record_usage(cost_tracker, lm, "synthesize", history_len_before=hist_before)
    if isinstance(raw, list) and raw:
        text = str(raw[0] or "")
        if text.strip():
            return text
    if isinstance(raw, str) and raw.strip():
        return raw
    return _extract_history_text(lm)


def _build_schema_hint(backend: LanguageBackend, engine: str, default_header: str, symbol: SymbolNode) -> str:
    allowed_api = ", ".join(sorted(backend.allowed_api_methods)) if backend.allowed_api_methods else "(none)"
    lang_guide = _LANGUAGE_GUIDANCE.get(symbol.language, "")
    return (
        "Emit ONLY a single valid JSON object (no markdown fences, no commentary) matching HarnessSpec v2.0:\n"
        "Required keys:\n"
        f'- "schema_version": "2.0"\n'
        f'- "target_id": "{symbol.target_id}"\n'
        f'- "language": "{symbol.language}"\n'
        f'- "engine": "{engine}"\n'
        f'- "is_fuzzable": true\n'
        '- "strategy": one of "stateless_function","stateful_object","file_io_sandbox","async_coroutine","mock_isolated","custom_mutator"\n'
        f'- "target_import_or_header": "{default_header}" (adjust only if a better public header/module exists)\n'
        f'- "target_callable": "{symbol.qualname}" (callable actually invoked inside harness_body)\n'
        '- "extra_imports": list[str] (only needed headers/imports; NO absolute or .. paths)\n'
        '- "expected_errors": list[str] (narrow error types only; NEVER Exception/BaseException/std::exception/panic/Error)\n'
        '- "helper_code": str (optional helper definitions, no boilerplate entrypoint)\n'
        '- "harness_body": str (ONLY the inner body executed per fuzz input — must consume fuzz input AND call target_callable)\n'
        '- "invariants": list[str] (>=1 concrete postcondition, round-trip, bounds, or determinism property)\n'
        '- "seed_inputs": list[{"name": str, "content_utf8": str|null, "content_hex": str|null}] (>=2 diverse valid/edge seeds)\n'
        '- "dict_tokens": list[str] (short grammar/protocol tokens for fuzz.dict)\n'
        '- "max_len": int (16..1048576, default 4096)\n\n'
        f"Language rules ({symbol.language}): {lang_guide}\n"
        f"Allowed FuzzedDataProvider/API methods: {allowed_api}\n\n"
        + render_prompt("02_harness_synthesis.md", {"language": symbol.language, "engine": engine, "language_guidance": lang_guide, "allowed_api_methods": allowed_api})
    )


def _synthesize_spec(
    symbol: SymbolNode,
    helper_ctx: str,
    usage_snippets: list[UsageSnippet],
    backend: LanguageBackend,
    engine: str,
    default_header: str,
    kb_context: str,
    llm_cfg: StageLLMConfig,
    *,
    cost_tracker: PipelineCostTracker | None = None,
    lm_override: Any = None,
) -> tuple[HarnessSpec | None, str | None, str | None]:
    import dspy

    class MultiLangSynthSig(dspy.Signature):
        """Synthesize a static-verified HarnessSpec v2.0 JSON for a single fuzz target."""

        language_and_engine: str = dspy.InputField(desc="Target language and fuzz engine.")
        target_signature: str = dspy.InputField(desc="Exact callable signature and location.")
        source_and_helpers: str = dspy.InputField(desc="Target implementation and helper context.")
        usage_examples: str = dspy.InputField(desc="Real caller and test usage snippets.")
        kb_rules: str = dspy.InputField(desc="Offline language fuzzer KB rules.")
        stage_instructions: str = dspy.InputField(desc="Exact HarnessSpec JSON schema and rules.")
        spec_json: str = dspy.OutputField(desc="ONLY a single valid JSON object matching HarnessSpec v2.0.")

    class SchemaFixSig(dspy.Signature):
        """Fix an invalid HarnessSpec JSON output using the exact validation error."""

        broken_output: str = dspy.InputField(desc="Previous invalid output.")
        validation_error: str = dspy.InputField(desc="Exact JSON/schema error.")
        stage_instructions: str = dspy.InputField(desc="Exact HarnessSpec JSON schema and rules.")
        spec_json: str = dspy.OutputField(desc="ONLY the corrected HarnessSpec v2.0 JSON object.")

    instructions_text = _build_schema_hint(backend, engine, default_header, symbol)
    src_block = (
        f"File: {symbol.file_path} (lines {symbol.start_line}-{symbol.end_line}, exported={symbol.is_exported})\n"
        f"Imports:\n" + "\n".join(symbol.imports[:15]) + "\n\n"
        f"Target Source:\n{symbol.source_code[:2500]}\n\n"
        f"Helper Context:\n{helper_ctx[:1500]}"
    )
    usage_text = _format_usage_snippets(usage_snippets, max_chars=900)
    lm = lm_override if lm_override is not None else SYSTEM_CONFIG.build_dspy_lm(llm_cfg)
    predictor = dspy.Predict(MultiLangSynthSig)

    hist_before = len(getattr(lm, "history", None) or [])
    raw_out = ""
    call_err: str | None = None
    try:
        raw_out = _call_lm_raw(
            lm,
            predictor,
            language_and_engine=f"{symbol.language} / {engine}",
            target_signature=f"{symbol.qualname}: {symbol.signature}",
            source_and_helpers=src_block,
            usage_examples=usage_text,
            kb_rules=kb_context[:1800],
            stage_instructions=instructions_text,
        )
    except CostBudgetExceededError:
        raise
    except Exception as exc:  # noqa: BLE001
        call_err = str(exc)
    else:
        _record_usage(cost_tracker, lm, "synthesize", history_len_before=hist_before)

    if call_err is not None or not raw_out.strip():
        # Bypass DSPy JSONAdapter directly on empty/null/adapter failures.
        try:
            raw_out = _direct_json_fallback(
                lm,
                symbol,
                engine,
                instructions_text,
                src_block,
                cost_tracker=cost_tracker,
            )
            call_err = None
        except CostBudgetExceededError:
            raise
        except Exception as fb_exc:  # noqa: BLE001
            return None, call_err or str(fb_exc), f"LM call failed: {call_err or fb_exc}"

    spec, err = _parse_and_validate_spec(raw_out, symbol, engine, default_header)
    if spec is not None:
        return spec, None, None

    fixer = dspy.Predict(SchemaFixSig)
    hist_before = len(getattr(lm, "history", None) or [])
    try:
        fix_out = _call_lm_raw(
            lm,
            fixer,
            broken_output=raw_out[:4000],
            validation_error=err or "invalid JSON",
            stage_instructions=render_prompt("03_schema_self_correction.md", {"validation_error": err or "invalid JSON"}) + "\n\n" + instructions_text,
        )
    except Exception as exc:  # noqa: BLE001
        return None, err, f"Schema correction LM call failed: {exc}"
    else:
        _record_usage(cost_tracker, lm, "synthesize", history_len_before=hist_before)

    fixed_spec, fix_err = _parse_and_validate_spec(fix_out, symbol, engine, default_header)
    if fixed_spec is not None:
        return fixed_spec, err, None

    # One compact direct-JSON fallback bypassing DSPy JSONAdapter double-wrapping.
    # Especially helps local models and flaky :tee endpoints on empty/truncated outputs.
    try:
        direct_out = _direct_json_fallback(
            lm,
            symbol,
            engine,
            instructions_text,
            src_block,
            cost_tracker=cost_tracker,
        )
    except CostBudgetExceededError:
        raise
    except Exception as exc:  # noqa: BLE001
        return None, err, f"Synthesis failed after schema correction: {fix_err} (direct fallback: {exc})"
    direct_spec, direct_err = _parse_and_validate_spec(direct_out, symbol, engine, default_header)
    if direct_spec is not None:
        return direct_spec, err, None
    return None, err, f"Synthesis failed after schema correction: {fix_err}; direct fallback: {direct_err}"


def _repair_spec(
    current_spec: HarnessSpec,
    report: StaticAuditReport,
    symbol: SymbolNode,
    usage_snippets: list[UsageSnippet],
    backend: LanguageBackend,
    engine: str,
    default_header: str,
    kb_context: str,
    llm_cfg: StageLLMConfig,
    *,
    cycle_detected: bool,
    extra_context: str = "",
    cost_tracker: PipelineCostTracker | None = None,
    lm_override: Any = None,
) -> tuple[HarnessSpec | None, str | None]:
    import dspy

    class MultiLangRepairSig(dspy.Signature):
        """Repair static defects in a HarnessSpec v2.0 JSON without weakening checks."""

        current_spec_json: str = dspy.InputField(desc="Current HarnessSpec JSON with static defects.")
        static_diagnostics: str = dspy.InputField(desc="Exact static check diagnostics to fix.")
        target_signature: str = dspy.InputField(desc="Target callable signature.")
        usage_examples: str = dspy.InputField(desc="Real caller/test usage snippets.")
        kb_rules: str = dspy.InputField(desc="Offline language fuzzer KB rules.")
        stage_instructions: str = dspy.InputField(desc="Exact schema + repair rules.")
        spec_json: str = dspy.OutputField(desc="ONLY the repaired HarnessSpec v2.0 JSON object.")

    effective_cfg = llm_cfg.model_copy(
        update={"temperature": max(llm_cfg.temperature, 0.5) if cycle_detected else llm_cfg.temperature}
    )
    cycle_note = (
        "\nIMPORTANT: Oscillation cycle detected! Previous repair repeated a prior spec hash. Try a structurally different valid approach.\n"
        if cycle_detected
        else ""
    )
    instructions_text = (
        _build_schema_hint(backend, engine, default_header, symbol)
        + render_prompt("04_harness_repair.md", {"language": symbol.language, "engine": engine}) + "\n\n"
        + "Repair rules: Fix EVERY error listed in static_diagnostics while keeping the target callable call, "
        "API calls, and narrow expected_errors intact. Never suppress errors with broad catches.\n"
        + (f"\nTarget constraints & oracle:\n{extra_context}\n" if extra_context else "")
        + cycle_note
    )
    lm = lm_override if lm_override is not None else SYSTEM_CONFIG.build_dspy_lm(effective_cfg)
    predictor = dspy.Predict(MultiLangRepairSig)
    hist_before = len(getattr(lm, "history", None) or [])
    try:
        raw_out = _call_lm_raw(
            lm,
            predictor,
            current_spec_json=current_spec.model_dump_json(indent=2),
            static_diagnostics=_format_diagnostics(report),
            target_signature=f"{symbol.qualname}: {symbol.signature}",
            usage_examples=_format_usage_snippets(usage_snippets, max_chars=900),
            kb_rules=kb_context[:1600],
            stage_instructions=instructions_text,
        )
    except Exception as exc:  # noqa: BLE001
        return None, f"Repair LM call failed: {exc}"
    else:
        _record_usage(cost_tracker, lm, "repair", history_len_before=hist_before)

    repaired, err = _parse_and_validate_spec(raw_out, symbol, engine, default_header)
    return repaired, err


def run_multilang_target(
    ranked: RankedTarget,
    symbol: SymbolNode,
    helper_ctx: str,
    usage_snippets: list[UsageSnippet],
    src_dir: Path,
    run_root_dir: Path,
    stage_configs: dict[str, StageLLMConfig],
    *,
    engine_override: str | None = None,
    oracle_mode: str = "auto",
    ckg: CodeKnowledgeGraph | None = None,
    max_repairs: int = 3,
    resume_checkpoints: bool = False,
    cost_tracker: PipelineCostTracker | None = None,
    csv_logger: RunMetricsCSVLogger | None = None,
    lm_overrides: dict[str, Any] | None = None,
) -> MultilangTargetSummary:
    """Run one discovered multi-language target end-to-end with zero execution."""
    load_all_backends()
    backend = get_backend(symbol.language)
    if engine_override and engine_override not in backend.supported_engines:
        logger.warning(
            "Requested --engine %r is not supported by %s backend (supported: %s); falling back to %r.",
            engine_override,
            symbol.language,
            ", ".join(backend.supported_engines),
            backend.default_engine,
        )
    engine = engine_override if (engine_override and engine_override in backend.supported_engines) else backend.default_engine
    slug = _slugify(symbol.target_id)
    bundle_dir = run_root_dir / slug
    t0 = time.monotonic()
    overrides = lm_overrides or {}
    tracker = cost_tracker or GLOBAL_COST_TRACKER

    if resume_checkpoints and (bundle_dir / "reports" / "static_checks.json").is_file():
        saved = json.loads((bundle_dir / "reports" / "static_checks.json").read_text(encoding="utf-8"))
        q_path = bundle_dir / "reports" / "quality_score.json"
        saved_q: dict[str, Any] = {}
        if q_path.is_file():
            try:
                loaded_q = json.loads(q_path.read_text(encoding="utf-8"))
                if isinstance(loaded_q, dict):
                    saved_q = loaded_q
            except (json.JSONDecodeError, OSError):
                saved_q = {}
        hist_path = bundle_dir / "reports" / "repair_history.json"
        saved_repairs = 0
        if hist_path.is_file():
            try:
                loaded_h = json.loads(hist_path.read_text(encoding="utf-8"))
                if isinstance(loaded_h, list):
                    saved_repairs = len([r for r in loaded_h if isinstance(r, dict) and r.get("attempt", 0) > 0])
            except (json.JSONDecodeError, OSError):
                saved_repairs = 0
        error_count = int(saved.get("error_count", 0))
        warning_count = int(saved.get("warning_count", 0))
        calls_target = bool(saved.get("calls_target", False))
        saved_tier = saved_q.get("tier")
        if not isinstance(saved_tier, str) or not saved_tier:
            if error_count > 0:
                saved_tier = "REJECTED"
            elif not calls_target:
                saved_tier = "BRONZE"
            elif warning_count == 0:
                saved_tier = "GOLD"
            else:
                saved_tier = "SILVER"
        oracle_audit = saved_q.get("oracle_audit") if isinstance(saved_q.get("oracle_audit"), dict) else {}
        return MultilangTargetSummary(
            target_id=symbol.target_id,
            slug=slug,
            language=symbol.language,
            engine=engine,
            status="completed",
            quality_tier=saved_tier,
            static_status=str(saved.get("overall_status", "HARNESS_DEFECT")),
            error_count=error_count,
            warning_count=warning_count,
            skipped_count=int(saved.get("skipped_count", 0)),
            repair_attempts=saved_repairs,
            calls_target=calls_target,
            quality_score=float(saved_q.get("total", saved_q.get("score", 0.0)) or 0.0),
            oracle_strength=str(oracle_audit.get("oracle_strength", "none")),
            oracle_mode=oracle_mode,
            bundle_dir=str(bundle_dir),
            reason="resumed",
        )

    tracker.reset_target(symbol.target_id)

    kb = load_language_kb(backend.kb_subdir)
    kb_hits = kb.search(f"{symbol.language} {engine} {symbol.name} {symbol.signature}", top_k=2)
    kb_context = kb.format_context(kb_hits, max_chars=1800)
    default_header = _default_import_or_header(symbol, src_dir)
    cpp_header_ctx = _extract_cpp_class_header_context(symbol, src_dir, default_header)
    if cpp_header_ctx:
        helper_ctx = f"{helper_ctx}\n\n{cpp_header_ctx}".strip()
    if symbol.language in ("c", "cpp"):
        extracted_ctx = extract_cpp_header_context(symbol, src_dir).format_context()
        if extracted_ctx:
            helper_ctx = f"{helper_ctx}\n\n{extracted_ctx}".strip()
    constraints = analyze_target_constraints(symbol, ckg, src_dir)
    constraint_block = constraints.format_prompt_block()
    oracle_note = _format_oracle_note(oracle_mode, constraints.roundtrip_pair)
    blocker_report = analyze_fuzz_blockers(symbol)
    blocker_block = blocker_report.format_prompt_block()
    target_intel = collect_target_intel(
        symbol.source_code or "",
        language=symbol.language,
        target_id=symbol.target_id,
    )
    seq_hint = sequence_hint_for_symbol(
        symbol,
        build_sequence_index(list(ckg.symbols.values())) if ckg is not None else {},
    )
    extra_ctx_parts = [
        p
        for p in (constraint_block, oracle_note, blocker_block, target_intel.prompt_block, seq_hint)
        if p
    ]
    extra_block = "\n".join(extra_ctx_parts)
    if extra_block:
        helper_ctx = f"{helper_ctx}\n\n{extra_block}".strip()

    GLOBAL_EVENT_BUS.emit("target_started", payload={"target_id": symbol.target_id, "language": symbol.language})
    try:
        spec, schema_fix_err, synth_fatal = _synthesize_spec(
            symbol,
            helper_ctx,
            usage_snippets,
            backend,
            engine,
            default_header,
            kb_context,
            stage_configs["synthesize"],
            cost_tracker=tracker,
            lm_override=overrides.get("synthesize"),
        )
    except CostBudgetExceededError as exc:
        elapsed = round(time.monotonic() - t0, 2)
        cost_summary = tracker.get_target_summary() if hasattr(tracker, "get_target_summary") else {}
        summary = MultilangTargetSummary(
            target_id=symbol.target_id,
            slug=slug,
            language=symbol.language,
            engine=engine,
            status="failed",
            quality_tier="REJECTED",
            static_status="COST_BUDGET_EXCEEDED",
            cost_usd=float(cost_summary.get("cost_usd", 0.0) or 0.0),
            elapsed_seconds=elapsed,
            reason=str(exc),
        )
        _persist_run_records(run_root_dir, csv_logger, ranked, summary, [str(exc)])
        GLOBAL_EVENT_BUS.emit("target_completed", payload=summary.model_dump(mode="json"))
        raise

    repair_history: list[dict[str, Any]] = []
    if schema_fix_err:
        repair_history.append({"attempt": 0, "stage": "schema_self_correction", "error": schema_fix_err})

    if spec is None:
        elapsed = round(time.monotonic() - t0, 2)
        summary = MultilangTargetSummary(
            target_id=symbol.target_id,
            slug=slug,
            language=symbol.language,
            engine=engine,
            status="failed",
            quality_tier="REJECTED",
            static_status="SYNTHESIS_FAILED",
            elapsed_seconds=elapsed,
            reason=synth_fatal or "synthesis failed",
        )
        _persist_run_records(run_root_dir, csv_logger, ranked, summary, ["synthesis failed"])
        return summary

    emitted_files: list[EmittedFile]
    report: StaticAuditReport
    emitted_files, report = verify_spec_statically(backend, spec, symbol, usage_snippets, src_dir)
    first_pass_clean = report.error_count == 0 and report.calls_target

    seen_hashes: set[str] = {spec.canonical_hash()}
    cycles_detected = 0
    best_spec = spec
    best_emitted = emitted_files
    best_report = report

    for attempt in range(1, max_repairs + 1):
        if best_report.error_count == 0 and best_report.calls_target:
            break
        cycle_flag = False
        try:
            repaired_spec, parse_err = _repair_spec(
                best_spec,
                best_report,
                symbol,
                usage_snippets,
                backend,
                engine,
                default_header,
                kb_context,
                stage_configs["repair"],
                cycle_detected=cycles_detected > 0,
                extra_context=extra_block,
                cost_tracker=tracker,
                lm_override=overrides.get("repair"),
            )
        except CostBudgetExceededError as exc:
            elapsed = round(time.monotonic() - t0, 2)
            cost_summary = tracker.get_target_summary() if hasattr(tracker, "get_target_summary") else {}
            summary = MultilangTargetSummary(
                target_id=symbol.target_id,
                slug=slug,
                language=symbol.language,
                engine=engine,
                status="failed",
                quality_tier="REJECTED",
                static_status="COST_BUDGET_EXCEEDED",
                error_count=best_report.error_count,
                warning_count=best_report.warning_count,
                skipped_count=best_report.skipped_count,
                repair_attempts=len([r for r in repair_history if r.get("attempt", 0) > 0]),
                cycles_detected=cycles_detected,
                calls_target=best_report.calls_target,
                cost_usd=float(cost_summary.get("cost_usd", 0.0) or 0.0),
                elapsed_seconds=elapsed,
                reason=str(exc),
            )
            _persist_run_records(run_root_dir, csv_logger, ranked, summary, [str(exc)])
            GLOBAL_EVENT_BUS.emit("target_completed", payload=summary.model_dump(mode="json"))
            raise
        if repaired_spec is None:
            repair_history.append({"attempt": attempt, "status": "parse_failed", "error": parse_err})
            continue
        h = repaired_spec.canonical_hash()
        if h in seen_hashes:
            cycles_detected += 1
            cycle_flag = True
        seen_hashes.add(h)
        cand_emitted, cand_report = verify_spec_statically(backend, repaired_spec, symbol, usage_snippets, src_dir)
        reg = audit_spec_regression(best_spec, repaired_spec, best_report, cand_report)
        accepted = reg.passed and (
            cand_report.error_count < best_report.error_count
            or (
                cand_report.error_count == best_report.error_count
                and cand_report.warning_count <= best_report.warning_count
                and cand_report.calls_target
            )
        )
        repair_history.append(
            {
                "attempt": attempt,
                "status": "accepted" if accepted else "rejected",
                "cycle_detected": cycle_flag,
                "regression_violations": reg.violations,
                "errors_before": best_report.error_count,
                "errors_after": cand_report.error_count,
                "warnings_after": cand_report.warning_count,
                "diagnostic": _format_diagnostics(cand_report),
            }
        )
        if accepted:
            best_spec = repaired_spec
            best_emitted = cand_emitted
            best_report = cand_report

    mined_tokens = mine_dict_tokens(symbol, helper_ctx)
    best_spec = best_spec.model_copy(
        update={
            "dict_tokens": merge_dict_tokens(
                merge_dict_tokens(best_spec.dict_tokens, mined_tokens),
                target_intel.dict_tokens,
            )
        }
    )
    gen_seeds = generate_format_seeds(symbol, constraints)
    merged_seeds = [SeedInputSpec.model_validate(s) if isinstance(s, dict) else s for s in merge_seeds(best_spec.seed_inputs, gen_seeds)]
    merged_seeds = [SeedInputSpec.model_validate(s) for s in dedupe_and_minimize_seeds([s.model_dump(mode="json") for s in merged_seeds])]
    best_spec = best_spec.model_copy(update={"seed_inputs": merged_seeds})
    code_text = "\n".join(
        ef.content
        for ef in best_emitted
        if not ef.executable and not ef.rel_path.endswith((".toml", ".json", ".yaml", ".md"))
    )
    qscore = score_harness_quality(best_spec, code_text, best_report, constraints)
    oracle_audit = audit_harness_oracles(symbol.language, code_text, roundtrip_pair=constraints.roundtrip_pair, target_callable=symbol.qualname)
    sink_summary = summarize_sinks(scan_dangerous_sinks(symbol.language, symbol.source_code or ""))
    reach = analyze_reachability(symbol, ckg)
    fc_risks = check_false_crash_risks(symbol.language, code_text)
    tier, tier_reasons = _grade_quality_tier(best_spec, best_report)
    cost_summary = tracker.get_target_summary() if hasattr(tracker, "get_target_summary") else {}
    export_bundle(
        bundle_dir,
        best_spec,
        best_emitted,
        best_report,
        symbol_payload=symbol.model_dump(mode="json"),
        usage_snippets_payload=[s.model_dump(mode="json") for s in usage_snippets],
        triage_payload={"strategy": best_spec.strategy, "priority_score": ranked.priority_score},
        repair_history=repair_history,
        cost_summary=cost_summary,
        quality_score={**qscore.model_dump(mode="json"), "oracle_audit": oracle_audit.model_dump(mode="json"), "sink_summary": sink_summary, "reachability": reach.model_dump(mode="json"), "false_crash_risks": [r.model_dump(mode="json") for r in fc_risks], "blockers": blocker_report.model_dump(mode="json")},
        oracle_mode=oracle_mode,
        constraints_block=constraint_block,
    )
    write_reproduce_guide(bundle_dir, symbol.target_id, symbol.language, engine)
    export_power_pack(
        bundle_dir,
        target_id=symbol.target_id,
        slug=slug,
        language=symbol.language,
        engine=engine,
        primary_file=best_emitted[0].rel_path if best_emitted else "harness",
        source_code=symbol.source_code or "",
        oracle_mode=oracle_mode,
        spec=best_spec,
    )
    oss_fuzz_rep = validate_oss_fuzz_bundle(bundle_dir, symbol.language)
    (bundle_dir / "reports" / "oss_fuzz_compliance.json").write_text(
        json.dumps(oss_fuzz_rep.model_dump(mode="json"), indent=2) + "\n", encoding="utf-8"
    )
    write_bundle_checksums(bundle_dir)
    elapsed = round(time.monotonic() - t0, 2)
    summary = MultilangTargetSummary(
        target_id=symbol.target_id,
        slug=slug,
        language=symbol.language,
        engine=engine,
        status="completed",
        quality_tier=tier,
        static_status=best_report.overall_status,
        error_count=best_report.error_count,
        warning_count=best_report.warning_count,
        skipped_count=best_report.skipped_count,
        first_pass_clean=first_pass_clean,
        repair_attempts=len([r for r in repair_history if r.get("attempt", 0) > 0]),
        cycles_detected=cycles_detected,
        calls_target=best_report.calls_target,
        quality_score=qscore.total,
        oracle_strength=oracle_audit.oracle_strength,
        oracle_mode=oracle_mode,
        cost_usd=float(cost_summary.get("cost_usd", 0.0) or 0.0),
        elapsed_seconds=elapsed,
        bundle_dir=str(bundle_dir),
        reason="; ".join(tier_reasons),
    )
    _persist_run_records(run_root_dir, csv_logger, ranked, summary, tier_reasons)
    GLOBAL_EVENT_BUS.emit("target_completed", payload=summary.model_dump(mode="json"))
    return summary


def run_multilang_batch(
    src_dir: Path,
    run_root_dir: Path,
    stage_configs: dict[str, StageLLMConfig],
    *,
    languages: list[str] | None = None,
    engine_override: str | None = None,
    oracle_mode: str = "auto",
    min_score: float = 0.0,
    sarif_path: Path | None = None,
    limit: int | None = None,
    all_targets: bool = False,
    ranking_weights_path: Path | None = None,
    max_repairs: int = 3,
    resume_checkpoints: bool = False,
    completed_ids: set[str] | None = None,
    csv_logger: RunMetricsCSVLogger | None = None,
    lm_overrides: dict[str, Any] | None = None,
) -> list[MultilangTargetSummary]:
    """Run multi-language discovery, ranking, synthesis, static verification, and bundle export."""
    parsed_langs = parse_languages(languages)
    ranked, ckg, rejected = discover_and_rank_targets(
        src_dir,
        languages=parsed_langs,
        min_score=min_score,
        limit=limit,
        all_targets=all_targets,
        ranking_weights_path=ranking_weights_path,
    )
    weights = load_ranking_weights(ranking_weights_path)
    if sarif_path is not None:
        sarif_findings = load_sarif_findings(sarif_path)
        boosted_ranked: list[RankedTarget] = []
        for target in ranked:
            if target.target_id in ckg.symbols:
                boost, _matched = compute_sarif_boost(ckg.symbols[target.target_id], sarif_findings)
                if boost > 0.0:
                    breakdown = dict(target.score_breakdown)
                    breakdown["sarif_boost"] = boost
                    target = target.model_copy(
                        update={
                            "priority_score": round(target.priority_score + boost, 4),
                            "score_breakdown": breakdown,
                        }
                    )
            boosted_ranked.append(target)
        ranked = sorted(boosted_ranked, key=lambda t: t.priority_score, reverse=True)
    write_ranking_outputs(run_root_dir, ranked, rejected, weights, str(src_dir))
    if ranked:
        export_directed_artifacts(
            list(ckg.symbols.values()),
            {t.target_id for t in ranked},
            run_root_dir / "directed",
        )
    for rej in rejected:
        update_run_metadata_index(run_root_dir, filtered_entry=rej)

    summaries: list[MultilangTargetSummary] = []
    skip_ids = completed_ids or set()
    for target in ranked:
        if target.target_id in skip_ids:
            continue
        sym = ckg.symbols.get(target.target_id)
        if sym is None:
            continue
        snips = ckg.usage_snippets.get(target.target_id, [])
        helper_ctx = ckg.helper_context.get(target.target_id, "")
        summary = run_multilang_target(
            target,
            sym,
            helper_ctx,
            snips,
            src_dir,
            run_root_dir,
            stage_configs,
            engine_override=engine_override,
            oracle_mode=oracle_mode,
            ckg=ckg,
            max_repairs=max_repairs,
            resume_checkpoints=resume_checkpoints,
            csv_logger=csv_logger,
            lm_overrides=lm_overrides,
        )
        summaries.append(summary)
    _write_run_summary(run_root_dir, summaries, oracle_mode=oracle_mode)
    return summaries
