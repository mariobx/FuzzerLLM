"""`fuzz` command: full DSPy-powered fuzzing-harness generation pipeline."""

from __future__ import annotations

import logging
import secrets
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any

import typer

from fuzzer_llm.cli.resume import (
    get_completed_target_ids,
    load_run_manifest,
    resolve_resume_target,
    save_last_run_tokens,
    save_run_manifest,
)
from fuzzer_llm.cost_tracker import GLOBAL_COST_TRACKER, CostBudgetExceededError
from fuzzer_llm.export.ci_templates import write_ci_pack
from fuzzer_llm.export.html_report import write_html_report
from fuzzer_llm.export.sarif_exporter import collect_audit_sarif_items, write_sarif_report
from fuzzer_llm.logging_config import RunMetricsCSVLogger, configure_pipeline_logging
from fuzzer_llm.main_pipeline_orchestrator import run_target_pipeline
from fuzzer_llm.main_pipeline_orchestrator import run_target_pipeline as _DEFAULT_LEGACY_ORCHESTRATOR
from fuzzer_llm.multilang_pipeline import run_multilang_batch
from fuzzer_llm.system_config import SYSTEM_CONFIG, StageLLMConfig
from fuzzer_llm.target_ingestion.target_discovery import discover_targets, resolve_source_repo
from fuzzer_llm.verification_engine.trajectory_exporter import update_run_metadata_index

logger = logging.getLogger("fuzzer_llm.cli.fuzz")

STAGES = ("router", "synthesize", "repair")

# Placeholder config used only when heuristic triage replaces the LLM router.
_HEURISTIC_ROUTER_PLACEHOLDER = StageLLMConfig(
    stage="router",
    model="local/heuristic",
    asked_model="local",
    is_local=True,
)


def _resolve_stage_configs(
    *,
    model: str | None,
    router_model: str | None,
    synth_model: str | None,
    repair_model: str | None,
    max_tokens: int | None,
    timeout: int | None,
    api_base: str | None,
    api_key: str | None,
    heuristic_triage: bool,
    allow_missing_router: bool = False,
    disable_thinking: bool,
    reasoning_effort: str | None,
) -> dict[str, StageLLMConfig]:
    """Resolve per-stage LLM configs; raise typer.Exit(2) on a missing model."""
    overrides = {"router": router_model, "synthesize": synth_model, "repair": repair_model}
    configs: dict[str, StageLLMConfig] = {}
    for stage in STAGES:
        stage_model = overrides[stage] or model
        if (
            stage_model is None
            and stage == "router"
            and (heuristic_triage or (allow_missing_router and not (SYSTEM_CONFIG.fuzzer_llm_model or SYSTEM_CONFIG.atheris_llm_model)))
        ):
            configs[stage] = _HEURISTIC_ROUTER_PLACEHOLDER
            continue
        try:
            configs[stage] = SYSTEM_CONFIG.resolve_stage_llm_config(
                stage,
                model=stage_model,
                api_base=api_base,
                api_key=api_key,
                max_tokens=max_tokens,
                timeout=timeout,
                disable_thinking=disable_thinking,
                reasoning_effort=reasoning_effort,
            )
        except ValueError as exc:
            typer.echo(f"fuzz: {exc}", err=True)
            raise typer.Exit(code=2) from exc
    return configs


def _record_stage_1a_filtered(
    run_root_dir: Path, csv_logger: RunMetricsCSVLogger, filtered_records: list[dict[str, Any]]
) -> None:
    """Persist Stage 1a filtered records into the index and CSV (no target dirs)."""
    for record in filtered_records:
        update_run_metadata_index(run_root_dir, filtered_entry=record)
        csv_logger.upsert_row(
            {
                "target_id": str(record.get("target_id", "")),
                "slug": str(record.get("slug", "")),
                "status": "filtered",
                "reason": str(record.get("reason", "")),
            }
        )


def fuzz_command(
    src_dir: Path | None = typer.Option(None, "--src-dir", "-s", help="Local source directory."),  # noqa: B008
    url: str | None = typer.Option(None, "--url", "-u", help="Git URL to clone and fuzz."),
    output_dir: Path = typer.Option(Path("output"), "--output-dir", "-o", help="Runs output root."),  # noqa: B008
    resume: str | None = typer.Option(
        None,
        "--resume",
        "-r",
        help="Resume a prior run: pass 'last', 'N', or a run directory.",
    ),
    lang: list[str] | None = typer.Option(  # noqa: B008
        None,
        "--lang",
        help="Languages to include (repeatable or comma-separated: python,c,cpp,rust,go,js,ts).",
    ),
    engine: str | None = typer.Option(
        None,
        "--engine",
        help="Optional engine override (libfuzzer, aflpp, cargo-fuzz, libafl, testing-f, jazzer-js, atheris).",
    ),
    all_targets: bool = typer.Option(
        False,
        "--all-targets",
        help="Generate harnesses for all targets surviving hard-rejection and --min-score.",
    ),
    min_score: float = typer.Option(
        0.0,
        "--min-score",
        min=0.0,
        max=100.0,
        help="Minimum priority_score threshold (0.0..100.0).",
    ),
    ranking_weights: Path | None = typer.Option(  # noqa: B008
        None,
        "--ranking-weights",
        help="Optional YAML/JSON file overriding RankingWeights.",
    ),
    model: str | None = typer.Option(None, "--model", "-m", help="Global provider-prefixed model."),
    router_model: str | None = typer.Option(None, "--router-model", help="Stage 1b router model."),
    synth_model: str | None = typer.Option(None, "--synth-model", help="Stage 2 synthesis model."),
    repair_model: str | None = typer.Option(None, "--repair-model", help="Stage 3-5 repair model."),
    max_tokens: int | None = typer.Option(None, "--max-tokens", min=1, help="Max completion tokens per call."),
    timeout: int | None = typer.Option(None, "--timeout", min=1, help="Preflight timeout (seconds)."),
    max_cost_usd: float | None = typer.Option(None, "--max-cost-usd", help="Per-target USD budget."),
    max_batch_cost_usd: float | None = typer.Option(
        None, "--max-batch-cost-usd", help="Batch-wide USD budget."
    ),
    max_repairs: int = typer.Option(6, "--max-repairs", min=1, help="Repair loop attempt cap."),
    oracle_mode: str = typer.Option("auto", "--oracle-mode", help="Oracle synthesis mode: auto, crash-only, roundtrip, differential."),
    export_sarif: Path | None = typer.Option(None, "--export-sarif", help="Write SARIF 2.1.0 report path."),  # noqa: B008
    html_report: bool = typer.Option(False, "--html-report", help="Write standalone offline report.html inside run dir."),
    ci_pack: bool = typer.Option(False, "--ci-pack", help="Write ClusterFuzzLite & GitLab CI templates inside run dir."),
    sarif_input: Path | None = typer.Option(None, "--sarif", help="Optional SARIF 2.1.0 input to prioritize flagged sinks."),  # noqa: B008
    limit: int | None = typer.Option(None, "--limit", "-n", min=1, help="Max targets to process."),
    smell: bool = typer.Option(False, "--smell", help="Only smelly targets."),
    smell_threshold: float = typer.Option(65.0, "--smell-threshold", help="Maintainability cutoff."),
    test_threshold: float = typer.Option(1.1, "--test-threshold", help="Test-probability cutoff."),
    include_private: bool = typer.Option(False, "--include-private", help="Include _private targets."),
    heuristic_triage: bool = typer.Option(
        False, "--heuristic-triage", help="Skip LLM triage; use heuristics for Stage 1b."
    ),
    visualize: bool = typer.Option(False, "--visualize/--no-visualize", help="Serve the visualizer."),
    legacy_visualizer: bool = typer.Option(False, "--legacy-visualizer", help="Use deprecated legacy aiohttp visualizer instead of Unified Studio."),
    host: str = typer.Option("127.0.0.1", "--host", help="Visualizer host."),
    port: int = typer.Option(8095, "--port", help="Visualizer port."),
    keep_alive: bool = typer.Option(False, "--keep-alive", help="Keep visualizer running at exit."),
    debug: bool = typer.Option(False, "--debug", help="Verbose DEBUG logging."),
    api_base: str | None = typer.Option(
        None, "--api-base", help="OpenAI-compatible endpoint base URL (overrides FUZZER_LLM_API_BASE)."
    ),
    api_key: str | None = typer.Option(
        None, "--api-key", help="API key for --api-base (overrides FUZZER_LLM_API_KEY)."
    ),
    disable_thinking: bool = typer.Option(
        False, "--disable-thinking/--enable-thinking", help="Disable thinking tokens on reasoning-capable OpenAI-compatible servers."
    ),
    reasoning_effort: str | None = typer.Option(
        None, "--reasoning-effort", help="Optional reasoning_effort passed to compatible servers (e.g. low, medium, high)."
    ),
    dangerously_execute_created_code: bool = typer.Option(
        False,
        "--dangerously-execute-created-code/--no-execute",
        help="Opt-in: smoke-verify generated harnesses inside a sandbox after generation (default: zero-exec).",
    ),
    sandbox: str = typer.Option(
        "auto", "--sandbox", help="Sandbox backend for opt-in verification: auto, incus, docker, podman, bwrap, unsandboxed."
    ),
    verify_seconds: int = typer.Option(
        5, "--verify-seconds", min=1, max=300, help="Seconds per target for opt-in sandbox smoke verification."
    ),
    allow_unsandboxed: bool = typer.Option(
        False, "--allow-unsandboxed", help="Allow POSIX rlimit fallback when no namespace/container sandbox exists."
    ),
    dashboard: bool = typer.Option(False, "--dashboard", help="Launch live FuzzerLLM Arena Rust+React dashboard after generation (requires --dangerously-execute-created-code)."),
    arena_host: str = typer.Option("127.0.0.1", "--arena-host", help="Bind host for FuzzerLLM Arena dashboard."),
    arena_port: int = typer.Option(8787, "--arena-port", help="Bind port for FuzzerLLM Arena dashboard."),
    arena_duration: str = typer.Option("10m", "--arena-duration", help="Campaign duration for Arena (e.g. 10m, 1h, 0 for infinite)."),
    arena_workers: int = typer.Option(0, "--arena-workers", help="Worker concurrency for Arena (0 = auto nproc/2)."),
) -> None:
    """Generate, repair, and fuzz FuzzerLLM harnesses for discovered targets."""
    configure_pipeline_logging(level=logging.DEBUG if debug else logging.INFO)

    if all_targets and limit is not None:
        typer.echo("fuzz: --all-targets and --limit are mutually exclusive", err=True)
        raise typer.Exit(code=2)
    if oracle_mode not in ("auto", "crash-only", "roundtrip", "differential"):
        typer.echo("fuzz: invalid --oracle-mode (choose auto, crash-only, roundtrip, differential)", err=True)
        raise typer.Exit(code=2)
    if dashboard and not dangerously_execute_created_code:
        typer.echo(
            "fuzz: --dashboard requires --dangerously-execute-created-code (default mode is zero-exec)",
            err=True,
        )
        raise typer.Exit(code=2)

    # -------------------------------------------------------------- #
    # Run directory / resume manifest (loaded before validation so
    # omitted CLI flags can be restored from run_manifest.json).
    # -------------------------------------------------------------- #
    resumed = resume is not None
    manifest: dict[str, Any] = {}
    run_root_dir: Path | None = None
    if resumed:
        try:
            run_root_dir = resolve_resume_target(resume, output_dir)
        except (FileNotFoundError, ValueError) as exc:
            typer.echo(f"fuzz: {exc}", err=True)
            raise typer.Exit(code=2) from exc
        try:
            manifest = load_run_manifest(run_root_dir)
        except (FileNotFoundError, ValueError) as exc:
            typer.echo(f"fuzz: {exc}", err=True)
            raise typer.Exit(code=2) from exc
        restored: list[str] = []
        if src_dir is None and url is None:
            if isinstance(manifest.get("src_dir"), str) and manifest["src_dir"]:
                src_dir = Path(manifest["src_dir"])
                restored.append(f"src_dir={src_dir}")
            elif isinstance(manifest.get("url"), str) and manifest["url"]:
                url = manifest["url"]
                restored.append(f"url={url}")
        if model is None and isinstance(manifest.get("model"), str) and manifest["model"]:
            model = manifest["model"]
            restored.append(f"model={model}")
        if router_model is None and isinstance(manifest.get("router_model"), str) and manifest["router_model"]:
            router_model = manifest["router_model"]
            restored.append(f"router_model={router_model}")
        if synth_model is None and isinstance(manifest.get("synth_model"), str) and manifest["synth_model"]:
            synth_model = manifest["synth_model"]
            restored.append(f"synth_model={synth_model}")
        if repair_model is None and isinstance(manifest.get("repair_model"), str) and manifest["repair_model"]:
            repair_model = manifest["repair_model"]
            restored.append(f"repair_model={repair_model}")
        if lang is None and isinstance(manifest.get("lang"), list) and manifest["lang"]:
            lang = [str(x) for x in manifest["lang"]]
            restored.append(f"lang={lang}")
        if engine is None and isinstance(manifest.get("engine"), str) and manifest["engine"]:
            engine = manifest["engine"]
            restored.append(f"engine={engine}")
        typer.echo(f"resuming run {run_root_dir} (started {manifest.get('started_at', '?')})")
        if restored:
            typer.echo(f"resume: restored from manifest: {', '.join(restored)}")

    if (src_dir is None) == (url is None):
        typer.echo("fuzz: pass exactly one of --src-dir or --url", err=True)
        raise typer.Exit(code=2)

    # -------------------------------------------------------------- #
    # Stage configs (LLM routing); resolve before creating any run dir
    # so a missing/invalid model exits non-zero without leaving an
    # orphan run_*/ directory on disk.
    # -------------------------------------------------------------- #
    is_multilang = run_target_pipeline is _DEFAULT_LEGACY_ORCHESTRATOR
    stage_configs = _resolve_stage_configs(
        model=model,
        router_model=router_model,
        synth_model=synth_model,
        repair_model=repair_model,
        max_tokens=max_tokens,
        timeout=timeout,
        api_base=api_base,
        api_key=api_key,
        heuristic_triage=heuristic_triage,
        allow_missing_router=is_multilang,
        disable_thinking=disable_thinking,
        reasoning_effort=reasoning_effort,
    )
    # Stage configs carry all routing; per-stage LM objects are built lazily
    # inside the pipeline, so no dspy dependency at CLI parse time.
    lm_overrides: dict[str, Any] = {}

    if not resumed:
        now = datetime.now()
        base_name = f"run_{now.strftime('%Y-%m-%d_%H-%M-%S')}"
        run_root_dir = output_dir / base_name
        if run_root_dir.exists():
            run_root_dir = output_dir / f"{base_name}_{now.strftime('%f')}"
        if run_root_dir.exists():
            run_root_dir = output_dir / f"{base_name}_{secrets.token_hex(3)}"
        manifest = {
            "started_at": now.isoformat(timespec="seconds"),
            "src_dir": str(src_dir) if src_dir is not None else None,
            "url": url,
            "output_dir": str(output_dir),
            "model": model,
            "router_model": router_model,
            "synth_model": synth_model,
            "repair_model": repair_model,
            "heuristic_triage": heuristic_triage,
            "lang": lang,
            "engine": engine,
            "all_targets": all_targets,
            "min_score": min_score,
            "ranking_weights": str(ranking_weights) if ranking_weights else None,
            "oracle_mode": oracle_mode,
        }
        save_run_manifest(run_root_dir, manifest)
        save_last_run_tokens(output_dir, run_root_dir, cli_args=sys.argv[1:])
        typer.echo(f"run directory: {run_root_dir}")

    assert run_root_dir is not None
    csv_logger = RunMetricsCSVLogger(run_root_dir / "pipeline_runs.csv")

    # -------------------------------------------------------------- #
    # Cost budgets.
    # -------------------------------------------------------------- #
    GLOBAL_COST_TRACKER.set_limits(
        max_target_cost_usd=max_cost_usd,
        max_batch_cost_usd=max_batch_cost_usd,
    )

    # -------------------------------------------------------------- #
    # Optional visualizer.
    # -------------------------------------------------------------- #
    viz_stop_handle = None
    if visualize:
        from fuzzer_llm.visualizer.server import run_visualizer_in_background

        if not legacy_visualizer:
            import subprocess as _subprocess

            from fuzzer_llm.cli.studio_cmd import find_arena_binary

            arena_bin = find_arena_binary()
            if arena_bin is not None:
                proc = _subprocess.Popen(
                    [str(arena_bin), "--studio", "--mode", "create", "--host", host, "--port", str(port)],
                )

                class _StudioStopHandle:
                    """Lightweight handle to stop the Unified Studio process."""

                    def __init__(self, p: _subprocess.Popen[bytes]) -> None:
                        self._proc = p

                    def stop(self) -> None:
                        """Terminate the studio process gracefully, then forcefully."""
                        self._proc.terminate()
                        try:
                            self._proc.wait(timeout=5)
                        except _subprocess.TimeoutExpired:
                            self._proc.kill()
                            self._proc.wait(timeout=5)

                viz_stop_handle = _StudioStopHandle(proc)
                typer.echo(f"studio visualizer: http://{host}:{port} serving {run_root_dir}")
            else:
                typer.echo("WARNING: arena binary not found; falling back to legacy visualizer.")
                _thread, viz_stop_handle = run_visualizer_in_background(run_root_dir, host=host, port=port)
        else:
            typer.echo(
                "DEPRECATION NOTICE: --legacy-visualizer is deprecated; use `fuzzerllm studio` instead.",
                err=True,
            )
            _thread, viz_stop_handle = run_visualizer_in_background(run_root_dir, host=host, port=port)

    try:
        # ---------------------------------------------------------- #
        # Stage 1a: resolve source + discover targets.
        # ---------------------------------------------------------- #
        repo_dir = resolve_source_repo(src_dir, url)
        completed_ids: set[str] = set()
        if resumed:
            completed_ids = get_completed_target_ids(run_root_dir / "pipeline_runs.csv")
            if completed_ids:
                typer.echo(f"resume: skipping {len(completed_ids)} already-completed target(s)")

        if run_target_pipeline is _DEFAULT_LEGACY_ORCHESTRATOR:
            try:
                summaries = run_multilang_batch(
                    repo_dir,
                    run_root_dir,
                    stage_configs,
                    languages=lang,
                    engine_override=engine,
                    min_score=min_score,
                    limit=limit,
                    all_targets=all_targets,
                    ranking_weights_path=ranking_weights,
                    max_repairs=max_repairs,
                    oracle_mode=oracle_mode,
                    resume_checkpoints=resumed,
                    sarif_path=sarif_input,
                    completed_ids=completed_ids,
                    csv_logger=csv_logger,
                    lm_overrides=lm_overrides,
                )
            except CostBudgetExceededError as exc:
                logger.warning("cost budget exceeded; stopping run early: %s", exc)
                typer.echo(f"cost budget exceeded: {exc}", err=True)
                raise typer.Exit(code=1) from exc
            for idx, s in enumerate(summaries, start=1):
                typer.echo(
                    f"[{idx}/{len(summaries)}] {s.slug} ({s.language}/{s.engine}) "
                    f"-> {s.status} tier={s.quality_tier} q={s.quality_score:.1f} static={s.static_status} "
                    f"err={s.error_count} warn={s.warning_count} repairs={s.repair_attempts} "
                    f"({s.elapsed_seconds:.1f}s)"
                )
            if html_report:
                report_path = write_html_report(run_root_dir)
                typer.echo(f"Wrote HTML report: {report_path}")
            if export_sarif is not None:
                sarif_path = write_sarif_report(export_sarif, collect_audit_sarif_items(run_root_dir))
                typer.echo(f"Wrote SARIF report: {sarif_path}")
            if ci_pack and summaries:
                first_by_lang: dict[str, Any] = {}
                for s in summaries:
                    first_by_lang.setdefault(s.language, s)
                unique_langs = list(first_by_lang.keys())
                primary = first_by_lang[unique_langs[0]]
                write_ci_pack(run_root_dir, primary.language, primary.slug)
                if len(unique_langs) > 1:
                    for extra_lang in unique_langs:
                        s = first_by_lang[extra_lang]
                        write_ci_pack(run_root_dir / "ci" / extra_lang, s.language, s.slug)
                    typer.echo(
                        f"warning: --ci-pack top-level workflows cover {primary.language!r}; "
                        f"wrote per-language templates for {unique_langs} under {run_root_dir / 'ci'}",
                        err=True,
                    )
                else:
                    typer.echo(f"Wrote CI templates for {primary.language} into run dir.")
        else:
            candidates, filtered_records = discover_targets(
                repo_dir,
                max_targets=limit,
                test_threshold=test_threshold,
                smell_only=smell,
                smell_threshold=smell_threshold,
                include_private=include_private,
            )
            _record_stage_1a_filtered(run_root_dir, csv_logger, filtered_records)
            typer.echo(f"discovered {len(candidates)} candidate target(s), "
                       f"{len(filtered_records)} filtered at Stage 1a")

            for index, candidate in enumerate(candidates, start=1):
                if candidate.target_id in completed_ids:
                    continue
                typer.echo(f"[{index}/{len(candidates)}] {candidate.slug} ({candidate.target_id})")
                try:
                    summary = run_target_pipeline(
                        candidate,
                        run_root_dir,
                        stage_configs,
                        max_repairs=max_repairs,
                        use_llm_triage=not heuristic_triage,
                        resume_checkpoints=resumed,
                        max_target_cost_usd=max_cost_usd,
                        csv_logger=csv_logger,
                        lm_overrides=lm_overrides,
                    )
                except CostBudgetExceededError as exc:
                    logger.warning("cost budget exceeded; stopping run early: %s", exc)
                    typer.echo(f"cost budget exceeded: {exc}", err=True)
                    raise typer.Exit(code=1) from exc
                typer.echo(
                    f"  -> {summary.status} tier={summary.quality_tier or '-'} "
                    f"cost=${summary.cost_usd:.4f}"
                )

        if dangerously_execute_created_code:
            from fuzzer_llm.cli.verify_cmd import _run_verify

            v_rc = _run_verify(
                run_root_dir,
                execute=True,
                sandbox_mode=sandbox,
                allow_unsandboxed=allow_unsandboxed,
                src_dir=repo_dir,
                seconds=verify_seconds,
                max_len=4096,
                max_mem_mb=512,
                limit=0,
                python_bin=None,
                use_dict=True,
            )
            if v_rc != 0:
                typer.echo(f"verify: exited with code {v_rc}", err=True)

        if keep_alive and viz_stop_handle is not None:
            typer.echo("visualizer left running (--keep-alive; press Ctrl+C to stop)")
            try:
                while True:
                    time.sleep(1.0)
            except KeyboardInterrupt:
                typer.echo("stopping visualizer")
            finally:
                viz_stop_handle.stop()
                viz_stop_handle = None
            return
    finally:
        if viz_stop_handle is not None and not keep_alive:
            viz_stop_handle.stop()

    typer.echo(f"run complete: {run_root_dir}")
    if dashboard and run_root_dir is not None:
        from fuzzer_llm.cli.arena_cmd import launch_arena_process

        launch_arena_process(
            run_root_dir,
            dangerously_execute_created_code=True,
            host=arena_host,
            port=arena_port,
            duration=arena_duration,
            workers=arena_workers,
            source_root=src_dir,
        )
