"""M10 backend: O(1)-RAM aiohttp visualizer server for fuzzer_llm runs.

Design notes:
- Zero giant in-memory trajectory caching: every request reads JSON/JSONL
  directly from disk so memory stays O(1) regardless of run size.
- `_safe_resolve_inside` guards every path parameter against traversal
  (URL-encoded `%2e%2e`, absolute paths, `..`) and symlink escapes via
  `.resolve()` + `Path.is_relative_to`.
"""

from __future__ import annotations

import asyncio
import contextlib
import csv
import json
import logging
import threading
import urllib.parse
from pathlib import Path
from typing import Any

from aiohttp import web

from fuzzer_llm.pipeline_events import GLOBAL_EVENT_BUS

logger = logging.getLogger(__name__)

ARTIFACT_MAX_BYTES = 2 * 1024 * 1024  # 2 MB bound for /api/artifact text reads
SEED_PREVIEW_MAX_BYTES = 512
SEED_PREVIEW_MAX_COUNT = 16
SSE_KEEPALIVE_SECONDS = 15.0
SSE_QUEUE_TIMEOUT_SECONDS = 1.0
RUN_ROOT_KEY: web.AppKey[Path] = web.AppKey("run_root_dir", Path)

_HARNESS_EXT_LANG: dict[str, str] = {
    ".py": "python",
    ".c": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".rs": "rust",
    ".go": "go",
    ".js": "js",
    ".ts": "ts",
    ".kt": "kotlin",
    ".swift": "swift",
}
_NO_STORE_SUFFIXES = frozenset({".js", ".css", ".html"})


def _safe_resolve_inside(run_root_dir: Path, requested_path: str) -> Path | None:
    """Resolve `requested_path` strictly inside `run_root_dir` or return None.

    Handles URL-encoded traversal (e.g. %2e%2e%2f), absolute paths, `..`
    components, and symlinks that escape the root. Symlink resolution is
    done with Path.resolve() and containment is checked with
    resolved.is_relative_to(root_resolved).
    """
    if requested_path is None or "\x00" in requested_path:
        return None
    root_resolved = Path(run_root_dir).resolve()
    decoded = urllib.parse.unquote(requested_path)
    if "\x00" in decoded:
        return None
    try:
        candidate = Path(decoded)
        if not candidate.is_absolute():
            candidate = root_resolved / candidate
        resolved = candidate.resolve()
    except (OSError, ValueError):
        return None
    if not resolved.is_relative_to(root_resolved):
        return None
    return resolved


def _read_json_file(path: Path) -> Any | None:
    """Read and parse a JSON file from disk; None if unreadable/malformed."""
    try:
        with path.open("r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        logger.warning("failed to read JSON %s: %s", path, exc)
        return None


def _load_metadata_index(run_root_dir: Path) -> dict[str, Any]:
    """Load metadata_index.json from disk on every call (O(1) RAM caching)."""
    data = _read_json_file(run_root_dir / "metadata_index.json")
    if isinstance(data, dict):
        return data
    return {}


def _run_summary(index: int, run: dict[str, Any]) -> dict[str, Any]:
    """Compact per-run summary for GET /api/tabs."""
    return {
        "index": index,
        "target_id": run.get("target_id"),
        "slug": run.get("slug"),
        "language": run.get("language") or "python",
        "quality_tier": run.get("quality_tier"),
        "strategy": run.get("strategy"),
        "priority_score": run.get("priority_score"),
        "score_breakdown": run.get("score_breakdown"),
        "static_status": run.get("static_status"),
        "quality_score": run.get("quality_score"),
        "oracle_mode": run.get("oracle_mode"),
        "oracle_strength": run.get("oracle_strength"),
        "cov_edges": run.get("cov_edges"),
        "has_target_bug": run.get("has_target_bug"),
        "error_count": run.get("error_count"),
        "warning_count": run.get("warning_count"),
        "repair_attempts": run.get("repair_attempts"),
        "elapsed_seconds": run.get("elapsed_seconds"),
        "engine": run.get("engine"),
        "calls_target": run.get("calls_target"),
        "has_assertions": run.get("has_assertions"),
        "first_pass_clean": run.get("first_pass_clean"),
    }


def _filtered_items(run_root_dir: Path) -> list[dict[str, Any]]:
    data = _load_metadata_index(run_root_dir)
    items = data.get("filtered_targets")
    if not isinstance(items, list):
        return []
    return [item for item in items if isinstance(item, dict)]


async def _serve_index(request: web.Request) -> web.FileResponse:
    """GET / -> static/index.html resolved relative to this module's dir."""
    static_dir = Path(__file__).resolve().parent / "static"
    index_html = static_dir / "index.html"
    if not index_html.is_file():
        return web.Response(status=404, text="index.html not found")
    return web.FileResponse(index_html, headers={"Cache-Control": "no-store"})


async def _serve_static(request: web.Request) -> web.FileResponse:
    """GET /static/{filename} -> only files strictly inside static/."""
    static_dir = (Path(__file__).resolve().parent / "static").resolve()
    filename = request.match_info["filename"]
    resolved = _safe_resolve_inside(static_dir, filename)
    if resolved is None:
        return web.Response(status=403, text="forbidden: path escapes static/")
    if not resolved.is_file():
        return web.Response(status=404, text="not found")
    headers = (
        {"Cache-Control": "no-store"}
        if resolved.suffix.lower() in _NO_STORE_SUFFIXES
        else None
    )
    return web.FileResponse(resolved, headers=headers)


async def _sse_events(request: web.Request) -> web.StreamResponse:
    """GET /api/events -> SSE stream subscribed to GLOBAL_EVENT_BUS."""
    resp = web.StreamResponse(
        status=200,
        reason="OK",
        headers={
            "Content-Type": "text/event-stream",
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
    await resp.prepare(request)

    queue: asyncio.Queue[Any] = asyncio.Queue(maxsize=256)
    GLOBAL_EVENT_BUS.subscribe_queue(queue, loop=asyncio.get_running_loop())
    loop = asyncio.get_running_loop()
    last_sent = loop.time()
    try:
        while True:
            try:
                event = await asyncio.wait_for(
                    queue.get(), timeout=SSE_QUEUE_TIMEOUT_SECONDS
                )
                payload = (
                    f"data: {event.model_dump_json() if hasattr(event, 'model_dump_json') else json.dumps(event)}\n\n"
                )
            except TimeoutError:
                if loop.time() - last_sent < SSE_KEEPALIVE_SECONDS:
                    continue
                payload = ": keepalive\n\n"
            try:
                await resp.write(payload.encode("utf-8"))
                last_sent = loop.time()
            except ConnectionResetError:
                break
    except asyncio.CancelledError:
        logger.info("SSE client disconnected gracefully (cancelled)")
    finally:
        GLOBAL_EVENT_BUS.unsubscribe_queue(queue)
        with contextlib.suppress(ConnectionResetError, RuntimeError, OSError):
            await resp.write_eof()
    return resp


async def _api_tabs(request: web.Request) -> web.Response:
    """GET /api/tabs -> compact list built from metadata_index.json runs[]."""
    run_root_dir: Path = request.app[RUN_ROOT_KEY]
    data = _load_metadata_index(run_root_dir)
    runs = data.get("runs")
    if not isinstance(runs, list):
        runs = []
    tabs = [
        _run_summary(i, run)
        for i, run in enumerate(runs, start=1)
        if isinstance(run, dict)
    ]
    return web.json_response(tabs)


async def _api_filtered(request: web.Request) -> web.Response:
    """GET /api/filtered?page&page_size&q -> paginated filtered_targets."""
    run_root_dir: Path = request.app[RUN_ROOT_KEY]
    try:
        page = int(request.query.get("page", "1"))
    except ValueError:
        page = 1
    try:
        page_size = int(request.query.get("page_size", "100"))
    except ValueError:
        page_size = 100
    query = (request.query.get("q") or "").strip().lower()

    page = max(page, 1)
    page_size = max(1, min(page_size, 500))

    items = _filtered_items(run_root_dir)
    if query:
        items = [
            item
            for item in items
            if query
            in " ".join(
                str(item.get(field, ""))
                for field in ("target_id", "file_path", "reason")
            ).lower()
        ]

    total = len(items)
    start = (page - 1) * page_size
    end = start + page_size
    return web.json_response(
        {
            "page": page,
            "page_size": page_size,
            "total": total,
            "items": items[start:end],
        }
    )


def _read_jsonl_lenient(path: Path) -> list[dict[str, Any]]:
    """Read JSONL, skipping malformed lines gracefully without crashing."""
    events: list[dict[str, Any]] = []
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    logger.debug("skipping malformed JSONL line in %s", path)
                    continue
                if isinstance(obj, dict):
                    events.append(obj)
    except OSError as exc:
        logger.warning("failed to read JSONL %s: %s", path, exc)
    return events


async def _read_text_bounded(path: Path, limit: int = ARTIFACT_MAX_BYTES) -> str:
    """Read a text file from disk bounded to `limit` bytes."""
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, _read_text_bounded_sync, path, limit)


def _read_text_bounded_sync(path: Path, limit: int) -> str:
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        return fh.read(limit)


def _read_seed_previews_sync(
    run_root_resolved: Path,
    slug: str,
    max_count: int = SEED_PREVIEW_MAX_COUNT,
    max_bytes: int = SEED_PREVIEW_MAX_BYTES,
) -> list[dict[str, Any]]:
    """Read up to `max_count` bounded seed file previews strictly inside `run_root_resolved`."""
    if not slug:
        return []
    seeds_dir = _safe_resolve_inside(run_root_resolved, f"{slug}/seeds")
    if seeds_dir is None or not seeds_dir.is_dir():
        return []
    previews: list[dict[str, Any]] = []
    try:
        entries = sorted(seeds_dir.iterdir(), key=lambda p: p.name)
    except OSError as exc:
        logger.warning("failed to list seeds dir %s: %s", seeds_dir, exc)
        return []
    for entry in entries:
        if len(previews) >= max_count:
            break
        try:
            resolved = entry.resolve()
        except OSError:
            continue
        if not resolved.is_relative_to(run_root_resolved) or not resolved.is_file():
            continue
        try:
            size = resolved.stat().st_size
            with resolved.open("rb") as fh:
                raw = fh.read(max_bytes)
        except OSError as exc:
            logger.debug("skipping unreadable seed %s: %s", resolved, exc)
            continue
        previews.append(
            {
                "name": entry.name,
                "size": size,
                "preview": raw.decode("utf-8", errors="replace"),
            }
        )
    return previews


def _infer_harness_lang(harness_path: Path | None) -> str | None:
    if harness_path is None:
        return None
    return _HARNESS_EXT_LANG.get(harness_path.suffix.lower())


async def _api_tab(request: web.Request) -> web.Response:
    """GET /api/tab/{tab_index} -> 1-indexed bundle of a run's artifacts."""
    run_root_dir: Path = request.app[RUN_ROOT_KEY]
    try:
        tab_index = int(request.match_info["tab_index"])
    except ValueError:
        return web.Response(status=400, text="tab_index must be an integer")

    data = _load_metadata_index(run_root_dir)
    runs = data.get("runs")
    if not isinstance(runs, list):
        runs = []
    if tab_index < 1 or tab_index > len(runs):
        return web.Response(status=404, text="tab out of bounds")

    run: dict[str, Any] = runs[tab_index - 1]
    if not isinstance(run, dict):
        return web.json_response({"error": "invalid run entry"}, status=500)
    slug = str(run.get("slug", ""))
    run_root_resolved = Path(run_root_dir).resolve()

    def _resolve_first(*candidates: str) -> Path | None:
        for rel in candidates:
            p = _safe_resolve_inside(run_root_resolved, rel)
            if p is not None and p.is_file():
                return p
        return None

    trajectory_path = _resolve_first(
        f"{slug}/trajectory/{slug}_trajectory.json",
        f"{slug}/metadata/{slug}_trajectory.json",
        f"{slug}_trajectory.json",
    )
    harness_path = _resolve_first(
        f"{slug}/atheris_harness.py",
        f"{slug}/fuzz_target.py",
        f"{slug}/fuzz_target.c",
        f"{slug}/fuzz_target.cc",
        f"{slug}/fuzz_target.cpp",
        f"{slug}/fuzz_target.rs",
        f"{slug}/fuzz/src/main.rs",
        f"{slug}/FuzzTarget.kt",
        f"{slug}/FuzzTarget.swift",
        f"{slug}/harness/atheris_harness.py",
        f"{slug}/harness/fuzz_target.py",
        f"{slug}/harness/fuzz_target.c",
        f"{slug}/harness/fuzz_target.cc",
        f"{slug}/harness/fuzz_target.cpp",
        f"{slug}/harness/fuzz_target.rs",
        f"{slug}/harness/fuzz/src/main.rs",
        f"{slug}/harness/fuzz_target_test.go",
        f"{slug}/harness/fuzz_target.js",
        f"{slug}/harness/fuzz_target.ts",
        f"{slug}/harness/FuzzTarget.kt",
        f"{slug}/harness/FuzzTarget.swift",
        "harness/atheris_harness.py",
    )
    if harness_path is None and slug:
        slug_dir = _safe_resolve_inside(run_root_resolved, slug)
        if slug_dir is not None and slug_dir.is_dir():
            for pat in (
                "*_fuzz_test.go",
                "harness/*_fuzz_test.go",
                "fuzz_*.js",
                "harness/fuzz_*.js",
                "fuzz_*.ts",
                "harness/fuzz_*.ts",
                "fuzz/fuzz_targets/*.rs",
                "harness/fuzz/fuzz_targets/*.rs",
                "fuzz_targets/*.rs",
            ):
                matches = sorted(p for p in slug_dir.glob(pat) if p.is_file())
                if matches:
                    harness_path = matches[0]
                    break
    build_sh_path = _resolve_first(f"{slug}/build.sh", f"{slug}/harness/build.sh")
    run_sh_path = _resolve_first(f"{slug}/run.sh", f"{slug}/harness/run.sh")
    reproduce_md_path = _resolve_first(f"{slug}/reproduce.md")
    symbol_path = _resolve_first(f"{slug}/context/symbol.json")
    triage_decision_path = _resolve_first(f"{slug}/context/triage_decision.json")
    seeds_manifest_path = _resolve_first(f"{slug}/seeds_manifest.json")
    static_checks_path = _resolve_first(
        f"{slug}/reports/static_checks.json",
        f"{slug}/metadata/static_checks.json",
        f"{slug}/static_checks.json",
    )
    quality_score_path = _resolve_first(
        f"{slug}/reports/quality_score.json",
        f"{slug}/quality_score.json",
    )
    cost_summary_path = _resolve_first(
        f"{slug}/reports/cost_summary.json",
        f"{slug}/cost_summary.json",
    )
    repair_history_path = _resolve_first(
        f"{slug}/reports/repair_history.json",
        f"{slug}/repair_history.json",
    )
    usage_snippets_path = _resolve_first(
        f"{slug}/context/usage_snippets.json",
        f"{slug}/usage_snippets.json",
    )
    summary_card_path = _resolve_first(f"{slug}/reports/summary_card.md")
    target_report_path = _resolve_first(f"{slug}/reports/target_report.md")
    dict_path = _resolve_first(f"{slug}/fuzz.dict")
    oss_yaml_path = _resolve_first(f"{slug}/oss_fuzz/project.yaml")
    oss_dockerfile_path = _resolve_first(f"{slug}/oss_fuzz/Dockerfile")
    oss_build_sh_path = _resolve_first(f"{slug}/oss_fuzz/build.sh")
    oss_compliance_path = _resolve_first(
        f"{slug}/reports/oss_fuzz_compliance.json",
        f"{slug}/oss_fuzz_compliance.json",
    )
    triage_path = _resolve_first(
        f"{slug}/crashes/triage_report.json", "crashes/triage_report.json"
    )
    smoke_verify_path = _resolve_first(f"{slug}/reports/smoke_verify.json")
    crash_validation_path = _resolve_first(f"{slug}/reports/crash_validation.json")
    evolution_history_path = _resolve_first(f"{slug}/reports/evolution_history.json")
    events_path = _resolve_first(f"{slug}/metadata/events.jsonl", "metadata/events.jsonl")

    loop = asyncio.get_running_loop()
    trajectory = _read_json_file(trajectory_path) if trajectory_path else None
    harness_source = await _read_text_bounded(harness_path) if harness_path else None
    harness_rel_path: str | None = None
    if harness_path is not None:
        try:
            harness_rel_path = harness_path.resolve().relative_to(run_root_resolved).as_posix()
        except ValueError:
            harness_rel_path = harness_path.name
    harness_lang = _infer_harness_lang(harness_path)
    build_sh = await _read_text_bounded(build_sh_path) if build_sh_path else None
    run_sh = await _read_text_bounded(run_sh_path) if run_sh_path else None
    reproduce_md = await _read_text_bounded(reproduce_md_path) if reproduce_md_path else None
    symbol = _read_json_file(symbol_path) if symbol_path else None
    triage_decision = _read_json_file(triage_decision_path) if triage_decision_path else None
    seeds_manifest = _read_json_file(seeds_manifest_path) if seeds_manifest_path else None
    seed_previews = await loop.run_in_executor(
        None, _read_seed_previews_sync, run_root_resolved, slug
    )
    static_checks = _read_json_file(static_checks_path) if static_checks_path else None
    smoke_verify = _read_json_file(smoke_verify_path) if smoke_verify_path else None
    crash_validation = (
        _read_json_file(crash_validation_path) if crash_validation_path else None
    )
    evolution_history = (
        _read_json_file(evolution_history_path) if evolution_history_path else None
    )
    power_pack_files: dict[str, str] = {}
    if slug:
        pp_dir = _safe_resolve_inside(run_root_resolved, f"{slug}/power_pack")
        if pp_dir is not None and pp_dir.is_dir():
            for pp_entry in sorted(pp_dir.iterdir(), key=lambda p: p.name)[:8]:
                try:
                    resolved = pp_entry.resolve()
                except OSError:
                    continue
                if resolved.is_relative_to(run_root_resolved) and resolved.is_file():
                    power_pack_files[pp_entry.name] = await _read_text_bounded(resolved)
    quality_score = _read_json_file(quality_score_path) if quality_score_path else None
    raw_cost = _read_json_file(cost_summary_path) if cost_summary_path else None
    raw_repair_history = _read_json_file(repair_history_path) if repair_history_path else None
    raw_usage_snippets = _read_json_file(usage_snippets_path) if usage_snippets_path else None
    summary_card = await _read_text_bounded(summary_card_path) if summary_card_path else None
    target_report_md = await _read_text_bounded(target_report_path) if target_report_path else None
    dict_text = await _read_text_bounded(dict_path) if dict_path else None
    oss_fuzz_yaml = await _read_text_bounded(oss_yaml_path) if oss_yaml_path else None
    oss_fuzz_dockerfile = (
        await _read_text_bounded(oss_dockerfile_path) if oss_dockerfile_path else None
    )
    oss_fuzz_build_sh = await _read_text_bounded(oss_build_sh_path) if oss_build_sh_path else None
    oss_fuzz_compliance = (
        _read_json_file(oss_compliance_path) if oss_compliance_path else None
    )
    triage_report = _read_json_file(triage_path) if triage_path else None
    events = _read_jsonl_lenient(events_path) if events_path else []
    traj_dict = trajectory if isinstance(trajectory, dict) else {}

    usage_snippets = (
        traj_dict.get("usage_snippets")
        if isinstance(traj_dict.get("usage_snippets"), list) and traj_dict.get("usage_snippets")
        else (raw_usage_snippets if isinstance(raw_usage_snippets, list) else [])
    )
    cost_summary = (
        traj_dict.get("cost_summary")
        if isinstance(traj_dict.get("cost_summary"), dict)
        else (raw_cost if isinstance(raw_cost, dict) else None)
    )
    tier_reasons_raw = run.get("tier_reasons") or traj_dict.get("tier_reasons")
    tier_reasons = (
        tier_reasons_raw
        if isinstance(tier_reasons_raw, list)
        else ([tier_reasons_raw] if tier_reasons_raw else [])
    )
    repair_history = raw_repair_history if isinstance(raw_repair_history, list) else []
    traj_repair = traj_dict.get("repair_result")
    if isinstance(traj_repair, dict):
        repair_result: dict[str, Any] | None = traj_repair
    elif repair_history:
        repair_result = {"attempts": repair_history}
    else:
        repair_result = None
    oracle_mode = run.get("oracle_mode") or traj_dict.get("oracle_mode")

    raw_stages = traj_dict.get("stages")
    if isinstance(raw_stages, dict) and raw_stages:
        stages = raw_stages
    else:
        stages = _synthesize_stages(
            run=run,
            trajectory=traj_dict,
            harness_source=harness_source,
            static_checks=static_checks if isinstance(static_checks, dict) else None,
            repair_history=repair_history,
            repair_result=repair_result,
            has_export=any(
                x is not None
                for x in (
                    build_sh,
                    run_sh,
                    oss_fuzz_yaml,
                    oss_fuzz_dockerfile,
                    summary_card,
                    quality_score,
                    dict_text,
                )
            ),
        )

    return web.json_response(
        {
            "index": tab_index,
            "summary": _run_summary(tab_index, run),
            "trajectory": trajectory,
            "harness": harness_source,
            "harness_code": harness_source,
            "harness_path": harness_rel_path,
            "harness_lang": harness_lang,
            "symbol": symbol,
            "triage_decision": triage_decision,
            "build_sh": build_sh,
            "run_sh": run_sh,
            "reproduce_md": reproduce_md,
            "seeds_manifest": seeds_manifest,
            "seed_previews": seed_previews,
            "static_checks": static_checks,
            "smoke_verify": smoke_verify,
            "crash_validation": crash_validation,
            "evolution_history": evolution_history,
            "power_pack": power_pack_files,
            "quality_score": quality_score,
            "cost_summary": cost_summary,
            "tier_reasons": tier_reasons,
            "repair_history": repair_history,
            "repair_result": repair_result,
            "stages": stages,
            "oracle_mode": oracle_mode,
            "summary_card": summary_card,
            "summary_card_md": summary_card,
            "target_report_md": target_report_md,
            "dict_text": dict_text,
            "oss_fuzz_yaml": oss_fuzz_yaml,
            "oss_fuzz_dockerfile": oss_fuzz_dockerfile,
            "oss_fuzz": {
                "project_yaml": oss_fuzz_yaml,
                "dockerfile": oss_fuzz_dockerfile,
                "build_sh": oss_fuzz_build_sh,
                "compliance": oss_fuzz_compliance,
            },
            "usage_snippets": usage_snippets,
            "triage_report": triage_report,
            "events": events,
        }
    )


async def _api_ranking(request: web.Request) -> web.Response:
    """GET /api/ranking -> parsed target_ranking.json if present, else []."""
    run_root_dir: Path = request.app[RUN_ROOT_KEY]
    ranking_path = run_root_dir / "target_ranking.json"
    data = _read_json_file(ranking_path) if ranking_path.is_file() else []
    if isinstance(data, dict) and isinstance(data.get("targets"), list):
        items = data["targets"]
    elif isinstance(data, list):
        items = data
    else:
        items = []
    return web.json_response({"targets": items, "total": len(items)})


async def _api_csv(request: web.Request) -> web.Response:
    """GET /api/csv -> rows of pipeline_runs.csv (empty list if missing)."""
    run_root_dir: Path = request.app[RUN_ROOT_KEY]
    csv_path = run_root_dir / "pipeline_runs.csv"
    rows: list[dict[str, Any]] = []
    if csv_path.is_file():
        loop = asyncio.get_running_loop()

        def _parse() -> list[dict[str, Any]]:
            with csv_path.open("r", encoding="utf-8", newline="") as fh:
                reader = csv.DictReader(fh)
                return [dict(row) for row in reader]

        rows = await loop.run_in_executor(None, _parse)
    return web.json_response({"rows": rows, "total": len(rows)})


async def _api_artifact(request: web.Request) -> web.Response:
    """GET /api/artifact?path= -> bounded text; 403 on traversal escape."""
    run_root_dir: Path = request.app[RUN_ROOT_KEY]
    raw_path = request.query.get("path", "")
    if not raw_path:
        return web.Response(status=400, text="missing 'path' query parameter")
    resolved = _safe_resolve_inside(run_root_dir, raw_path)
    if resolved is None:
        return web.Response(status=403, text="forbidden: path escapes run root")
    if not resolved.exists():
        return web.Response(status=404, text="artifact not found")
    if resolved.is_dir():
        return web.Response(status=404, text="artifact is a directory")
    text = await _read_text_bounded(resolved)
    return web.Response(text=text, content_type="text/plain")


async def _api_compliance(request: web.Request) -> web.Response:
    run_root_dir: Path = request.app[RUN_ROOT_KEY]
    if not run_root_dir.is_dir():
        return web.json_response({"projects": {}, "compliant_count": 0, "total": 0})
    results = {}
    for subdir in sorted(p for p in run_root_dir.iterdir() if p.is_dir()):
        data = None
        path1 = subdir / "oss_fuzz_compliance.json"
        path2 = subdir / "reports" / "oss_fuzz_compliance.json"
        if path1.exists():
            data = _read_json_file(path1)
        elif path2.exists():
            data = _read_json_file(path2)
        if isinstance(data, dict):
            results[subdir.name] = data
    return web.json_response({
        "projects": results,
        "compliant_count": sum(1 for v in results.values() if v.get("compliant")),
        "total": len(results)
    })


def _synthesize_stages(
    *,
    run: dict[str, Any],
    trajectory: dict[str, Any],
    harness_source: str | None,
    static_checks: dict[str, Any] | None,
    repair_history: list[dict[str, Any]],
    repair_result: dict[str, Any] | None,
    has_export: bool,
) -> dict[str, dict[str, str]]:
    """Derive 1a..5 stage strip statuses from persisted run artifacts."""
    static_status = str(
        (static_checks.get("overall_status") if static_checks else None)
        or run.get("static_status")
        or trajectory.get("overall_status")
        or ""
    ).upper()
    is_static_error = static_status in ("HARNESS_DEFECT", "FAILED", "ERROR")
    has_static = bool(static_checks) or bool(static_status)

    attempts: list[Any] = repair_history or (
        repair_result.get("attempts", [])
        if isinstance(repair_result, dict) and isinstance(repair_result.get("attempts"), list)
        else []
    )
    if attempts:
        stage4_status = "error" if is_static_error else "done"
        stage4_detail = f"{len(attempts)} attempt(s)"
    elif has_static and not is_static_error:
        stage4_status = "done"
        stage4_detail = "0 attempts (clean)"
    elif is_static_error:
        stage4_status = "pending"
        stage4_detail = "no repair attempts"
    else:
        stage4_status = "pending"
        stage4_detail = ""

    return {
        "1a": {
            "status": "done" if (run.get("target_id") or run.get("slug")) else "pending",
            "detail": str(run.get("target_id") or ""),
        },
        "1b": {
            "status": "done"
            if (run.get("priority_score") is not None or run.get("strategy"))
            else "pending",
            "detail": (
                f"priority={run.get('priority_score')} strategy={run.get('strategy')}"
                if (run.get("priority_score") is not None or run.get("strategy"))
                else ""
            ),
        },
        "2": {
            "status": "done" if (harness_source is not None or bool(trajectory)) else "pending",
            "detail": "harness emitted" if harness_source is not None else "",
        },
        "3": {
            "status": "error" if is_static_error else ("done" if has_static else "pending"),
            "detail": static_status,
        },
        "4": {
            "status": stage4_status,
            "detail": stage4_detail,
        },
        "5": {
            "status": "done" if has_export else "pending",
            "detail": "bundle exported" if has_export else "",
        },
    }


def _is_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def _is_zero_error_record(item: dict[str, Any]) -> bool:
    err = item.get("error_count")
    if _is_number(err):
        return err == 0
    return str(item.get("static_status") or "").upper() in ("CLEAN", "CLEAN_WITH_WARNINGS")


def _sum_csv_cost(run_root_dir: Path) -> float | None:
    csv_path = run_root_dir / "pipeline_runs.csv"
    if not csv_path.is_file():
        return None
    total = 0.0
    found = False
    try:
        with csv_path.open("r", encoding="utf-8", newline="") as fh:
            for row in csv.DictReader(fh):
                raw = row.get("total_cost_usd") or row.get("cost_usd")
                if raw in (None, ""):
                    continue
                try:
                    total += float(raw)
                    found = True
                except ValueError:
                    continue
    except OSError as exc:
        logger.debug("failed reading cost from %s: %s", csv_path, exc)
        return None
    return round(total, 6) if found else None


def _compute_total_cost(run_root_dir: Path, records: list[dict[str, Any]]) -> float | None:
    total = 0.0
    found = False
    for r in records:
        val = r.get("total_cost_usd")
        if not _is_number(val):
            val = r.get("cost_usd")
        if _is_number(val):
            total += float(val)
            found = True
    if found:
        return round(total, 6)
    return _sum_csv_cost(run_root_dir)


def _read_manifest_model(run_root_dir: Path) -> str | None:
    manifest_path = run_root_dir / "run_manifest.json"
    if not manifest_path.is_file():
        return None
    manifest = _read_json_file(manifest_path)
    if isinstance(manifest, dict) and manifest.get("model"):
        return str(manifest["model"])
    return None


def _derive_summary_from_metadata(run_root_dir: Path) -> dict[str, Any]:
    """Build fallback run summary counts from metadata_index.json runs[]."""
    meta = _load_metadata_index(run_root_dir)
    runs = meta.get("runs")
    if not isinstance(runs, list) or not runs:
        return {}
    valid_runs = [r for r in runs if isinstance(r, dict)]
    if not valid_runs:
        return {}
    tiers: dict[str, int] = {"GOLD": 0, "SILVER": 0, "BRONZE": 0, "REJECTED": 0}
    languages: set[str] = set()
    quality_scores: list[float] = []
    zero_error_count = 0
    oracle_mode: str | None = None
    for r in valid_runs:
        tier = str(r.get("quality_tier") or "").upper()
        if tier:
            tiers[tier] = tiers.get(tier, 0) + 1
        lang = str(r.get("language") or "python").lower()
        if lang:
            languages.add(lang)
        q = r.get("quality_score")
        if _is_number(q):
            quality_scores.append(float(q))
        if _is_zero_error_record(r):
            zero_error_count += 1
        if oracle_mode is None and r.get("oracle_mode"):
            oracle_mode = str(r["oracle_mode"])
    derived: dict[str, Any] = {
        "total_targets": len(valid_runs),
        "tiers": tiers,
        "gold_count": tiers.get("GOLD", 0),
        "languages": sorted(languages),
        "avg_quality_score": (
            round(sum(quality_scores) / len(quality_scores), 1)
            if quality_scores
            else 0.0
        ),
        "zero_error_count": zero_error_count,
        "in_progress": True,
        "run_name": run_root_dir.name,
    }
    if oracle_mode:
        derived["oracle_mode"] = oracle_mode
    model = _read_manifest_model(run_root_dir)
    if model is not None:
        derived["model"] = model
    total_cost_usd = _compute_total_cost(run_root_dir, valid_runs)
    if total_cost_usd is not None:
        derived["total_cost_usd"] = total_cost_usd
    return derived


async def _api_summary(request: web.Request) -> web.Response:
    run_root_dir: Path = request.app[RUN_ROOT_KEY]
    summary_path = run_root_dir / "run_summary.json"
    data = _read_json_file(summary_path) if summary_path.is_file() else None
    if isinstance(data, dict):
        # Preserve minimal override dicts verbatim (compatibility with tests asserting exact keys).
        if "total_targets" in data or "targets" in data:
            enriched = dict(data)
            enriched.setdefault("run_name", run_root_dir.name)
            enriched.setdefault("in_progress", False)
            if "model" not in enriched:
                model = _read_manifest_model(run_root_dir)
                if model is not None:
                    enriched["model"] = model
            targets = enriched.get("targets")
            records = (
                [t for t in targets if isinstance(t, dict)]
                if isinstance(targets, list)
                else []
            )
            if not records:
                meta_runs = _load_metadata_index(run_root_dir).get("runs")
                if isinstance(meta_runs, list):
                    records = [r for r in meta_runs if isinstance(r, dict)]
            if "zero_error_count" not in enriched:
                enriched["zero_error_count"] = sum(
                    1 for r in records if _is_zero_error_record(r)
                )
            if "total_cost_usd" not in enriched:
                total_cost = _compute_total_cost(run_root_dir, records)
                if total_cost is None and targets:
                    meta_runs = _load_metadata_index(run_root_dir).get("runs")
                    if isinstance(meta_runs, list):
                        total_cost = _compute_total_cost(
                            run_root_dir,
                            [r for r in meta_runs if isinstance(r, dict)],
                        )
                if total_cost is not None:
                    enriched["total_cost_usd"] = total_cost
            return web.json_response(enriched)
        return web.json_response(data)
    return web.json_response(_derive_summary_from_metadata(run_root_dir))



@web.middleware

async def _add_deprecation_header(
    _request: web.Request, response: web.StreamResponse
) -> None:
    response.headers["X-FuzzerLLM-Deprecated"] = "Use fuzzerllm studio"


def create_app(run_root_dir: Path) -> web.Application:
    """Build the aiohttp application rooted at `run_root_dir`."""
    app = web.Application()
    app[RUN_ROOT_KEY] = Path(run_root_dir)
    app.router.add_get("/", _serve_index)
    app.router.add_get("/static/{filename}", _serve_static)
    app.router.add_get("/api/events", _sse_events)
    app.router.add_get("/api/tabs", _api_tabs)
    app.router.add_get("/api/ranking", _api_ranking)
    app.router.add_get("/api/filtered", _api_filtered)
    app.router.add_get("/api/tab/{tab_index}", _api_tab)
    app.router.add_get("/api/csv", _api_csv)
    app.router.add_get("/api/artifact", _api_artifact)
    app.router.add_get("/api/compliance", _api_compliance)
    async def _api_smoke_summary(request: web.Request) -> web.Response:
        root: Path = request.app[RUN_ROOT_KEY]
        summary_path = _safe_resolve_inside(root, "smoke_summary.json")
        if summary_path is None or not summary_path.is_file():
            return web.json_response({})
        data = _read_json_file(summary_path)
        return web.json_response(data if isinstance(data, dict) else {})

    app.router.add_get("/api/summary", _api_summary)
    app.router.add_get("/api/smoke-summary", _api_smoke_summary)
    app.on_response_prepare.append(_add_deprecation_header)

    return app


def run_visualizer_server(
    run_root_dir: Path, host: str = "127.0.0.1", port: int = 8095
) -> None:
    """Run the visualizer server in the foreground (blocking)."""
    logger.warning("DEPRECATION NOTICE: Legacy aiohttp visualizer is deprecated; use 'fuzzerllm studio' instead.")
    app = create_app(run_root_dir)
    web.run_app(app, host=host, port=port, print=logger.info)


class _ServerHandle:
    """Stop handle pairing the background thread with its AppRunner/loop."""

    def __init__(self, thread: threading.Thread, holder: dict[str, Any]):
        self.thread = thread
        self._holder = holder

    def stop(self) -> None:
        """Cleanly shut down the AppRunner from any thread."""
        loop = self._holder.get("loop")
        runner = self._holder.get("runner")
        if loop is None or runner is None or not loop.is_running():
            return
        shutdown_future = asyncio.run_coroutine_threadsafe(runner.shutdown(), loop)
        try:
            shutdown_future.result(timeout=10.0)
        except TimeoutError:
            logger.warning("visualizer runner.shutdown() timed out after 10s")
        finally:
            # Stop run_forever() so the daemon thread exits cleanly.
            loop.call_soon_threadsafe(loop.stop)


def run_visualizer_in_background(
    run_root_dir: Path, host: str = "127.0.0.1", port: int = 8095
) -> tuple[threading.Thread, Any]:
    """Start the server in a daemon thread; return (thread, stop_handle).

    The handle exposes `.stop()` which cleanly shuts down the AppRunner
    and lets the daemon thread exit.
    """
    logger.warning("DEPRECATION NOTICE: Legacy aiohttp visualizer is deprecated; use 'fuzzerllm studio' instead.")
    ready = threading.Event()
    holder: dict[str, Any] = {}

    def _serve() -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        app = create_app(run_root_dir)
        runner = web.AppRunner(app)
        holder["loop"] = loop
        holder["runner"] = runner

        async def _start() -> None:
            await runner.setup()
            site = web.TCPSite(runner, host=host, port=port)
            await site.start()

        try:
            loop.run_until_complete(_start())
        except OSError as exc:
            holder["startup_error"] = exc
            loop.close()
            ready.set()
            return
        ready.set()
        try:
            loop.run_forever()
        finally:
            loop.run_until_complete(runner.cleanup())
            loop.close()

    thread = threading.Thread(target=_serve, name="visualizer-server", daemon=True)
    thread.start()
    ready.wait(timeout=30.0)
    if "startup_error" in holder:
        exc = holder["startup_error"]
        logger.error("visualizer server failed to start on %s:%s: %s", host, port, exc)
        raise exc
    return thread, _ServerHandle(thread, holder)
