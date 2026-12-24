#!/usr/bin/env python3
"""Standalone real-bug benchmark runner for FuzzerLLM (never imported by src/fuzzer_llm)."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

BENCH_DIR = Path(__file__).resolve().parent
TARGETS_DIR = BENCH_DIR / "targets"
RESULTS_DIR = BENCH_DIR / "results"
DEFAULT_MODELS = (
    "nous/deepseek/deepseek-v4.1-flash-1214:tee",
    "nous/anthropic/claude-haiku-5.5",
)


def _slug_model(model: str) -> str:
    return "".join(c if c.isalnum() or c in "-_." else "_" for c in model).strip("_")


def _find_latest_run_dir(out_root: Path) -> Path | None:
    runs = sorted(p for p in out_root.glob("run_*") if p.is_dir())
    return runs[-1] if runs else None


def _run_model(
    model: str,
    *,
    target_dir: Path,
    py_bin: str,
    fuzzerllm_bin: str,
    seconds: int,
    max_repairs: int,
    limit: int,
    api_base: str | None = None,
    disable_thinking: bool = False,
) -> dict[str, Any]:
    out_root = RESULTS_DIR / "runs" / _slug_model(model)
    out_root.mkdir(parents=True, exist_ok=True)
    fuzz_cmd = [
        fuzzerllm_bin,
        "fuzz",
        "--src-dir",
        str(target_dir),
        "--lang",
        "python",
        "--limit",
        str(limit),
        "--model",
        model,
        "--router-model",
        model,
        "--synth-model",
        model,
        "--repair-model",
        model,
        "--max-repairs",
        str(max_repairs),
        "--max-batch-cost-usd",
        "0.50",
        "--output-dir",
        str(out_root),
    ]
    if api_base:
        fuzz_cmd.extend(["--api-base", api_base])
    if disable_thinking:
        fuzz_cmd.append("--disable-thinking")

    t0 = time.monotonic()
    fuzz_proc = subprocess.run(fuzz_cmd, capture_output=True, text=True, timeout=600, check=False)
    gen_elapsed = round(time.monotonic() - t0, 2)

    run_dir = _find_latest_run_dir(out_root)
    if run_dir is None:
        return {
            "model": model,
            "error": f"fuzz produced no run dir (rc={fuzz_proc.returncode}): {fuzz_proc.stderr[-300:]}",
            "elapsed_seconds": gen_elapsed,
        }

    verify_cmd = [
        fuzzerllm_bin,
        "verify",
        str(run_dir),
        "--dangerously-execute-created-code",
        "--sandbox",
        "bwrap",
        "--src-dir",
        str(target_dir),
        "--python-bin",
        py_bin,
        "--seconds",
        str(seconds),
    ]
    v0 = time.monotonic()
    verify_proc = subprocess.run(verify_cmd, capture_output=True, text=True, timeout=300, check=False)
    verify_elapsed = round(time.monotonic() - v0, 2)

    run_summary_path = run_dir / "run_summary.json"
    smoke_summary_path = run_dir / "smoke_summary.json"
    run_sum = json.loads(run_summary_path.read_text(encoding="utf-8")) if run_summary_path.is_file() else {}
    smoke_sum = json.loads(smoke_summary_path.read_text(encoding="utf-8")) if smoke_summary_path.is_file() else {}

    results = smoke_sum.get("results", [])
    total = len(results)
    passed_cov = sum(1 for r in results if r.get("status") == "passed_with_cov")
    passed_blind = sum(1 for r in results if r.get("status") == "passed_blind")
    dict_err = sum(1 for r in results if r.get("status") == "dict_error")
    name_err = sum(
        1 for r in results if r.get("error_kind") in ("NameError", "ImportError", "ModuleNotFoundError")
    )
    bug_hits = sum(
        1
        for r in results
        if r.get("status") in ("crash_candidate", "oracle_failure", "timeout", "oom")
        or (r.get("status") == "runtime_error" and r.get("error_kind") not in ("NameError", "ImportError", "ModuleNotFoundError", "SyntaxError"))
    )
    total_edges = sum(int(r.get("cov_edges") or 0) for r in results)
    avg_edges = round(total_edges / total, 1) if total else 0.0
    cost_usd = sum(float(t.get("cost_usd") or 0.0) for t in run_sum.get("targets", []))

    return {
        "model": model,
        "run_dir": str(run_dir),
        "fuzz_rc": fuzz_proc.returncode,
        "verify_rc": verify_proc.returncode,
        "targets_verified": total,
        "static_tiers": run_sum.get("tiers", {}),
        "avg_static_q": run_sum.get("avg_quality_score", 0.0),
        "passed_with_cov": passed_cov,
        "passed_blind": passed_blind,
        "name_or_import_errors": name_err,
        "dict_errors": dict_err,
        "bug_hits": bug_hits,
        "total_cov_edges": total_edges,
        "avg_cov_edges": avg_edges,
        "cost_usd": round(cost_usd, 6),
        "gen_seconds": gen_elapsed,
        "verify_seconds": verify_elapsed,
        "details": [
            {
                "bundle": Path(r.get("bundle_dir", "")).name,
                "status": r.get("status"),
                "error_kind": r.get("error_kind"),
                "cov_edges": r.get("cov_edges"),
                "execs": r.get("execs"),
                "summary": (r.get("error_summary") or "")[:140],
            }
            for r in results
        ],
    }


def _render_markdown(rows: list[dict[str, Any]]) -> str:
    lines = [
        "# FuzzerLLM Known-Bug Benchmark Scoreboard",
        "",
        "| Model | Static Tiers | Verified | Cov-Pass | Blind | Name/Imp Err | Dict Err | Bug Hits | Avg Cov | Cost ($) | Gen (s) |",
        "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in rows:
        if "error" in r:
            lines.append(f"| `{r['model']}` | ERROR: {r['error']} | - | - | - | - | - | - | - | - | {r.get('elapsed_seconds', 0):.1f} |")
            continue
        t = r.get("static_tiers") or {}
        tiers_str = f"{t.get('GOLD', 0)}G/{t.get('SILVER', 0)}S/{t.get('BRONZE', 0)}B/{t.get('REJECTED', 0)}R"
        lines.append(
            f"| `{r['model']}` | {tiers_str} | {r['targets_verified']} | {r['passed_with_cov']} | "
            f"{r['passed_blind']} | {r['name_or_import_errors']} | {r['dict_errors']} | "
            f"{r['bug_hits']} | {r['avg_cov_edges']:.1f} | {r['cost_usd']:.5f} | {r['gen_seconds']:.1f} |"
        )
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description="Run FuzzerLLM live known-bug benchmark inside bwrap.")
    ap.add_argument("--models", default=",".join(DEFAULT_MODELS))
    ap.add_argument("--target-dir", default=str(TARGETS_DIR))
    ap.add_argument("--seconds", type=int, default=5)
    ap.add_argument("--limit", type=int, default=8)
    ap.add_argument("--max-repairs", type=int, default=3)
    ap.add_argument("--api-base", default=None)
    ap.add_argument("--disable-thinking", action="store_true")
    args = ap.parse_args()

    repo_root = BENCH_DIR.parent
    py_bin = str(repo_root / ".venv" / "bin" / "python")
    fuzzerllm_bin = str(repo_root / ".venv" / "bin" / "fuzzerllm")
    if not Path(py_bin).is_file():
        py_bin = sys.executable

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, Any]] = []
    for raw_m in args.models.split(","):
        model = raw_m.strip()
        if not model:
            continue
        print(f"=== BENCHMARKING {model} ===", flush=True)
        row = _run_model(
            model,
            target_dir=Path(args.target_dir),
            py_bin=py_bin,
            fuzzerllm_bin=fuzzerllm_bin,
            seconds=args.seconds,
            max_repairs=args.max_repairs,
            limit=args.limit,
            api_base=args.api_base,
            disable_thinking=args.disable_thinking,
        )
        rows.append(row)
        print(json.dumps({k: v for k, v in row.items() if k != "details"}, indent=2), flush=True)

    (RESULTS_DIR / "summary.json").write_text(json.dumps({"results": rows}, indent=2) + "\n", encoding="utf-8")
    md = _render_markdown(rows)
    (RESULTS_DIR / "SCOREBOARD.md").write_text(md, encoding="utf-8")
    print("\n" + md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
