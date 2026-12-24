from __future__ import annotations

import ast
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from fuzzer_llm.verification.smoke_runner import SmokeResult


@dataclass
class EvolutionGeneration:
    generation: int
    accepted: bool
    status: str
    cov_edges: int
    features: int
    execs: int
    reason: str


@dataclass
class EvolutionResult:
    bundle_dir: str
    generations_run: int
    initial_cov: int
    final_cov: int
    accepted_count: int
    improved: bool
    history: list[EvolutionGeneration] = field(default_factory=list)


def evolve_harness(
    bundle_dir: Path,
    *,
    harness_filename: str,
    verify_fn: Callable[[Path], SmokeResult],
    mutate_fn: Callable[[str, SmokeResult, str], str | None],
    gap_fn: Callable[[Path], str] | None = None,
    generations: int = 3,
) -> EvolutionResult:
    """Champion-preserving evolutionary loop; restores champion source if mutant regresses."""
    bundle_dir = Path(bundle_dir)
    reports_dir = bundle_dir / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)

    harness_path = bundle_dir / harness_filename
    current_source = harness_path.read_text(encoding="utf-8")
    current_result = verify_fn(bundle_dir)
    initial_cov = current_result.cov_edges

    history: list[EvolutionGeneration] = [
        EvolutionGeneration(
            generation=0,
            accepted=True,
            status=current_result.status,
            cov_edges=current_result.cov_edges,
            features=current_result.features,
            execs=current_result.execs,
            reason="baseline",
        )
    ]
    accepted_count = 0
    improved = False

    for gen_idx in range(1, generations + 1):
        gap_hint = gap_fn(bundle_dir) if gap_fn is not None else ""
        mutant_source: str | None = mutate_fn(current_source, current_result, gap_hint)
        if mutant_source is None or not mutant_source.strip():
            history.append(
                EvolutionGeneration(
                    generation=gen_idx,
                    accepted=False,
                    status="skipped",
                    cov_edges=current_result.cov_edges,
                    features=current_result.features,
                    execs=current_result.execs,
                    reason="mutate_fn returned empty/None",
                )
            )
            continue

        if harness_filename.endswith(".py"):
            try:
                ast.parse(mutant_source)
            except SyntaxError as exc:
                history.append(
                    EvolutionGeneration(
                        generation=gen_idx,
                        accepted=False,
                        status="syntax_error",
                        cov_edges=current_result.cov_edges,
                        features=current_result.features,
                        execs=current_result.execs,
                        reason=f"syntax error: {exc.msg}",
                    )
                )
                continue

        if mutant_source == current_source:
            history.append(
                EvolutionGeneration(
                    generation=gen_idx,
                    accepted=False,
                    status="unchanged",
                    cov_edges=current_result.cov_edges,
                    features=current_result.features,
                    execs=current_result.execs,
                    reason="mutant identical to current champion",
                )
            )
            continue

        harness_path.write_text(mutant_source, encoding="utf-8")
        mutant_result = verify_fn(bundle_dir)

        new_crash = (
            mutant_result.status == "crash_candidate"
            and current_result.status != "crash_candidate"
        )
        cov_tuple_new = (mutant_result.cov_edges, mutant_result.features)
        cov_tuple_cur = (current_result.cov_edges, current_result.features)
        strict_cov_win = cov_tuple_new > cov_tuple_cur

        if new_crash or (
            strict_cov_win
            and mutant_result.status not in ("error", "syntax_error", "timeout", "harness_defect")
        ):
            accepted_count += 1
            improved = True
            current_source = mutant_source
            current_result = mutant_result
            reason = (
                f"new crash candidate: {mutant_result.error_kind}"
                if new_crash
                else "strict coverage/feature improvement"
            )
            history.append(
                EvolutionGeneration(
                    generation=gen_idx,
                    accepted=True,
                    status=mutant_result.status,
                    cov_edges=mutant_result.cov_edges,
                    features=mutant_result.features,
                    execs=mutant_result.execs,
                    reason=reason,
                )
            )
        else:
            harness_path.write_text(current_source, encoding="utf-8")
            history.append(
                EvolutionGeneration(
                    generation=gen_idx,
                    accepted=False,
                    status=mutant_result.status,
                    cov_edges=mutant_result.cov_edges,
                    features=mutant_result.features,
                    execs=mutant_result.execs,
                    reason="regression or no improvement; champion restored",
                )
            )

    final_cov = current_result.cov_edges

    result = EvolutionResult(
        bundle_dir=str(bundle_dir),
        generations_run=generations,
        initial_cov=initial_cov,
        final_cov=final_cov,
        accepted_count=accepted_count,
        improved=improved,
        history=history,
    )

    history_path = reports_dir / "evolution_history.json"
    history_path.write_text(
        json.dumps(
            {
                "bundle_dir": result.bundle_dir,
                "generations_run": result.generations_run,
                "initial_cov": result.initial_cov,
                "final_cov": result.final_cov,
                "accepted_count": result.accepted_count,
                "improved": result.improved,
                "history": [
                    {
                        "generation": item.generation,
                        "accepted": item.accepted,
                        "status": item.status,
                        "cov_edges": item.cov_edges,
                        "features": item.features,
                        "execs": item.execs,
                        "reason": item.reason,
                    }
                    for item in result.history
                ],
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    return result
