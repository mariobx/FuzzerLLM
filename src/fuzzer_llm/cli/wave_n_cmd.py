"""Wave N M594: Offline Typer CLI subcommands for Wave N.

Pure Typer + stdlib, 100% offline, zero execution of untrusted code.
"""

from __future__ import annotations

import json
from dataclasses import asdict, is_dataclass
from pathlib import Path
from typing import Annotated, Any

import typer

from fuzzer_llm.verification.coverage_frontier import (
    compute_coverage_frontier,
    summarize_frontier,
)
from fuzzer_llm.verification.metamorphic_harness_gen import (
    MetamorphicKind,
    MetamorphicSpec,
    build_invariant_replay_hooks,
    generate_metamorphic_harness,
)


def _data(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {str(k): _data(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [_data(item) for item in obj]
    if is_dataclass(obj) and not isinstance(obj, type):
        return _data(asdict(obj))
    if hasattr(obj, "to_dict") and callable(obj.to_dict):
        return _data(obj.to_dict())
    return obj


def _emit(payload: dict[str, Any]) -> None:
    typer.echo(json.dumps(_data(payload), indent=2, default=str))


def register_wave_n_cmds(app: typer.Typer) -> None:
    """Register two offline commands on *app*."""

    @app.command("metamorphic-harness")
    def metamorphic_harness_cmd(
        entry_fn: Annotated[
            str, typer.Argument(help="Target function name to wrap")
        ],
        language: Annotated[
            str, typer.Option("--language", help="Language: c, rust, python, go")
        ] = "c",
        kind: Annotated[
            str,
            typer.Option(
                "--kind",
                help="Oracle kind: idempotence, round_trip, differential_v1_v2",
            ),
        ] = "round_trip",
        inverse_fn: Annotated[
            str, typer.Option("--inverse-fn", help="Inverse function for round_trip")
        ] = "",
        ref_fn: Annotated[
            str, typer.Option("--ref-fn", help="Reference function for differential_v1_v2")
        ] = "",
        out: Annotated[
            Path | None,
            typer.Option("--out", help="Optional output file path"),
        ] = None,
    ) -> None:
        """Generate a metamorphic test harness without executing it."""
        try:
            kind_enum = MetamorphicKind(kind)
        except ValueError as exc:
            raise typer.BadParameter(
                f"Invalid --kind {kind!r}. "
                "Expected one of: idempotence, round_trip, differential_v1_v2",
                param_hint="--kind",
            ) from exc

        spec = MetamorphicSpec(
            target_lang=language,
            entry_fn=entry_fn,
            kind=kind_enum,
            inverse_fn=inverse_fn,
            ref_fn=ref_fn,
        )
        harness = generate_metamorphic_harness(spec)
        hooks = build_invariant_replay_hooks(spec)
        if out is not None:
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(harness, encoding="utf-8")
        _emit(
            {
                "language": language,
                "kind": kind_enum.value,
                "harness": harness,
                "hooks": hooks,
                "out_path": str(out) if out is not None else None,
            }
        )

    @app.command("coverage-frontier")
    def coverage_frontier_cmd(
        call_graph_path: Annotated[
            Path, typer.Argument(help="JSON call graph {caller: [callees]}")
        ],
        covered: Annotated[
            str,
            typer.Option(
                "--covered", help="Comma-separated covered function names"
            ),
        ],
        top_k: Annotated[
            int,
            typer.Option(
                "--top-k", help="Maximum frontier blockers to emit"
            ),
        ] = 20,
    ) -> None:
        """Compute high-value uncovered frontier blockers from a call graph."""
        call_graph = json.loads(call_graph_path.read_text(encoding="utf-8"))
        covered_set = {name.strip() for name in covered.split(",") if name.strip()}
        blockers = list(
            compute_coverage_frontier(call_graph, covered_set, top_k=top_k)
        )
        summary = summarize_frontier(blockers)
        _emit({"summary": summary, "blockers": blockers})