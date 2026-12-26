"""Wave Q M618: Offline Typer CLI subcommands for Wave Q.

Pure Typer + stdlib, 100% offline, zero execution of untrusted code.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer

from fuzzer_llm.export.ci_workflow_gen import CiWorkflowConfig, generate_ci_workflow
from fuzzer_llm.harness_synthesis.stateful_sequence_gen import (
    ApiOpSpec,
    StatefulDriverSpec,
    synthesize_stateful_driver,
)


def _parse_ops(ops: str) -> list[ApiOpSpec]:
    """Parse a comma-separated list of operation names into ApiOpSpec entries."""
    return [ApiOpSpec(name=part.strip()) for part in ops.split(",") if part.strip()]


def register_wave_q_cmds(app: typer.Typer) -> None:
    """Register two offline Wave Q commands on *app*."""

    @app.command("gen-stateful-harness")
    def gen_stateful_harness_cmd(
        init_fn: Annotated[str, typer.Argument(help="Initialization function name")],
        cleanup_fn: Annotated[str, typer.Argument(help="Cleanup/teardown function name")],
        ops: Annotated[
            str, typer.Option("--ops", help="Comma-separated operation names")
        ] = "step",
        language: Annotated[
            str, typer.Option("--language", help="Language: c, cpp, rust, python")
        ] = "c",
        max_steps: Annotated[
            int, typer.Option("--max-steps", help="Max sequence steps per input")
        ] = 32,
        out: Annotated[
            Path | None, typer.Option("--out", help="Optional output file path")
        ] = None,
    ) -> None:
        """Synthesize a stateful fuzz harness from lifecycle function names."""
        op_specs = _parse_ops(ops)
        spec = StatefulDriverSpec(
            language=language,
            init_fn=init_fn,
            cleanup_fn=cleanup_fn,
            ops=tuple(op_specs),
            max_steps=max_steps,
        )
        harness = synthesize_stateful_driver(spec)
        out_path: str | None = None
        if out is not None:
            out.write_text(harness, encoding="utf-8")
            out_path = str(out)
        typer.echo(
            json.dumps(
                {
                    "language": language,
                    "ops_count": len(op_specs),
                    "harness": harness,
                    "out_path": out_path,
                },
                indent=2,
            )
        )

    @app.command("gen-ci-workflow")
    def gen_ci_workflow_cmd(
        platform: Annotated[
            str, typer.Option("--platform", help="CI platform: github or gitlab")
        ] = "github",
        project: Annotated[
            str, typer.Option("--project", help="Project name")
        ] = "target",
        language: Annotated[
            str, typer.Option("--language", help="Target language")
        ] = "c",
        fail_on: Annotated[
            str, typer.Option("--fail-on", help="Fail severity threshold")
        ] = "high",
        out: Annotated[
            Path | None, typer.Option("--out", help="Optional workflow YAML output path")
        ] = None,
    ) -> None:
        """Generate an offline CI workflow YAML for fuzzing."""
        config = CiWorkflowConfig(
            platform=platform,
            project_name=project,
            language=language,
            fail_on_severity=fail_on,
        )
        yaml_text = generate_ci_workflow(config)
        out_path: str | None = None
        if out is not None:
            out.write_text(yaml_text, encoding="utf-8")
            out_path = str(out)
        typer.echo(
            json.dumps(
                {
                    "platform": platform,
                    "out_path": out_path,
                    "yaml": yaml_text,
                },
                indent=2,
            )
        )