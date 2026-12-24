"""Typer CLI entrypoint for AtherisLiteLLM (M9 wiring)."""

import typer

from atheris_llm.cli.doctor_cmd import doctor_command
from atheris_llm.cli.fuzz_cmd import fuzz_command
from atheris_llm.cli.view_cmd import view_command

app = typer.Typer(
    name="atherislitellm",
    help="DSPy-powered, execution-verified Python fuzzing harness generator.",
)

app.command("fuzz")(fuzz_command)
app.command("view")(view_command)
app.command("doctor")(doctor_command)


def main() -> None:
    app()


if __name__ == "__main__":
    main()