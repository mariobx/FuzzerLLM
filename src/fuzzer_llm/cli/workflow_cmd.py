import json
from pathlib import Path

import typer

# Module-level Argument/Option singletons to satisfy ruff B008
ARG_TARGET_NAME = typer.Argument(..., help="The name of the target.")
ARG_HARNESS_PATH = typer.Argument(..., help="Path to the harness source file.")
ARG_SOURCE_PATH = typer.Argument(..., help="Path to the source root for corpus generation.")
ARG_SOURCE_FILE = typer.Argument(..., help="Path to the source file for compilation check.")
ARG_ORACLE_KIND = typer.Argument(..., help="The kind of metamorphic oracle to synthesize.")
ARG_CAMPAIGN_NAME = typer.Argument(..., help="Name of the deployment campaign.")
ARG_HOSTS_JSON = typer.Argument(..., help="Path to the JSON file containing host specifications.")
ARG_TARGETS_JSON = typer.Argument(..., help="Path to the JSON file containing target weights.")

OPT_LANG = typer.Option(None, "--lang", help="Programming language (c, cpp, rust, etc.).")
OPT_SANITIZERS = typer.Option(None, "--sanitizers", help="Comma-separated list of sanitizers.")
OPT_RECIPES_OUT = typer.Option(Path("recipes"), "--out", help="Directory to write recipes.")
OPT_JSON = typer.Option(False, "--json", help="Output results in JSON format.")
OPT_CORPUS_OUT = typer.Option(Path("corpus"), "--out", help="Directory for the super corpus.")
OPT_EXISTING_CORPUS = typer.Option(None, "--existing", help="Path to an existing corpus.")
OPT_MINIMIZE = typer.Option(True, "--minimize", help="Whether to minimize the corpus.")
OPT_BUILD_OUT = typer.Option(None, "--out", help="Directory for build artifacts.")
OPT_TARGET_NAME = typer.Option(None, "--target", help="Target name for oracle synthesis.")
OPT_PRIMARY_FUNC = typer.Option(None, "--primary", help="Primary function name.")
OPT_SECONDARY_FUNC = typer.Option(None, "--secondary", help="Secondary function name.")
OPT_ORACLE_OUT = typer.Option(Path("oracles"), "--out", help="Directory for oracle harness.")
OPT_FLEET_OUT = typer.Option(None, "--out", help="Path to write the fleet plan.")

app = typer.Typer(help="M293 Power-Toolkit Workflow CLI")


@app.command("build_recipes")
def build_recipes_command(
    name: str = ARG_TARGET_NAME,
    harness: str = ARG_HARNESS_PATH,
    lang: str = OPT_LANG,
    sanitizers: str = OPT_SANITIZERS,
    out: Path = OPT_RECIPES_OUT,
    json_mode: bool = OPT_JSON,
):
    """Synthesize and write build recipes for a target."""
    try:
        from fuzzer_llm.export.build_recipe_synth import (
            BuildTargetSpec,
            synthesize_build_recipes,
            write_build_recipes,
        )

        san_list = [s.strip() for s in sanitizers.split(",")] if sanitizers else []
        spec = BuildTargetSpec(
            name=name,
            language=lang,  # type: ignore
            harness_path=harness,
            sanitizers=san_list,
        )
        bundle = synthesize_build_recipes(spec)
        write_build_recipes(bundle, out)

        if json_mode:
            print(json.dumps(bundle.to_dict(), indent=2))
        else:
            print(bundle.to_markdown())
    except Exception as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc


@app.command("super_corpus")
def super_corpus_command(
    source_path: Path = ARG_SOURCE_PATH,
    out: Path = OPT_CORPUS_OUT,
    existing_corpus: Path | None = OPT_EXISTING_CORPUS,
    minimize: bool = OPT_MINIMIZE,
    json_mode: bool = OPT_JSON,
):
    """Generate a high-quality super corpus from a source directory."""
    try:
        from fuzzer_llm.verification.seed_pipeline import build_super_corpus

        report = build_super_corpus(
            source_path, out, existing_corpus=existing_corpus, minimize=minimize
        )

        if json_mode:
            print(json.dumps(report.to_dict(), indent=2))
        else:
            print(report.to_markdown())
    except Exception as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc


@app.command("compile_check")
def compile_check_command(
    source_file: Path = ARG_SOURCE_FILE,
    lang: str = OPT_LANG,
    out: Path | None = OPT_BUILD_OUT,
    json_mode: bool = OPT_JSON,
):
    """Verify that a harness can be compiled."""
    try:
        from fuzzer_llm.verification.harness_compiler import compile_harness

        res = compile_harness(source_file, lang, out_dir=out)

        if json_mode:
            print(json.dumps(res.to_dict(), indent=2))
        else:
            print(res.to_markdown())

        if not res.success:
            raise typer.Exit(code=1)
    except typer.Exit:
        raise
    except Exception as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc


@app.command("metamorphic")
def metamorphic_command(
    oracle_kind: str = ARG_ORACLE_KIND,
    lang: str = OPT_LANG,
    target_name: str = OPT_TARGET_NAME,
    primary_func: str = OPT_PRIMARY_FUNC,
    secondary_func: str = OPT_SECONDARY_FUNC,
    out: Path = OPT_ORACLE_OUT,
    json_mode: bool = OPT_JSON,
):
    """Synthesize a metamorphic oracle harness."""
    try:
        from fuzzer_llm.oracles.spec_oracle_bank import (
            MetamorphicOracleSpec,
            synthesize_metamorphic_harness,
            write_oracle_harness,
        )

        spec = MetamorphicOracleSpec(
            oracle_kind=oracle_kind,
            language=lang,  # type: ignore
            target_name=target_name,
            primary_func=primary_func,
            secondary_func=secondary_func,
        )
        harness_obj = synthesize_metamorphic_harness(spec)
        path = write_oracle_harness(harness_obj, out)

        if json_mode:
            data = harness_obj.to_dict()
            data["written"] = str(path)
            print(json.dumps(data, indent=2))
        else:
            print(harness_obj.to_markdown())
    except Exception as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc


@app.command("plan_fleet")
def plan_fleet_command(
    campaign_name: str = ARG_CAMPAIGN_NAME,
    hosts_json: Path = ARG_HOSTS_JSON,
    targets_json: Path = ARG_TARGETS_JSON,
    out: Path | None = OPT_FLEET_OUT,
    json_mode: bool = OPT_JSON,
):
    """Plan a distributed fuzzing deployment across a fleet of hosts."""
    try:
        from fuzzer_llm.verification.fleet_planner import (
            HostSpec,
            TargetWeight,
            plan_fleet_deployment,
            write_fleet_plan,
        )

        with open(hosts_json) as f:
            hosts = [HostSpec(**d) for d in json.load(f)]
        with open(targets_json) as f:
            targets = [TargetWeight(**d) for d in json.load(f)]

        plan = plan_fleet_deployment(campaign_name, hosts, targets)

        if out:
            write_fleet_plan(plan, out)

        if json_mode:
            print(json.dumps(plan.to_dict(), indent=2))
        else:
            print(plan.to_markdown())
    except Exception as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc


if __name__ == "__main__":
    app()
