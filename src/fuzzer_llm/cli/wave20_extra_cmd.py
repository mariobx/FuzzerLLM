import json
from pathlib import Path

import typer

from fuzzer_llm.export.oss_fuzz_importer import (
    import_oss_fuzz_project,
    render_import_report_markdown,
)
from fuzzer_llm.verification.campaign_controller import (
    TargetCampaignInput,
    compute_campaign_control_plan,
)
from fuzzer_llm.verification.cmin_seed_ranker import rank_corpus_seeds
from fuzzer_llm.verification.sanitizer_matrix import (
    recommend_ensemble_lanes,
    validate_sanitizer_combination,
)

app = typer.Typer()

# Module-level singletons for Typer
ARG_CORPUS_DIR = typer.Argument(..., help="Directory containing the corpus seeds.")
OPT_JSON = typer.Option(False, "--json", help="Output results in JSON format.")

ARG_SANITIZERS = typer.Option("asan,ubsan", "--sanitizers", help="Comma-separated list of sanitizers.")
OPT_LANGUAGE = typer.Option("c", "--language", help="Target programming language.")
OPT_RECOMMEND = typer.Option(False, "--recommend", help="Recommend ensemble lanes instead of validating.")
OPT_RAM_GB = typer.Option(16.0, "--ram-gb", help="Available RAM in GB.")

ARG_PROJECT_DIR = typer.Argument(..., help="Directory of the OSS-Fuzz project.")
OPT_OUT_MANIFEST = typer.Option(None, "--out-manifest", help="Path to write the manifest JSON.")

ARG_TARGETS_JSON = typer.Argument(..., help="Path to the JSON file containing target campaign inputs.")
OPT_TOTAL_CORES = typer.Option(32, "--total-cores", help="Total available CPU cores.")
OPT_ROUND_NUMBER = typer.Option(1, "--round", help="Current campaign round number.")


@app.command()
def rank_seeds_command(
    corpus_dir: Path = ARG_CORPUS_DIR,
    json_output: bool = OPT_JSON,
) -> None:
    """Rank corpus seeds using CMin-style heuristics."""
    try:
        rep = rank_corpus_seeds(corpus_dir)
        if json_output:
            print(json.dumps(rep.to_dict(), indent=2))
        else:
            print(rep.to_markdown())
    except typer.Exit:
        raise
    except Exception as exc:
        raise typer.Exit(code=1) from exc


@app.command()
def sanitizer_matrix_command(
    sanitizers: str = ARG_SANITIZERS,
    language: str = OPT_LANGUAGE,
    recommend: bool = OPT_RECOMMEND,
    ram_gb: float = OPT_RAM_GB,
    json_output: bool = OPT_JSON,
) -> None:
    """Validate sanitizer combinations or recommend optimal lanes."""
    try:
        if recommend:
            lanes = recommend_ensemble_lanes(language, ram_gb=ram_gb)
            if json_output:
                print(json.dumps(lanes, indent=2))
            else:
                for lane in lanes:
                    print(f"- {lane.get('name', 'Unnamed Lane')}: {lane.get('description', '')}")
        else:
            san_list = [s.strip() for s in sanitizers.split(",") if s.strip()]
            rep = validate_sanitizer_combination(san_list, language)
            if json_output:
                print(json.dumps(rep.to_dict(), indent=2))
            else:
                print(rep.to_markdown())
    except typer.Exit:
        raise
    except Exception as exc:
        raise typer.Exit(code=1) from exc


@app.command()
def import_ossfuzz_command(
    project_dir: Path = ARG_PROJECT_DIR,
    out_manifest: Path | None = OPT_OUT_MANIFEST,
    json_output: bool = OPT_JSON,
) -> None:
    """Import an OSS-Fuzz project and generate a manifest."""
    try:
        config, manifest = import_oss_fuzz_project(project_dir)
        if out_manifest is not None:
            out_manifest.write_text(json.dumps(manifest, indent=2))

        if json_output:
            print(json.dumps({"config": config.to_dict(), "manifest": manifest}, indent=2))
        else:
            print(render_import_report_markdown(config, manifest))
    except typer.Exit:
        raise
    except Exception as exc:
        raise typer.Exit(code=1) from exc


@app.command()
def control_plan_command(
    targets_json: Path = ARG_TARGETS_JSON,
    total_cores: int = OPT_TOTAL_CORES,
    round_number: int = OPT_ROUND_NUMBER,
    json_output: bool = OPT_JSON,
) -> None:
    """Compute a resource allocation and action plan for a campaign round."""
    try:
        with open(targets_json) as f:
            data = json.load(f)

        raw_items = data if isinstance(data, list) else data.get("targets", [])
        
        items: list[TargetCampaignInput] = []
        for item in raw_items:
            items.append(TargetCampaignInput(**item))

        plan = compute_campaign_control_plan(
            items, 
            total_cores=total_cores, 
            round_number=round_number
        )

        if json_output:
            print(json.dumps(plan.to_dict(), indent=2))
        else:
            print(plan.to_markdown())
    except typer.Exit:
        raise
    except Exception as exc:
        raise typer.Exit(code=1) from exc


if __name__ == "__main__":
    app()
