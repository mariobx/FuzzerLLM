import json
from pathlib import Path

import typer

from fuzzer_llm.export.harness_template_bank import (
    HarnessTemplateSpec,
    generate_harness_template,
    list_supported_harness_languages,
)
from fuzzer_llm.verification.fuzz_dictionary_miner import (
    mine_dictionary_from_directory,
    mine_dictionary_from_source,
)
from fuzzer_llm.verification.stack_normalizer import normalize_stack_trace

app = typer.Typer()

ARG_TARGET_PATH = typer.Argument(..., help="Path to directory or source file.")
OPT_OUT_FILE = typer.Option(None, "--out-file", "-o", help="Output file path.")
OPT_JSON = typer.Option(False, "--json", help="Output in JSON format.")

ARG_TRACE_FILE = typer.Argument(..., help="Path to the stack trace file.")
OPT_ERROR_KIND = typer.Option(None, "--error-kind", "-k", help="Error kind for normalization.")

OPT_LANGUAGE = typer.Option(None, "--language", "-l", help="Harness language or 'list'.")
OPT_TARGET_NAME = typer.Option(None, "--target-name", "-t", help="Name of the target.")
OPT_ENTRYPOINT = typer.Option(None, "--entrypoint", "-e", help="Entrypoint symbol.")


@app.command("mine-dict")
def mine_dict_command(
    target_path: Path = ARG_TARGET_PATH,
    out_file: Path | None = OPT_OUT_FILE,
    json_output: bool = OPT_JSON,
) -> None:
    try:
        if target_path.is_dir():
            rep = mine_dictionary_from_directory(target_path)
        else:
            content = target_path.read_text(encoding="utf-8", errors="replace")
            rep = mine_dictionary_from_source(content)

        if out_file:
            out_file.write_text(rep.dict_content, encoding="utf-8")

        if json_output:
            print(json.dumps(rep.to_dict(), indent=2))
        else:
            print(rep.dict_content)
    except typer.Exit:
        raise
    except Exception as exc:
        raise typer.Exit(code=1) from exc


@app.command("normalize-stack")
def normalize_stack_command(
    trace_file: Path = ARG_TRACE_FILE,
    error_kind: str | None = OPT_ERROR_KIND,
    json_output: bool = OPT_JSON,
) -> None:
    try:
        text = trace_file.read_text(encoding="utf-8", errors="replace")
        result = normalize_stack_trace(text, error_kind=error_kind or "")

        if json_output:
            print(json.dumps(result.to_dict(), indent=2))
        else:
            print(f"Canonical Signature: {result.canonical_signature}")
            print(f"Signature Hash: {result.signature_hash}")
    except typer.Exit:
        raise
    except Exception as exc:
        raise typer.Exit(code=1) from exc


@app.command("harness-template")
def harness_template_command(
    language: str | None = OPT_LANGUAGE,
    target_name: str | None = OPT_TARGET_NAME,
    entrypoint: str | None = OPT_ENTRYPOINT,
    out_file: Path | None = OPT_OUT_FILE,
    json_output: bool = OPT_JSON,
) -> None:
    try:
        if language == "list":
            print(list_supported_harness_languages())
            return

        spec = HarnessTemplateSpec(
            language=language,
            target_name=target_name,
            entrypoint_symbol=entrypoint,
        )
        tpl = generate_harness_template(spec)

        if out_file:
            out_file.write_text(tpl.source_code, encoding="utf-8")

        if json_output:
            print(json.dumps(tpl.to_dict(), indent=2))
        else:
            print(tpl.source_code)
    except typer.Exit:
        raise
    except Exception as exc:
        raise typer.Exit(code=1) from exc


if __name__ == "__main__":
    app()
