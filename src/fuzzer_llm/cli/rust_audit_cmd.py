import json
import sys
from pathlib import Path

import typer

from fuzzer_llm.ingestion.rust_unsafe_scanner import (
    RustUnsafeSurface,
    generate_rust_audit_report,
    scan_rust_unsafe_surface,
    synthesize_rust_unsafe_harness,
)

# Module-level singletons to satisfy ruff B008
ARG_CRATE_DIR = typer.Argument(..., help="Path to the Rust crate root directory.")
OPT_EMIT_HARNESSES = typer.Option(
    None, "--emit-harnesses", help="Directory to write synthesized cargo-fuzz harnesses."
)
OPT_TOP = typer.Option(5, "--top", help="Number of top-risk harnesses to synthesize.")
OPT_JSON = typer.Option(False, "--json", help="Output the audit results as JSON.")


def rust_audit_command(
    crate_dir: Path = ARG_CRATE_DIR,
    emit_harnesses: Path | None = OPT_EMIT_HARNESSES,
    top: int = OPT_TOP,
    as_json: bool = OPT_JSON,
) -> None:
    """
    Perform a security audit of the Rust crate to identify unsafe surface areas
    and optionally synthesize fuzzing harnesses for high-risk sites.
    """
    if not crate_dir.exists():
        print(f"Error: Crate directory '{crate_dir}' does not exist.", file=sys.stderr)
        raise typer.Exit(code=2)

    try:
        surface: RustUnsafeSurface = scan_rust_unsafe_surface(crate_dir)
    except Exception as exc:
        print(f"Error during scanning: {exc}", file=sys.stderr)
        raise typer.Exit(code=1) from exc

    written_harness_names: list[str] = []

    if emit_harnesses is not None:
        try:
            emit_harnesses.mkdir(parents=True, exist_ok=True)
            # Sort findings by risk score descending
            sorted_findings = sorted(
                surface.findings, key=lambda f: f.risk_score, reverse=True
            )
            
            for finding in sorted_findings[:top]:
                harness = synthesize_rust_unsafe_harness(surface, finding)
                harness_path = emit_harnesses / harness.filename
                harness_path.write_text(harness.code, encoding="utf-8")
                written_harness_names.append(harness.filename)
        except Exception as exc:
            print(f"Error during harness synthesis: {exc}", file=sys.stderr)
            raise typer.Exit(code=1) from exc

    if as_json:
        output = {
            "surface": surface.to_dict(),
            "written_harnesses": written_harness_names,
        }
        print(json.dumps(output, indent=2))
    else:
        print(generate_rust_audit_report(surface))
        if written_harness_names:
            print("\nSynthesized harnesses:")
            for name in written_harness_names:
                print(f"  - {name}")
