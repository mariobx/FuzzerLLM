"""Typer CLI entrypoint for FuzzerLLM."""

import typer

from fuzzer_llm.cli.audit_cmd import audit_command
from fuzzer_llm.cli.build_cmd import build_command
from fuzzer_llm.cli.compare_cmd import compare_command
from fuzzer_llm.cli.corpus_cmd import corpus_health_command
from fuzzer_llm.cli.diff_cmd import diff_command
from fuzzer_llm.cli.doctor_cmd import doctor_command
from fuzzer_llm.cli.evolve_cmd import register_evolve_cmd
from fuzzer_llm.cli.fuzz_cmd import fuzz_command
from fuzzer_llm.cli.lint_cmd import lint_oss_fuzz_command
from fuzzer_llm.cli.oss_fuzz_cmd import oss_fuzz_export_command
from fuzzer_llm.cli.pr_prep_cmd import audit_bundle_command, set_oss_fuzz_contact_command
from fuzzer_llm.cli.rank_cmd import rank_command
from fuzzer_llm.cli.triage_cmd import triage_command
from fuzzer_llm.cli.verify_cmd import register_verify_cmd
from fuzzer_llm.cli.view_cmd import view_command

app = typer.Typer(
    name="fuzzerllm",
    help="DSPy-powered, multi-language, static-verified fuzzing harness generator.",
)

app.command("fuzz")(fuzz_command)
app.command("rank")(rank_command)
app.command("view")(view_command)
app.command("doctor")(doctor_command)
app.command("audit")(audit_command)
app.command("diff")(diff_command)
app.command("compare")(compare_command)
app.command("corpus-health")(corpus_health_command)
app.command("triage")(triage_command)
app.command("oss-fuzz-export")(oss_fuzz_export_command)
app.command("lint-oss-fuzz")(lint_oss_fuzz_command)
app.command("audit-bundles")(audit_bundle_command)
app.command("set-contact")(set_oss_fuzz_contact_command)
app.command("build")(build_command)
register_verify_cmd(app)
register_evolve_cmd(app)


def main() -> None:
    app()


if __name__ == "__main__":
    main()
