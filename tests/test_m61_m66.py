from __future__ import annotations

from pathlib import Path

from fuzzer_llm.backends import load_all_backends
from fuzzer_llm.prompt_loader import render_prompt

FORBIDDEN_TOKENS = [
    "atheris",
    "AtherisHarnessSpec",
    "TestOneInput",
    "ananke",
    "nyx",
    "10.109.",
    "100.115.",
]

PROMPT_FILES = [
    "01_target_triage.md",
    "02_harness_synthesis.md",
    "03_schema_self_correction.md",
    "04_harness_repair.md",
]


def test_prompts_are_language_agnostic() -> None:
    prompts_dir = Path(__file__).resolve().parents[1] / "prompts"
    assert prompts_dir.is_dir()

    for filename in PROMPT_FILES:
        path = prompts_dir / filename
        assert path.is_file(), f"missing prompt file {filename}"
        text = path.read_text()
        lower = text.lower()

        for token in FORBIDDEN_TOKENS:
            assert token.lower() not in lower, (
                f"{filename} contains forbidden token {token!r}"
            )

        assert not text.startswith("---"), (
            f"{filename} should not start with a YAML front-matter delimiter"
        )
        assert "model:" not in text, f"{filename} should not contain a model:"


def test_render_prompt_safe_with_braces() -> None:
    rendered = render_prompt(
        "02_harness_synthesis.md",
        {
            "language": "c",
            "engine": "libfuzzer",
            "language_guidance": "use {braces}",
            "allowed_api_methods": "none",
        },
    )
    assert "use {braces}" in rendered
    assert "libfuzzer" in rendered


def test_render_prompt_all_nine_backends() -> None:
    backends = load_all_backends()
    assert len(backends) == 9
    names = {name.lower() for name in backends}
    assert "kotlin" in names
    assert "swift" in names

    for name in backends:
        rendered = render_prompt(
            "02_harness_synthesis.md",
            {"language": name, "engine": "libfuzzer", "language_guidance": "none"},
        )
        assert "{language}" not in rendered
        assert "{engine}" not in rendered


def test_render_self_correction_and_repair() -> None:
    rendered_correction = render_prompt(
        "03_schema_self_correction.md",
        {"validation_error": "bad json"},
    )
    assert isinstance(rendered_correction, str)
    assert "bad json" in rendered_correction
    assert "{validation_error}" not in rendered_correction

    rendered_repair = render_prompt(
        "04_harness_repair.md",
        {"language": "rust", "engine": "cargo-fuzz"},
    )
    assert isinstance(rendered_repair, str)
    assert "cargo-fuzz" in rendered_repair
