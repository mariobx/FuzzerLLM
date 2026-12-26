"""Tests for metamorphic harness generation."""

import pytest

from fuzzer_llm.verification.metamorphic_harness_gen import (
    MetamorphicKind,
    MetamorphicSpec,
    build_invariant_replay_hooks,
    generate_metamorphic_harness,
)

LANGUAGES = ["c", "rust", "python", "go"]


@pytest.mark.parametrize("lang", LANGUAGES)
@pytest.mark.parametrize("kind", list(MetamorphicKind))
def test_generates_valid_harnesses(lang: str, kind: MetamorphicKind) -> None:
    spec = MetamorphicSpec(
        target_lang=lang,
        entry_fn="encode",
        kind=kind,
        inverse_fn="decode",
        ref_fn="reference_encode",
    )

    harness = generate_metamorphic_harness(spec)

    assert isinstance(harness, str)
    assert len(harness) > 80


@pytest.mark.parametrize("lang", LANGUAGES)
def test_hostile_identifier_is_sanitized(lang: str) -> None:
    spec = MetamorphicSpec(
        target_lang=lang,
        entry_fn="parse; system('sh')",
        kind=MetamorphicKind.IDEMPOTENCE,
    )

    harness = generate_metamorphic_harness(spec)

    assert "; system" not in harness
    assert "parsesystemsh" in harness


def test_unknown_language_defaults_to_c() -> None:
    spec = MetamorphicSpec(
        target_lang="unknown_lang",
        entry_fn="encode",
        kind=MetamorphicKind.ROUND_TRIP,
        inverse_fn="decode",
    )
    c_spec = MetamorphicSpec(
        target_lang="c",
        entry_fn="encode",
        kind=MetamorphicKind.ROUND_TRIP,
        inverse_fn="decode",
    )

    harness = generate_metamorphic_harness(spec)

    assert harness == generate_metamorphic_harness(c_spec)
    assert "LLVMFuzzerTestOneInput" in harness or "int main(void)" in harness


@pytest.mark.parametrize(
    ("kind", "expected_kwarg"),
    [
        (MetamorphicKind.ROUND_TRIP, "round_trip"),
        (MetamorphicKind.IDEMPOTENCE, "idempotent"),
        (MetamorphicKind.DIFFERENTIAL_V1_V2, "deterministic_fn"),
    ],
)
def test_build_invariant_replay_hooks_maps_kinds(
    kind: MetamorphicKind,
    expected_kwarg: str,
) -> None:
    spec = MetamorphicSpec(
        target_lang="python",
        entry_fn="encode",
        kind=kind,
        inverse_fn="decode",
        ref_fn="reference_encode",
    )

    hooks = build_invariant_replay_hooks(spec)

    assert hooks["replay_kwarg"] == expected_kwarg
    assert hooks["kind"] == kind.value
    assert hooks["language"] == "python"