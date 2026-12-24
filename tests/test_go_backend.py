"""Tests for M18 Go static-only backend (testing.F, 9 rules, graceful when go absent)."""

from __future__ import annotations

from pathlib import Path

from fuzzer_llm.backends.go import GO_ALLOWED_FUZZ_TYPES, GoFuzzBackend
from fuzzer_llm.backends.go.validator import validate_go_code
from fuzzer_llm.ir import HarnessSpec, SeedInputSpec
from fuzzer_llm.verification import verify_spec_statically


def _go_spec(**overrides: object) -> HarnessSpec:
    data: dict[str, object] = {
        "target_id": "go:token.go:DecodeToken:5",
        "language": "go",
        "engine": "testing-f",
        "target_import_or_header": "example.com/pkg/parser",
        "target_callable": "parser.DecodeToken",
        "harness_body": "_, _ = parser.DecodeToken(data)\n",
        "seed_inputs": [SeedInputSpec(name="s0", content_utf8="hello")],
    }
    data.update(overrides)
    return HarnessSpec(**data)  # type: ignore[arg-type]


def test_go_emission_corpus_and_static_checks(tmp_path: Path) -> None:
    backend = GoFuzzBackend()
    assert "[]byte" in GO_ALLOWED_FUZZ_TYPES and "string" in GO_ALLOWED_FUZZ_TYPES

    em1, rep1 = verify_spec_statically(backend, _go_spec(), None, [], tmp_path)
    em2, _ = verify_spec_statically(backend, _go_spec(), None, [], tmp_path)
    assert [e.content for e in em1] == [e.content for e in em2]
    assert rep1.overall_status == "CLEAN"
    corpus = next(e for e in em1 if e.rel_path.startswith("testdata/fuzz/"))
    assert corpus.content.startswith("go test fuzz v1\n")


def test_go_validator_catches_all_rules() -> None:
    spec = _go_spec()
    bad_src = (
        'package parser_test\nimport ("testing"; "os/exec"; "math/rand")\n'
        "func FuzzDecodeToken(f *testing.F) {\n"
        '\tf.Add("a", "b")\n'
        "\tf.Fuzz(func(t *testing.T, bad map[string]int) {\n"
        "\t\tt.Skip()\n"
        "\t\tdefer func() { recover() }()\n"
        "\t\t_ = time.Now()\n"
        "\t})\n}\n"
    )
    codes = {i.code for s in validate_go_code(spec, bad_src).steps for i in s.issues}
    assert "valid_fuzz_arg_types" in codes
    assert "forbidden_imports" in codes
    assert "forbidden_calls" in codes
    assert "empty_recover" in codes
    assert "target_not_called" in codes
    assert "seed_arity_match" in codes
    assert "input_ignored" in codes
