import ast

from fuzzer_llm.verification.custom_mutator_synth import (
    MutatorSpec,
    synthesize_custom_mutator,
    validate_mutator_source,
)


def test_synthesize_and_validate_python_mutator():
    grammar = {"tokens": ["HTTP", "GET", "JSON"]}
    spec = synthesize_custom_mutator(grammar, language="python")

    ast.parse(spec.source_code)

    validation = validate_mutator_source(spec)
    assert validation.ok is True
    assert validation.has_entry_point is True
    assert validation.has_bounds_guard is True
    assert validation.issues == []

    data = spec.to_dict()
    assert data["language"] == "python"
    assert data["entry_point"] == "custom_mutator"
    assert data["tokens"] == ["HTTP", "GET", "JSON"]
    assert data["source_code"] == spec.source_code


def test_synthesize_and_validate_c_mutator():
    grammar = {"tokens": ["HTTP", "GET", "JSON"]}
    spec = synthesize_custom_mutator(grammar, language="c")

    assert "LLVMFuzzerCustomMutator" in spec.source_code
    assert "MaxSize" in spec.source_code

    validation = validate_mutator_source(spec)
    assert validation.ok is True
    assert validation.issues == []

    data = spec.to_dict()
    assert data["language"] == "c"
    assert data["entry_point"] == "LLVMFuzzerCustomMutator"


def test_validator_rejects_unsafe_python_and_c():
    unsafe_python_sources = [
        (
            "import subprocess\n"
            "def custom_mutator(data, max_size, seed):\n"
            "    if max_size <= 0:\n"
            "        return data\n"
            "    return data\n"
        ),
        (
            "def custom_mutator(data, max_size, seed):\n"
            "    if max_size <= 0:\n"
            "        return data\n"
            "    return eval('data')\n"
        ),
    ]
    for src in unsafe_python_sources:
        py_spec = MutatorSpec(
            language="python",
            target_name="target",
            entry_point="custom_mutator",
            source_code=src,
        )
        result = validate_mutator_source(py_spec)
        assert result.ok is False
        assert result.issues

    unsafe_c_sources = [
        (
            "size_t LLVMFuzzerCustomMutator(uint8_t *Data, size_t Size, "
            "size_t MaxSize, unsigned int Seed) {\n"
            "  if (MaxSize == 0) return Size;\n"
            "  system(\"ls\");\n"
            "  return Size;\n"
            "}\n"
        ),
        (
            "size_t LLVMFuzzerCustomMutator(uint8_t *Data, size_t Size, "
            "size_t MaxSize, unsigned int Seed) {\n"
            "  if (MaxSize == 0) return Size;\n"
            "  strcpy((char*)Data, \"x\");\n"
            "  return Size;\n"
            "}\n"
        ),
    ]
    for src in unsafe_c_sources:
        c_spec = MutatorSpec(
            language="c",
            target_name="target",
            entry_point="LLVMFuzzerCustomMutator",
            source_code=src,
        )
        result = validate_mutator_source(c_spec)
        assert result.ok is False
        assert result.issues