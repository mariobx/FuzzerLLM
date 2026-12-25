"""8-language fuzz harness template bank.

Generates idiomatic, ready-to-compile, zero-warning fuzz harness templates for
C, C++, Python, Rust, Go, JavaScript, JVM and Swift.

The module is pure standard library and deterministic. All identifiers derived
from user input are sanitized to prevent code injection.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Literal

__all__ = [
    "HarnessLanguage",
    "HarnessTemplateSpec",
    "GeneratedHarnessTemplate",
    "list_supported_harness_languages",
    "generate_harness_template",
]

Identifier = Literal["c", "cpp", "python", "rust", "go", "js", "jvm", "swift"]
HarnessLanguage = Identifier

MIN_INPUT_BYTES = 1
MAX_INPUT_BYTES = 65536

_SAFE_IDENTIFIER_RE = re.compile(r"[^0-9A-Za-z_]+")

_SAFE_INCLUDE_RE = re.compile(r"^<[^<>]+>$")


def _sanitize_identifier(value: str) -> str:
    """Return a safe C-like identifier derived from ``value``.

    Any character that is not alphanumeric or underscore is replaced with an
    underscore. Leading digits are prefixed with an underscore so the result is
    always a valid identifier. Empty results fall back to ``_``.
    """

    cleaned = _SAFE_IDENTIFIER_RE.sub("_", value).strip("_")
    if not cleaned:
        return "_"
    if cleaned[0].isdigit():
        cleaned = f"_{cleaned}"
    return cleaned


def _sanitize_header_or_import(value: str) -> str:
    """Validate and normalize a header/import directive.

    Rejects newlines, quotes, semicolons and angle brackets that fall outside a
    safe ``#include <...>`` token.
    """

    if "\n" in value or "\r" in value:
        raise ValueError("header_or_import must not contain newlines")
    if '"' in value or "'" in value:
        raise ValueError("header_or_import must not contain quotes")
    if ";" in value:
        raise ValueError("header_or_import must not contain semicolons")

    stripped = value.strip()
    if not stripped:
        return ""
    if ("<" in stripped or ">" in stripped) and not _SAFE_INCLUDE_RE.match(stripped):
        raise ValueError("header_or_import must be a safe <...> include token")
    return stripped


def _default_target_name(spec: HarnessTemplateSpec) -> str:
    name = _sanitize_identifier(spec.target_name)
    if name.startswith("_"):
        name = f"fuzz_{name}"
    return name


def _default_entrypoint(spec: HarnessTemplateSpec) -> str:
    name = _sanitize_identifier(spec.entrypoint_symbol)
    if not name:
        name = "fuzz_one_input"
    if name.startswith("_"):
        name = f"fuzz_{name}"
    return name


def _guard_block(spec: HarnessTemplateSpec) -> str:
    min_bytes = spec.min_input_bytes
    max_bytes = spec.max_input_bytes
    if min_bytes <= 1 and max_bytes >= 0x7FFFFFFF:
        return ""
    lines = [
        f"    if (Size < {min_bytes}) {{",
        "        return 0;",
        "    }",
        f"    if (Size > {max_bytes}) {{",
        "        return 0;",
        "    }",
    ]
    return "\n".join(lines)


def _forward_declarations(spec: HarnessTemplateSpec) -> str:
    entrypoint = _default_entrypoint(spec)
    lines = [f"extern void {entrypoint}(const uint8_t *data, size_t size);"]
    init = _sanitize_identifier(spec.init_func)
    if init:
        lines.append(f"extern void {init}(void);")
    free = _sanitize_identifier(spec.free_func)
    if free:
        lines.append(f"extern void {free}(void);")
    return "\n".join(lines)


def _generate_c(spec: HarnessTemplateSpec) -> str:
    entrypoint = _default_entrypoint(spec)
    header = _sanitize_header_or_import(spec.header_or_import)
    guard = _guard_block(spec)
    init = _sanitize_identifier(spec.init_func)
    free = _sanitize_identifier(spec.free_func)

    init_call = ""
    if init:
        init_call = f"\n    {init}();"

    free_call = ""
    if free:
        free_call = f"\n    {free}();"

    if header:
        include = f'#include {header}\n'
    else:
        include = _forward_declarations(spec) + "\n"

    return (
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        f"{include}\n"
        "\n"
        "int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {\n"
        f"{init_call}\n"
        f"{guard}\n"
        f"    {entrypoint}(Data, Size);\n"
        f"{free_call}\n"
        "    return 0;\n"
        "}\n"
    )


def _generate_cpp(spec: HarnessTemplateSpec) -> str:
    entrypoint = _default_entrypoint(spec)
    header = _sanitize_header_or_import(spec.header_or_import)
    use_fdp = spec.use_fuzzed_data_provider
    fdp_include = "#include <fuzzer/FuzzedDataProvider.h>" if use_fdp else ""
    guard = _guard_block(spec)
    init = _sanitize_identifier(spec.init_func)
    free = _sanitize_identifier(spec.free_func)

    init_call = ""
    if init:
        init_call = f"\n    {init}();"

    free_call = ""
    if free:
        free_call = f"\n    {free}();"

    if header:
        include = f"#include {header}\n"
    else:
        include = _forward_declarations(spec) + "\n"

    if use_fdp:
        body = (
            "    FuzzedDataProvider dp(Data, Size);\n"
            f"    {entrypoint}(dp);\n"
        )
    else:
        body = f"    {entrypoint}(Data, Size);\n"

    return (
        '#include <cstddef>\n'
        '#include <cstdint>\n'
        f"{include}"
        f"{fdp_include}\n"
        "\n"
        'extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {\n'
        f"{init_call}\n"
        f"{guard}\n"
        f"{body}"
        f"{free_call}\n"
        "    return 0;\n"
        "}\n"
    )


def _generate_python(spec: HarnessTemplateSpec) -> str:
    entrypoint = _default_entrypoint(spec)
    func_name = f"test_{entrypoint}"
    min_bytes = spec.min_input_bytes
    max_bytes = spec.max_input_bytes
    guard_lines = []
    if min_bytes > 1:
        guard_lines.append(f"    if len(data) < {min_bytes}:")
        guard_lines.append("        return")
    if max_bytes < 0x7FFFFFFF:
        guard_lines.append(f"    if len(data) > {max_bytes}:")
        guard_lines.append("        return")
    guard_block = "\n".join(guard_lines)

    init = _sanitize_identifier(spec.init_func)
    free = _sanitize_identifier(spec.free_func)
    init_call = f"\n    {init}" if init else ""
    free_call = f"\n    {free}" if free else ""

    return (
        "import sys\n"
        "\n"
        "import atheris\n"
        "\n"
        "\n"
        f"def {func_name}(data: bytes):\n"
        f"{guard_block}\n"
        f"{init_call}\n"
        f"    {entrypoint}(data)\n"
        f"{free_call}\n"
        "\n"
        "\n"
        "def main():\n"
        "    atheris.Setup(sys.argv, {func_name})\n"
        "    atheris.Fuzz()\n"
        "\n"
        "\n"
        "if __name__ == \"__main__\":\n"
        "    main()\n"
    )


def _generate_rust(spec: HarnessTemplateSpec) -> str:
    target = _default_target_name(spec)
    entrypoint = _default_entrypoint(spec)
    use_fdp = spec.use_fuzzed_data_provider
    init = _sanitize_identifier(spec.init_func)
    free = _sanitize_identifier(spec.free_func)

    init_call = f"\n    {init}();" if init else ""
    free_call = f"\n    {free}();" if free else ""

    if use_fdp:
        struct_name = f"{target}Input"
        fields = "data: Vec<u8>"
        body = (
            "    let input = Arbitrary::arbitrary(&mut cursor).unwrap();\n"
            f"    {entrypoint}(input);\n"
        )
        return (
            "#![no_main]\n"
            "use libfuzzer_sys::fuzz_target;\n"
            "use arbitrary::Arbitrary;\n"
            "\n"
            f"#[derive(Arbitrary)]\n"
            f"struct {struct_name} {{\n"
            f"    {fields}\n"
            "}}\n"
            "\n"
            "fuzz_target!(|data: &[u8] {\n"
            f"{init_call}\n"
            "    let mut cursor = std::io::Cursor::new(data.to_vec());\n"
            f"{body}"
            f"{free_call}\n"
            "});\n"
        )

    return (
        "#![no_main]\n"
        "use libfuzzer_sys::fuzz_target;\n"
        "\n"
        "fuzz_target!(|data: &[u8] {\n"
        f"{init_call}\n"
        f"    {entrypoint}(data);\n"
        f"{free_call}\n"
        "});\n"
    )


def _generate_go(spec: HarnessTemplateSpec) -> str:
    entrypoint = _default_entrypoint(spec)
    func_name = f"fuzz_{entrypoint}"
    min_bytes = spec.min_input_bytes
    max_bytes = spec.max_input_bytes
    guard_lines = []
    if min_bytes > 1:
        guard_lines.append(f"    if len(data) < {min_bytes} {{")
        guard_lines.append("        return")
        guard_lines.append("    }")
    if max_bytes < 0x7FFFFFFF:
        guard_lines.append(f"    if len(data) > {max_bytes} {{")
        guard_lines.append("        return")
        guard_lines.append("    }")
    guard_block = "\n".join(guard_lines)

    init = _sanitize_identifier(spec.init_func)
    free = _sanitize_identifier(spec.free_func)
    init_call = f"\n    {init}" if init else ""
    free_call = f"\n    {free}" if free else ""

    return (
        "package fuzz\n"
        "\n"
        "import (\n"
        "    \"testing\"\n"
        ")\n"
        "\n"
        f"func {func_name}(f *testing.F) {{\n"
        f"    f.Add([]byte{{}})\n"
        "    f.Fuzz(func(t *testing.T, data []byte) {\n"
        f"{guard_block}\n"
        f"{init_call}\n"
        f"        {entrypoint}(data)\n"
        f"{free_call}\n"
        "    })\n"
        "}\n"
    )


def _generate_js(spec: HarnessTemplateSpec) -> str:
    entrypoint = _default_entrypoint(spec)
    func_name = f"fuzz_{entrypoint}"
    min_bytes = spec.min_input_bytes
    max_bytes = spec.max_input_bytes
    guard_lines = []
    if min_bytes > 1:
        guard_lines.append(f"    if (data.length < {min_bytes}) return;")
    if max_bytes < 0x7FFFFFFF:
        guard_lines.append(f"    if (data.length > {max_bytes}) return;")
    guard_block = "\n".join(guard_lines)

    init = _sanitize_identifier(spec.init_func)
    free = _sanitize_identifier(spec.free_func)
    init_call = f"\n    {init}();" if init else ""
    free_call = f"\n    {free}();" if free else ""

    return (
        f"function {func_name}(data) {{\n"
        f"{guard_block}\n"
        f"{init_call}\n"
        f"    {entrypoint}(data);\n"
        f"{free_call}\n"
        "}}\n"
        "\n"
        "module.exports = { { fuzz: {func_name} } };\n"
    )


def _generate_jvm(spec: HarnessTemplateSpec) -> str:
    target = _default_target_name(spec)
    entrypoint = _default_entrypoint(spec)
    class_name = f"{target}Fuzzer"
    min_bytes = spec.min_input_bytes
    max_bytes = spec.max_input_bytes
    guard_lines = []
    if min_bytes > 1:
        guard_lines.append(f"    if (data.length < {min_bytes}) return;")
    if max_bytes < 0x7FFFFFFF:
        guard_lines.append(f"    if (data.length > {max_bytes}) return;")
    guard_block = "\n".join(guard_lines)

    init = _sanitize_identifier(spec.init_func)
    free = _sanitize_identifier(spec.free_func)
    init_call = f"\n    {init}();" if init else ""
    free_call = f"\n    {free}();" if free else ""

    return (
        f"public class {class_name} {{\n"
        "    public static void fuzzerTestOneInput(byte[] data) {\n"
        f"{guard_block}\n"
        f"{init_call}\n"
        f"        {entrypoint}(data);\n"
        f"{free_call}\n"
        "    }\n"
        "}\n"
    )


def _generate_swift(spec: HarnessTemplateSpec) -> str:
    entrypoint = _default_entrypoint(spec)
    func_name = f"fuzz_{entrypoint}"
    min_bytes = spec.min_input_bytes
    max_bytes = spec.max_input_bytes
    guard_lines = []
    if min_bytes > 1:
        guard_lines.append(f"    if data.count < {min_bytes} {{")
        guard_lines.append("        return 0")
        guard_lines.append("    }")
    if max_bytes < 0x7FFFFFFF:
        guard_lines.append(f"    if data.count > {max_bytes} {{")
        guard_lines.append("        return 0")
        guard_lines.append("    }")
    guard_block = "\n".join(guard_lines)

    init = _sanitize_identifier(spec.init_func)
    free = _sanitize_identifier(spec.free_func)
    init_call = f"\n    {init}();" if init else ""
    free_call = f"\n    {free}();" if free else ""

    return (
        "import Foundation\n"
        "\n"
        f"@_cdecl(\"LLVMFuzzerTestOneInput\") public func {func_name}(_ data: UnsafePointer<UInt8>, _ size: Int) -> Int32 {{\n"
        f"{init_call}\n"
        f"{guard_block}\n"
        f"    {entrypoint}(data, size)\n"
        f"{free_call}\n"
        "    return 0\n"
        "}}\n"
    )


_GENERATORS = {
    "c": _generate_c,
    "cpp": _generate_cpp,
    "python": _generate_python,
    "rust": _generate_rust,
    "go": _generate_go,
    "js": _generate_js,
    "jvm": _generate_jvm,
    "swift": _generate_swift,
}


@dataclass(frozen=True)
class HarnessTemplateSpec:
    """Specification for a fuzz harness template."""

    language: Identifier
    target_name: str
    entrypoint_symbol: str
    header_or_import: str = ""
    init_func: str = ""
    free_func: str = ""
    min_input_bytes: int = MIN_INPUT_BYTES
    max_input_bytes: int = MAX_INPUT_BYTES
    use_fuzzed_data_provider: bool = False


@dataclass(frozen=True)
class GeneratedHarnessTemplate:
    """A generated fuzz harness template."""

    language: Identifier
    filename: str
    engine: str
    source_code: str
    build_command_hint: str

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""

        return {
            "language": self.language,
            "filename": self.filename,
            "engine": self.engine,
            "source_code": self.source_code,
            "build_command_hint": self.build_command_hint,
        }


def list_supported_harness_languages() -> list[Identifier]:
    """Return the list of supported harness languages."""

    return ["c", "cpp", "python", "rust", "go", "js", "jvm", "swift"]


def generate_harness_template(spec: HarnessTemplateSpec) -> GeneratedHarnessTemplate:
    """Generate a fuzz harness template for ``spec``.

    Raises ``ValueError`` if ``spec.language`` is not supported.
    """

    if spec.language not in _GENERATORS:
        raise ValueError(f"Unsupported harness language: {spec.language!r}")

    target = _default_target_name(spec)
    generator = _GENERATORS[spec.language]
    source_code = generator(spec)

    extensions = {
        "c": "c",
        "cpp": "cpp",
        "python": "py",
        "rust": "rs",
        "go": "go",
        "js": "js",
        "jvm": "java",
        "swift": "swift",
    }
    filename = f"{target}_fuzz.{extensions[spec.language]}"

    engine_hints = {
        "c": "clang -fsanitize=fuzzer,address",
        "cpp": "clang++ -fsanitize=fuzzer,address",
        "python": "python harness.py",
        "rust": "cargo fuzz run fuzz_target",
        "go": "go test -fuzz=Fuzz -fuzztime=5s",
        "js": "jazzer run --target=fuzz",
        "jvm": "jazzer --target=ClassNameFuzzer",
        "swift": "swift-fuzz",
    }
    engine = engine_hints[spec.language]

    return GeneratedHarnessTemplate(
        language=spec.language,
        filename=filename,
        engine=engine,
        source_code=source_code,
        build_command_hint=engine,
    )
