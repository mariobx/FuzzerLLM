import json
import shutil
import subprocess
from pathlib import Path

import pytest

from fuzzer_llm.export.harness_template_bank import (
    HarnessLanguage,
    HarnessTemplateSpec,
    generate_harness_template,
    list_supported_harness_languages,
)

Identifier = HarnessLanguage


def _require_clang(binary: str) -> None:
    if shutil.which(binary) is None:
        pytest.skip(f"'{binary}' not available in PATH")


def test_all_eight_languages_generate_valid_templates_and_live_compile(tmp_path: Path) -> None:
    languages = list_supported_harness_languages()
    assert len(languages) == 8, "expected exactly 8 supported harness languages"

    for language in languages:
        assert isinstance(language, str)
        assert language

        spec = HarnessTemplateSpec(
            language=language,
            target_name="target",
            entrypoint_symbol="fuzz_target",
            header_or_import="",
            init_func="",
            free_func="",
            min_input_bytes=1,
            max_input_bytes=1024,
            use_fuzzed_data_provider=False,
        )

        template = generate_harness_template(spec)

        assert template.language == language
        assert template.filename
        assert template.engine
        assert template.build_command_hint
        assert template.source_code.strip(), "source_code must be non-empty"

        as_dict = template.to_dict()
        assert as_dict["language"] == language
        assert as_dict["filename"] == template.filename
        assert as_dict["engine"] == template.engine
        assert as_dict["source_code"] == template.source_code
        assert as_dict["build_command_hint"] == template.build_command_hint

        json.dumps(as_dict)

        if language == "python":
            compile(template.source_code, template.filename, "exec")
        elif language == "c":
            _require_clang("clang")
            source_file = tmp_path / template.filename
            source_file.write_text(template.source_code, encoding="utf-8")
            _write_local_stub_header(tmp_path, "target.h", "c")
            result = subprocess.run(
                [
                    "clang",
                    "-std=c11",
                    "-Wall",
                    "-Wextra",
                    "-c",
                    str(source_file),
                    "-o",
                    str(tmp_path / f"{language}_out.o"),
                ],
                capture_output=True,
                text=True,
            )
            assert result.returncode == 0, f"C compile failed:\n{result.stdout}\n{result.stderr}"
        elif language == "cpp":
            _require_clang("clang++")
            source_file = tmp_path / template.filename
            source_file.write_text(template.source_code, encoding="utf-8")
            _write_local_stub_header(tmp_path, "target.h", "cpp")
            result = subprocess.run(
                [
                    "clang++",
                    "-std=c++17",
                    "-Wall",
                    "-Wextra",
                    "-c",
                    str(source_file),
                    "-o",
                    str(tmp_path / f"{language}_out.o"),
                ],
                capture_output=True,
                text=True,
            )
            assert result.returncode == 0, f"C++ compile failed:\n{result.stdout}\n{result.stderr}"

    with pytest.raises(ValueError):
        generate_harness_template(
            HarnessTemplateSpec(
                language="cobol",  # type: ignore[arg-type]
                target_name="target",
                entrypoint_symbol="fuzz_target",
            )
        )


def _write_local_stub_header(directory: Path, name: str, language: str) -> None:
    """Provide a minimal local header so the harness's own #include resolves.

    The generated harness does not depend on any *external* header; this stub
    only exists so the standalone compile proof can locate the header the
    template itself references.
    """
    if language == "cpp":
        body = (
            "#ifndef TARGET_H\n"
            "#define TARGET_H\n"
            "#endif\n"
        )
    else:
        body = (
            "#ifndef TARGET_H\n"
            "#define TARGET_H\n"
            "\n"
            "#endif\n"
        )
    (directory / name).write_text(body, encoding="utf-8")


def test_identifier_sanitization_blocks_code_injection() -> None:
    malicious_entrypoint = 'foo(); system("id"); //'

    c_spec = HarnessTemplateSpec(
        language="c",
        target_name="target",
        entrypoint_symbol=malicious_entrypoint,
    )
    c_template = generate_harness_template(c_spec)
    assert 'system("id")' not in c_template.source_code

    py_spec = HarnessTemplateSpec(
        language="python",
        target_name="target",
        entrypoint_symbol=malicious_entrypoint,
    )
    py_template = generate_harness_template(py_spec)
    assert 'system("id")' not in py_template.source_code
