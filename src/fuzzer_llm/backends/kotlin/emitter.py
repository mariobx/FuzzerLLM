from __future__ import annotations

import textwrap
from typing import Any

from fuzzer_llm.backends.base import EmittedFile
from fuzzer_llm.ir.harness_spec import HarnessSpec


def _clean_import(imp: str) -> str:
    """Strip a leading ``import`` keyword and surrounding whitespace."""
    cleaned = imp.strip()
    if cleaned.lower().startswith("import "):
        cleaned = cleaned[len("import "):].strip()
    return cleaned


def render_kotlin_source(spec: HarnessSpec) -> str:
    """Render a complete Kotlin Jazzer fuzz target from a harness spec."""
    lines: list[str] = []

    lines.append("import com.code_intelligence.jazzer.api.FuzzedDataProvider")

    target_import = getattr(spec, "target_import_or_header", None) or ""
    if target_import.strip():
        target_import = target_import.strip()
        if ".." not in target_import and "/" not in target_import:
            if not (
                target_import.endswith(".*")
                or target_import[-1].isupper()
            ):
                # Not a wildcard or a class name: emit verbatim with prefix.
                lines.append(f"import {target_import}")
            else:
                lines.append(f"import {target_import}")

    for imp in getattr(spec, "extra_imports", []) or []:
        if ".." in imp or "/" in imp:
            continue
        cleaned = _clean_import(imp)
        if cleaned:
            lines.append(f"import {cleaned}")

    helper_code = getattr(spec, "helper_code", "") or ""
    if helper_code.strip():
        lines.append("")
        lines.append(textwrap.dedent(helper_code).rstrip())

    body_lines = textwrap.dedent(getattr(spec, "harness_body", "") or "").splitlines()
    indented = "\n".join(f"        {line}" for line in body_lines)

    lines.append("")
    source = (
        "\n".join(lines)
        + "\n\n"
        + "object FuzzTarget {\n"
        + "    @JvmStatic\n"
        + "    fun fuzzerTestOneInput(data: FuzzedDataProvider) {\n"
        + f"{indented}\n"
        + "    }\n"
        + "}\n"
    )
    return source


def emit_kotlin_files(
    spec: HarnessSpec,
    symbol: Any,
    usage_snippets: list[Any],
) -> list[EmittedFile]:
    """Emit the Kotlin fuzz target, build script, and run script."""
    build_sh = textwrap.dedent(
        """\
        #!/bin/bash -eu

        # OSS-Fuzz build script for the JVM (Kotlin) fuzz target.
        # https://google.github.io OSS-Fuzz docs for JVM targets.

        # Compile the fuzz target into a jar, linking against the Jazzer API.
        kotlinc FuzzTarget.kt -cp "$JAZZER_API_PATH" -d $OUT/FuzzTarget.jar

        # Write an executable wrapper script that launches the Jazzer driver
        # with the deployed agent and the compiled fuzz target on the classpath.
        cat <<'EOF' > $OUT/FuzzTarget
        #!/bin/bash
        this_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
        exec "$this_dir/jazzer_driver" \\
          --agent_path="$this_dir/jazzer_agent_deploy.jar" \\
          --cp="$this_dir/FuzzTarget.jar" \\
          --target_class=FuzzTarget "$@"
        EOF
        chmod +x $OUT/FuzzTarget
        """
    )

    run_sh = textwrap.dedent(
        """\
        # Run the compiled fuzz target against the seeds corpus directory.
        jazzer_driver --cp=FuzzTarget.jar --target_class=FuzzTarget seeds/
        """
    )

    return [
        EmittedFile(
            rel_path="FuzzTarget.kt",
            content=render_kotlin_source(spec),
            executable=False,
        ),
        EmittedFile(
            rel_path="build.sh",
            content=build_sh,
            executable=True,
        ),
        EmittedFile(
            rel_path="run.sh",
            content=run_sh,
            executable=True,
        ),
    ]
