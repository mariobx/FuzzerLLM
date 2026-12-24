from __future__ import annotations

import textwrap
from typing import Any

from fuzzer_llm.backends.base import EmittedFile
from fuzzer_llm.ir.harness_spec import HarnessSpec


def render_swift_source(spec: HarnessSpec) -> str:
    lines = ["import Foundation"]

    if spec.target_import_or_header:
        target = spec.target_import_or_header
        if ".." not in target and "/" not in target:
            if target.startswith("import "):
                target = target[7:].strip()
            lines.append(f"import {target}")

    for imp in spec.extra_imports:
        if ".." not in imp and "/" not in imp:
            cleaned = imp[7:].strip() if imp.startswith("import ") else imp.strip()
            lines.append(f"import {cleaned}")

    if spec.helper_code.strip():
        lines.append(textwrap.dedent(spec.helper_code))

    body = textwrap.indent(textwrap.dedent(spec.harness_body), "    ")

    # Check if last non-empty line is return 0 to avoid duplication
    body_lines = [line for line in body.splitlines() if line.strip()]
    if body_lines and body_lines[-1].strip() == "return 0":
        body_content = body
    else:
        body_content = f"{body}\n    return 0"

    harness_template = f"""@_cdecl("LLVMFuzzerTestOneInput")
public func LLVMFuzzerTestOneInput(_ data: UnsafePointer<UInt8>, _ size: Int) -> CInt {{
    guard size > 0 else {{ return 0 }}
{body_content}
}}"""
    lines.append(harness_template)
    return "\n".join(lines)


def emit_swift_files(
    spec: HarnessSpec, symbol: Any, usage_snippets: list[Any]
) -> list[EmittedFile]:
    source = render_swift_source(spec)

    package_swift = textwrap.dedent("""\
        // swift-tools-version: 5.9
        import PackageDescription

        let package = Package(
            name: "FuzzTarget",
            targets: [
                .executableTarget(
                    name: "FuzzTarget",
                    path: "."
                ),
            ]
        )
    """)

    build_sh = textwrap.dedent("""\
        #!/bin/bash -eu
        precompile_swift
        swift build -c release $SWIFTFLAGS
        cp .build/release/FuzzTarget "$OUT/FuzzTarget"
    """)

    run_sh = textwrap.dedent("""\
        #!/bin/bash -eu
        echo "Running FuzzTarget..."
        ./FuzzTarget seeds/
    """)

    return [
        EmittedFile(rel_path="FuzzTarget.swift", content=source, executable=False),
        EmittedFile(rel_path="Package.swift", content=package_swift, executable=False),
        EmittedFile(rel_path="build.sh", content=build_sh, executable=True),
        EmittedFile(rel_path="run.sh", content=run_sh, executable=True),
    ]
