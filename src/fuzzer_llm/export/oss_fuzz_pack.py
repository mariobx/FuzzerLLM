"""OSS-Fuzz pack export: pure string renderers for project.yaml, Dockerfile, build.sh, and summary card."""

from __future__ import annotations

import json
import re
import shlex

_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_NON_ALNUM_RE = re.compile(r"[^A-Za-z0-9]+")

_LANG_MAP: dict[str, str] = {
    "c": "c++",
    "cpp": "c++",
    "python": "python",
    "rust": "rust",
    "go": "go",
    "js": "javascript",
    "ts": "javascript",
    "kotlin": "jvm",
    "swift": "swift",
}

_DOCKER_SUFFIX: dict[str, str] = {
    "c++": "",
    "python": "-python",
    "rust": "-rust",
    "go": "-go",
    "javascript": "-javascript",
    "jvm": "-jvm",
    "swift": "-swift",
}


def _resolve_lang(language: str) -> str:
    return _LANG_MAP.get(language.lower(), language.lower())


def _validate_safe_name(name: str, label: str) -> str:
    if not name or not _SAFE_NAME_RE.fullmatch(name) or ".." in name:
        raise ValueError(f"Invalid {label}: {name!r}")
    return name


def _safe_rel_path(path: str) -> str:
    if not path or "\n" in path or "\r" in path or "\x00" in path:
        raise ValueError(f"Invalid target_rel_path: {path!r}")
    return shlex.quote(path)


def _go_fuzz_func_name(target_name: str) -> str:
    parts = [p for p in _NON_ALNUM_RE.split(target_name) if p]
    camel = "".join(p[:1].upper() + p[1:] for p in parts) or "Target"
    if not camel[0].isalpha() or not camel[0].isupper():
        camel = "Target" + camel
    return f"Fuzz{camel}"


def render_project_yaml(
    language: str,
    *,
    homepage: str = "https://example.com/repo",
    main_repo: str = "https://example.com/repo",
) -> str:
    """Render a project.yaml string for OSS-Fuzz integration."""
    lang = _resolve_lang(language)
    sanitizers = ["address"] if lang in ("go", "jvm") else ["address", "undefined"]
    sanitizers_yaml = "\n".join(f"  - {s}" for s in sanitizers)
    lines: list[str] = [
        "# Auto-generated OSS-Fuzz project.yaml scaffold (static-only, no execution)",
        f"homepage: {json.dumps(homepage)}",
        f"main_repo: {json.dumps(main_repo)}",
        'primary_contact: "security@example.com"',
        "auto_ccs: []",
        "language: " + lang,
        "sanitizers:",
        sanitizers_yaml,
        "  # memory (for c/c++)",
        "fuzzing_engines:",
        "  - libfuzzer",
        "  - afl",
        "  - honggfuzz",
        "",
    ]
    return "\n".join(lines)


def render_dockerfile(language: str, project_name: str = "target") -> str:
    """Render a non-executing OSS-Fuzz Dockerfile scaffold."""
    project_name = _validate_safe_name(project_name, "project_name")
    lang = _resolve_lang(language)
    suffix = _DOCKER_SUFFIX.get(lang, "")
    base_image = f"gcr.io/oss-fuzz-base/base-builder{suffix}"
    lines: list[str] = [
        "# Auto-generated static OSS-Fuzz Dockerfile scaffold",
        f"FROM {base_image}",
        "",
        "# Install minimal build dependencies as needed",
        "# RUN apt-get update && apt-get install -y <packages>",
        "",
        "ENV SRC=/src",
        f"COPY . $SRC/{project_name}",
        f"WORKDIR $SRC/{project_name}",
        "COPY build.sh $SRC/",
        "",
    ]
    return "\n".join(lines)


def render_oss_fuzz_build_sh(
    language: str,
    target_rel_path: str,
    target_name: str,
    *,
    project_name: str | None = None,
) -> str:
    """Render a non-executing build.sh scaffold for the given language."""
    target_name = _validate_safe_name(target_name, "target_name")
    proj = _validate_safe_name(target_name if project_name is None else project_name, "project_name")
    lang = _resolve_lang(language)
    safe_path = _safe_rel_path(target_rel_path)
    header = "#!/bin/bash -eu"
    lines: list[str] = [header, ""]

    if lang == "c++":
        is_c = target_rel_path.endswith(".c") or language.lower() == "c"
        compiler_line = "$CC $CFLAGS \\" if is_c else "$CXX $CXXFLAGS -std=c++17 \\"
        lines += [
            f"# Compile C/C++ fuzz target: {target_name}",
            compiler_line,
            f"    -I$SRC/{proj}/include \\",
            f"    {safe_path} \\",
            "    $LIB_FUZZING_ENGINE \\",
            f"    -o $OUT/{target_name}",
        ]
    elif lang == "python":
        lines += [
            f"# Compile Python fuzz target: {target_name}",
            "compile_python_fuzzer \\",
            f"    {safe_path} \\",
            f"    $OUT/{target_name}",
        ]
    elif lang == "rust":
        lines += [
            f"# Build Rust fuzz target via cargo-fuzz: {target_name}",
            f"cd $SRC/{proj}/fuzz",
            "cargo fuzz build --release",
            f"cp target/x86_64-unknown-linux-gnu/release/{target_name} $OUT/",
        ]
    elif lang == "go":
        go_fn = _go_fuzz_func_name(target_name)
        lines += [
            f"# Compile Go fuzz target: {target_name}",
            "compile_native_go_fuzzer \\",
            "    example.com/fuzz \\",
            f"    {go_fn} \\",
            f"    {target_name}",
        ]
    elif lang == "javascript":
        is_ts = language.lower() == "ts" or target_rel_path.endswith(".ts")
        if is_ts:
            lines += [
                f"# Compile TypeScript fuzz target: {target_name}",
                f"npx tsc --strict --skipLibCheck --target ES2022 --module CommonJS --outDir .fuzz_out {safe_path}",
                "compile_javascript_fuzzer \\",
                f'    ".fuzz_out/$(basename {safe_path} .ts).js" \\',
                f"    $OUT/{target_name}",
            ]
        else:
            lines += [
                f"# Compile JavaScript fuzz target: {target_name}",
                "compile_javascript_fuzzer \\",
                f"    {safe_path} \\",
                f"    $OUT/{target_name}",
            ]
    elif lang == "jvm":
        lines += [
            f"# Compile Kotlin/JVM fuzz target: {target_name}",
            f"kotlinc {safe_path} -cp \"$JAZZER_API_PATH\" -d $OUT/{target_name}.jar",
            f"cat <<'WRAP' > $OUT/{target_name}",
            "#!/bin/bash",
            "this_dir=$(dirname \"$0\")",
            "LD_LIBRARY_PATH=\"$JVM_LD_LIBRARY_PATH\":$this_dir \\",
            f"$this_dir/jazzer_driver --agent_path=$this_dir/jazzer_agent_deploy.jar --cp=$this_dir/{target_name}.jar --target_class=FuzzTarget \"$@\"",
            "WRAP",
            f"chmod +x $OUT/{target_name}",
        ]
    elif lang == "swift":
        lines += [
            f"# Build Swift fuzz target: {target_name}",
            "precompile_swift",
            "swift build -c release $SWIFTFLAGS",
            f"cp .build/release/FuzzTarget $OUT/{target_name}",
        ]
    else:
        lines.append(f"# Unknown language '{lang}' — add custom build steps here.")

    lines += [
        "",
        "# Optional dictionary and seed corpus",
        f"[ -f fuzz.dict ] && cp fuzz.dict $OUT/{target_name}.dict",
        f"[ -d seeds ] && zip -j $OUT/{target_name}_seed_corpus.zip seeds/*",
        "",
    ]
    return "\n".join(lines)


def _ascii_bar(score: float, max_score: float = 25.0, width: int = 10) -> str:
    ratio = score / max_score if max_score > 0 else 0.0
    filled = max(0, min(width, round(ratio * width)))
    return "#" * filled + "." * (width - filled)


def render_summary_card(
    target_id: str,
    language: str,
    engine: str,
    static_status: str,
    oracle_mode: str,
    quality_score: dict | None,
    dict_tokens: list[str],
    seed_count: int,
    constraints_block: str = "",
) -> str:
    """Render a compact Markdown fuzz harness summary card."""
    lines: list[str] = [
        f"# Fuzz Harness Card: {target_id}",
        "",
        f"- **Language:** {language}",
        f"- **Engine:** {engine}",
        f"- **Static Status:** {static_status}",
        f"- **Oracle Mode:** {oracle_mode}",
        f"- **Seeds:** {seed_count}",
        f"- **Dict Tokens:** {len(dict_tokens)}",
    ]

    if quality_score is not None:
        lines += ["", "## Quality Score", ""]
        lines.append("| Dimension | Score | Bar |")
        lines.append("|-----------|-------|-----|")
        dims = [
            ("P1 Oracle", "p1_oracle"),
            ("P2 Protocol", "p2_protocol"),
            ("P3 Bounds", "p3_bounds"),
            ("P4 Adequacy", "p4_adequacy"),
        ]
        for label, key in dims:
            val = float(quality_score.get(key, 0.0))
            lines.append(f"| {label} | {val:.1f} / 25 | `{_ascii_bar(val, 25.0)}` |")
        total = float(quality_score.get("total", 0.0))
        lines.append(f"| **Total** | {total:.1f} / 100 | `{_ascii_bar(total, 100.0)}` |")

        findings = quality_score.get("findings")
        if findings:
            lines += ["", "### Findings", ""]
            for f in findings:
                lines.append(f"- {f}")

    if constraints_block:
        lines += ["", "## Constraints", "", constraints_block]

    lines += ["", "## Dictionary Preview", ""]
    preview = dict_tokens[:16]
    if preview:
        lines.append(" ".join(f"`{t}`" for t in preview))
    else:
        lines.append("_No dictionary tokens._")

    lines += [
        "",
        "---",
        (
            "> **Note:** This bundle is static-only. `./build.sh` and `./run.sh` "
            "are intended for an external sandbox environment."
        ),
        "",
    ]
    return "\n".join(lines)
