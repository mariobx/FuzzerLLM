"""Static-only tree-sitter-rust validator (9 rules, zero cargo/build.rs execution)."""

from __future__ import annotations

import re
import tomllib

import tree_sitter_rust
from tree_sitter import Language, Node, Parser

from fuzzer_llm.ir.harness_spec import HarnessSpec
from fuzzer_llm.ir.static_checks import StaticAuditReport, StaticCheckStep, ValidationIssue

RUST_ALLOWED_API: frozenset[str] = frozenset(
    {
        "fuzz_target",
        "Arbitrary",
        "Unstructured",
        "arbitrary",
        "int_in_range",
        "choose",
        "bytes",
        "bytes_raw",
        "arbitrary_len",
        "arbitrary_iter",
        "ratio",
        "is_empty",
        "len",
    }
)

_FORBIDDEN_SUBSTRINGS = (
    "std::process::Command",
    "Command::new",
    "std::fs::remove_dir_all",
    "std::fs::remove_file",
    "std::env::set_var",
    "std::ptr::read_volatile",
)


def _rust_parse_issues(code: str) -> list[ValidationIssue]:
    parser = Parser(Language(tree_sitter_rust.language()))
    tree = parser.parse(code.encode("utf-8"))
    issues: list[ValidationIssue] = []

    def walk(node: Node) -> None:
        if node.type == "ERROR" or node.is_missing:
            issues.append(
                ValidationIssue(
                    code="tree_sitter_parse",
                    message=f"Syntax {node.type} near line {node.start_point[0] + 1}.",
                    line=node.start_point[0] + 1,
                    column=node.start_point[1] + 1,
                )
            )
            if len(issues) >= 10:
                return
        for ch in node.children:
            walk(ch)

    walk(tree.root_node)
    return issues


def _rust_format_arg_mismatch(code: str) -> list[ValidationIssue]:
    """Flag assert!/assert_eq!/panic! calls whose format placeholders exceed
    the number of trailing arguments after the format string literal."""
    issues: list[ValidationIssue] = []
    macro_re = re.compile(r"\b(assert_eq!|assert!|panic!)\s*\(")
    for m in macro_re.finditer(code):
        start = m.end()
        lit = re.search(r'"(?:\\.|[^"\\])*"', code[start:])
        if not lit:
            continue
        fmt = lit.group(0)[1:-1]
        # Count placeholders, ignoring escaped '{{' / '}}'.
        body = re.sub(r"\{\{|\}\}", "", fmt)
        placeholder_count = len(re.findall(r"\{(?::[^}]*)?\}", body))
        if placeholder_count == 0:
            continue
        # Count top-level comma-separated args after the string literal.
        depth = 0
        trailing_args = 0
        for ch in code[start + lit.end() :]:
            if ch in "([{":
                depth += 1
            elif ch == ")" and depth == 0:
                break
            elif ch in ")]}":
                depth -= 1
            elif ch == "," and depth == 0:
                trailing_args += 1
        if placeholder_count > trailing_args:
            issues.append(
                ValidationIssue(
                    code="rust_format_arg_mismatch",
                    message="Format string placeholder count exceeds provided arguments.",
                    line=code.count("\n", 0, m.start()) + 1,
                )
            )
    return issues


def validate_rust_code(
    spec: HarnessSpec,
    emitted_code: str,
    *,
    symbol_has_unsafe: bool = False,
    cargo_toml: str | None = None,
) -> StaticAuditReport:
    """Run all 9 static rules for Rust cargo-fuzz / LibAFL harnesses."""
    is_libafl = spec.engine == "libafl"
    parse_issues = _rust_parse_issues(emitted_code)
    issues: list[ValidationIssue] = []

    # 2 & 9: entrypoint & no_main
    if is_libafl:
        if "pub fn fuzz_one(" not in emitted_code:
            issues.append(
                ValidationIssue(
                    code="entrypoint_present",
                    message="LibAFL scaffold must define `pub fn fuzz_one(input: &[u8])`.",
                )
            )
    else:
        if "fuzz_target!(" not in emitted_code:
            issues.append(
                ValidationIssue(
                    code="entrypoint_present",
                    message="cargo-fuzz harness must invoke `fuzz_target!(|data: &[u8]| { ... });`.",
                )
            )
        if "#![no_main]" not in emitted_code or "libfuzzer_sys::fuzz_target" not in emitted_code:
            issues.append(
                ValidationIssue(
                    code="no_main_fn",
                    message="cargo-fuzz harness must declare `#![no_main]` and `use libfuzzer_sys::fuzz_target;`.",
                )
            )

    # 3. Forbidden constructs
    for marker in _FORBIDDEN_SUBSTRINGS:
        if marker in emitted_code:
            issues.append(
                ValidationIssue(
                    code="forbidden_construct",
                    message=f"Forbidden construct {marker!r} found in Rust harness.",
                )
            )

    # 4. Swallowed panic
    if "catch_unwind" in emitted_code:
        issues.append(
            ValidationIssue(
                code="swallowed_panic",
                message="`catch_unwind` is forbidden in Rust fuzz harnesses.",
            )
        )

    # 4b. cargo-fuzz crate path
    if not is_libafl and bool(re.search(r"\bcrate::", emitted_code)):
        issues.append(
            ValidationIssue(
                code="cargo_fuzz_crate_path",
                message=(
                    "cargo-fuzz targets are a separate crate; use the target crate name "
                    "instead of crate::."
                ),
            )
        )

    # 4c. Format string placeholder / argument mismatch
    issues.extend(_rust_format_arg_mismatch(emitted_code))

    # 4d. Undeclared Unstructured variable `u`
    if re.search(r"(?:&\s*mut\s+u\b|\bu\s*\.\s*(?:arbitrary|int_in_range|choose|bytes|bytes_raw|ratio)\b)", spec.harness_body) and "Unstructured::new(" not in emitted_code:
        issues.append(
            ValidationIssue(
                code="undeclared_unstructured",
                message="Harness uses `u` (Unstructured) without declaring `let mut u = Unstructured::new(data);`.",
            )
        )

    # 5. Unsafe check
    if re.search(r"\bunsafe\s*\{", emitted_code):
        issues.append(
            ValidationIssue(
                code="unsafe_in_harness",
                message="`unsafe { ... }` block present in harness; review manually."
                if symbol_has_unsafe
                else "`unsafe { ... }` is forbidden when target symbol is not marked unsafe.",
                severity="warning" if symbol_has_unsafe else "error",
            )
        )

    # 6. Target called
    target_bare = spec.target_callable.split("::")[-1].split(".")[-1]
    calls_target = bool(re.search(rf"\b{re.escape(target_bare)}\s*\(", emitted_code))
    if not calls_target:
        issues.append(
            ValidationIssue(
                code="target_not_called",
                message=f"Target callable {spec.target_callable!r} is never called.",
            )
        )

    # 7. Input ignored
    if not re.search(r"\b(?:data|input)\b", spec.harness_body) or re.search(
        r"fuzz_target!\(\s*\|\s*_\s*[:|]", emitted_code
    ):
        issues.append(
            ValidationIssue(
                code="input_ignored",
                message="Fuzz input parameter (`data` / `input`) is ignored.",
            )
        )

    # 8. Warn on .unwrap() / .expect()
    if ".unwrap(" in spec.harness_body or ".expect(" in spec.harness_body:
        issues.append(
            ValidationIssue(
                code="forbidden_expect_in_target_setup",
                message="Prefer returning early on Err instead of `.unwrap()`/`.expect()` during input decoding.",
                severity="warning",
            )
        )

    # M78: Rust deep hardening
    if re.search(r"\b(?:mem::forget|Box::leak)\s*\(", emitted_code):
        issues.append(
            ValidationIssue(
                code="rust_mem_leak_api",
                message="`mem::forget` / `Box::leak` can leak memory; prefer returning owned values.",
                severity="warning",
            )
        )

    if ".unwrap_unchecked(" in emitted_code or ".expect_unchecked(" in emitted_code:
        issues.append(
            ValidationIssue(
                code="rust_unchecked_unwrap",
                message="`.unwrap_unchecked()`/`.expect_unchecked()` is unsafe; use checked alternatives.",
                severity="error",
            )
        )

    if re.search(r"\bdata\s*\[", spec.harness_body) and not any(
        k in spec.harness_body for k in (".get(", ".len()", ".is_empty()")
    ):
        issues.append(
            ValidationIssue(
                code="rust_unchecked_index",
                message="Unchecked `data[...]` index can panic; bounds-check with `.get()` / `.len()` / `.is_empty()`.",
                severity="warning",
            )
        )

    if re.search(r"\bfs::write\s*\(", emitted_code) and not any(
        k in emitted_code for k in ("TempDir", "temp_dir")
    ):
        issues.append(
            ValidationIssue(
                code="rust_unsandboxed_fs_write",
                message="`fs::write` outside a sandboxed temp dir can mutate the host filesystem.",
                severity="warning",
            )
        )

    steps = [
        StaticCheckStep(
            name="tree_sitter_parse",
            status="failed" if parse_issues else "passed",
            tool_used="tree-sitter-rust",
            issues=parse_issues,
        ),
        StaticCheckStep(
            name="rust_anti_cheat",
            status=(
                "failed"
                if any(i.severity == "error" for i in issues)
                else ("warning" if issues else "passed")
            ),
            tool_used="builtin",
            issues=issues,
        ),
    ]

    if cargo_toml is not None:
        try:
            tomllib.loads(cargo_toml)
            steps.append(StaticCheckStep(name="rust_cargo_toml_parse", status="passed", tool_used="tomllib"))
        except tomllib.TOMLDecodeError as exc:
            steps.append(
                StaticCheckStep(
                    name="rust_cargo_toml_parse",
                    status="failed",
                    tool_used="tomllib",
                    issues=[ValidationIssue(code="invalid_cargo_toml", message=str(exc))],
                )
            )

    api_calls = sorted({tok for tok in RUST_ALLOWED_API if tok in emitted_code})
    err_cnt = sum(1 for s in steps if s.status == "failed")
    warn_cnt = sum(1 for s in steps if s.status == "warning")
    return StaticAuditReport(
        language=spec.language,
        engine=spec.engine,
        overall_status="HARNESS_DEFECT" if err_cnt else ("WARNING_ONLY" if warn_cnt else "CLEAN"),
        steps=steps,
        api_calls=api_calls,
        calls_target=calls_target,
        has_assertions=("assert" in emitted_code),
        error_count=err_cnt,
        warning_count=warn_cnt,
    )


def validate_rust_spec(spec: HarnessSpec) -> StaticAuditReport:
    from fuzzer_llm.backends.rust.emitter import render_rust_source

    return validate_rust_code(spec, render_rust_source(spec))
