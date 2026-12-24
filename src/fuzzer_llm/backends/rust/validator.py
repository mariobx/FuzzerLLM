"""Static-only tree-sitter-rust validator (12 rules, zero cargo/build.rs execution)."""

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


def _split_rust_macro_args(args_str: str) -> list[str]:
    """Split macro invocation arguments on top-level commas, respecting quotes/raw strings/delimiters."""
    args: list[str] = []
    current: list[str] = []
    depth = 0
    i = 0
    n = len(args_str)
    while i < n:
        ch = args_str[i]
        # Raw string literal: r"..." or r#"..."#
        if ch == "r" and i + 1 < n and args_str[i + 1] in ('"', "#"):
            j = i + 1
            while j < n and args_str[j] == "#":
                j += 1
            if j < n and args_str[j] == '"':
                hashes = j - (i + 1)
                close_seq = '"' + "#" * hashes
                current.append(args_str[i : j + 1])
                i = j + 1
                end = args_str.find(close_seq, i)
                if end == -1:
                    current.append(args_str[i:])
                    i = n
                else:
                    current.append(args_str[i : end + len(close_seq)])
                    i = end + len(close_seq)
                continue
        if ch == '"':
            current.append(ch)
            i += 1
            while i < n and args_str[i] != '"':
                if args_str[i] == "\\" and i + 1 < n:
                    current.append(args_str[i : i + 2])
                    i += 2
                else:
                    current.append(args_str[i])
                    i += 1
            if i < n:
                current.append('"')
                i += 1
            continue
        if ch in "([{":
            depth += 1
            current.append(ch)
        elif ch in ")]}":
            depth -= 1
            current.append(ch)
        elif ch == "," and depth == 0:
            args.append("".join(current).strip())
            current = []
        else:
            current.append(ch)
        i += 1
    trailing = "".join(current).strip()
    if trailing:
        args.append(trailing)
    return args


def _rust_extract_string_literal(expr: str) -> str | None:
    s = expr.strip()
    if s.startswith('"') and s.endswith('"') and len(s) >= 2:
        return s[1:-1]
    m = re.fullmatch(r'r(#*)"(.*)"\1', s, re.DOTALL)
    if m:
        return m.group(2)
    return None


def _rust_format_arg_mismatch(code: str) -> list[ValidationIssue]:
    """Flag assert!/assert_eq!/assert_ne!/panic! calls whose format-string argument
    has more positional placeholders than trailing format arguments."""
    issues: list[ValidationIssue] = []
    macro_re = re.compile(r"\b(assert_eq!|assert_ne!|assert!|panic!)\s*\(")
    fmt_arg_index = {
        "panic!": 0,
        "assert!": 1,
        "assert_eq!": 2,
        "assert_ne!": 2,
    }
    n = len(code)
    for m in macro_re.finditer(code):
        macro_name = m.group(1)
        idx_pos = fmt_arg_index[macro_name]
        # Find balanced closing paren for this macro invocation.
        i = m.end()
        depth = 1
        while i < n and depth > 0:
            ch = code[i]
            if ch == '"':
                i += 1
                while i < n and code[i] != '"':
                    if code[i] == "\\" and i + 1 < n:
                        i += 2
                    else:
                        i += 1
                i += 1
                continue
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        if depth != 0:
            continue
        args = _split_rust_macro_args(code[m.end() : i])
        if len(args) <= idx_pos:
            continue
        fmt = _rust_extract_string_literal(args[idx_pos])
        if fmt is None:
            continue
        # Count positional placeholders, ignoring escaped '{{' / '}}' and named captures like {v:?}.
        body = re.sub(r"\{\{|\}\}", "", fmt)
        placeholder_count = len(re.findall(r"\{(?::[^}]*)?\}", body))
        if placeholder_count == 0:
            continue
        trailing_args = len(args) - (idx_pos + 1)
        if placeholder_count > trailing_args:
            issues.append(
                ValidationIssue(
                    code="rust_format_arg_mismatch",
                    message="Format string placeholder count exceeds provided arguments.",
                    line=code.count("\n", 0, m.start()) + 1,
                )
            )
    return issues


def _extract_rust_api_calls(code: str) -> list[str]:
    """Extract real API calls/macros/types used in Rust harness code (ignoring substrings)."""
    # Strip line/block comments and string literals first
    cleaned = re.sub(r"/\*.*?\*/", "", code, flags=re.DOTALL)
    cleaned = re.sub(r"//.*", "", cleaned)
    cleaned = re.sub(r'"(?:\\.|[^"\\])*"', '""', cleaned)
    found: set[str] = set()
    if re.search(r"\bfuzz_target\s*!", cleaned):
        found.add("fuzz_target")
    for type_tok in ("Arbitrary", "Unstructured"):
        if re.search(rf"\b{type_tok}\b", cleaned):
            found.add(type_tok)
    for m in re.finditer(
        r"\.\s*(arbitrary|int_in_range|choose|bytes|bytes_raw|arbitrary_len|arbitrary_iter|ratio|is_empty|len)\s*(?:::\s*<[^>]*>\s*)?\(",
        cleaned,
    ):
        found.add(m.group(1))
    return sorted(found & RUST_ALLOWED_API)


def _rust_check_balanced_delimiters(code: str) -> list[ValidationIssue]:
    """Detect unbalanced braces/parens/brackets outside strings, comments, raw strings, and char literals."""
    issues: list[ValidationIssue] = []
    stack: list[str] = []
    pairs = {"}": "{", ")": "(", "]": "["}
    i = 0
    n = len(code)
    line = 1
    while i < n:
        ch = code[i]
        if ch == "\n":
            line += 1
            i += 1
            continue
        # Line comment
        if ch == "/" and i + 1 < n and code[i + 1] == "/":
            while i < n and code[i] != "\n":
                i += 1
            continue
        # Block comment
        if ch == "/" and i + 1 < n and code[i + 1] == "*":
            i += 2
            while i + 1 < n and not (code[i] == "*" and code[i + 1] == "/"):
                if code[i] == "\n":
                    line += 1
                i += 1
            i += 2
            continue
        # Raw string literal: r"..." or r#"..."#
        if ch == "r" and i + 1 < n and code[i + 1] in ('"', "#"):
            j = i + 1
            while j < n and code[j] == "#":
                j += 1
            if j < n and code[j] == '"':
                hashes = j - (i + 1)
                close_seq = '"' + "#" * hashes
                end = code.find(close_seq, j + 1)
                if end == -1:
                    i = n
                else:
                    i = end + len(close_seq)
                continue
        # Normal string literal
        if ch == '"':
            i += 1
            while i < n and code[i] != '"':
                if code[i] == "\\" and i + 1 < n:
                    i += 2
                else:
                    if code[i] == "\n":
                        line += 1
                    i += 1
            i += 1
            continue
        # Char literal
        if ch == "'":
            i += 1
            while i < n and code[i] != "'":
                if code[i] == "\\" and i + 1 < n:
                    i += 2
                else:
                    if code[i] == "\n":
                        line += 1
                    i += 1
            i += 1
            continue
        if ch in "([{":
            stack.append(ch)
        elif ch in ")]}":
            if not stack or stack[-1] != pairs[ch]:
                issues.append(
                    ValidationIssue(
                        code="unbalanced_delimiters",
                        message=f"Unbalanced delimiter {ch!r} at line {line}.",
                        line=line,
                        column=i + 1,
                    )
                )
                stack.clear()
            else:
                stack.pop()
        i += 1
    if stack:
        issues.append(
            ValidationIssue(
                code="unbalanced_delimiters",
                message=f"Unclosed delimiter {stack[-1]!r} at end of input.",
                line=line,
                column=n,
            )
        )
    return issues


def _rust_check_stub_body(code: str) -> list[ValidationIssue]:
    """Flag todo!(), unimplemented!(), or panic!() placeholder bodies."""
    issues: list[ValidationIssue] = []
    for m in re.finditer(r"\b(?:todo|unimplemented|panic)\s*!\s*\(\s*\)", code):
        issues.append(
            ValidationIssue(
                code="stub_harness_body",
                message="Stub harness body detected (todo!/unimplemented!/panic!()).",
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
    """Run all 12 static rules for Rust cargo-fuzz / LibAFL harnesses."""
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

    # 6. Target called (supports turbofish `parse::<T>(`)
    target_bare = spec.target_callable.split("::")[-1].split(".")[-1]
    calls_target = bool(
        re.search(rf"\b{re.escape(target_bare)}(?:\s*::\s*<[^>]*>)?\s*\(", emitted_code)
    )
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

    # 10. Unbalanced delimiters
    issues.extend(_rust_check_balanced_delimiters(emitted_code))

    # 11. Stub harness body
    issues.extend(_rust_check_stub_body(emitted_code))

    # 12. Arbitrary/Unstructured import check
    if re.search(r"\b(?:Arbitrary|Unstructured)\b", emitted_code) and "arbitrary" not in emitted_code:
        issues.append(
            ValidationIssue(
                code="missing_arbitrary_import",
                message="Harness uses Arbitrary/Unstructured but does not import `arbitrary`.",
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

    api_calls = _extract_rust_api_calls(emitted_code)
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
