"""Static-only tree-sitter-go validator for `testing.F` fuzz harnesses (11 rules)."""

from __future__ import annotations

import re

import tree_sitter_go
from tree_sitter import Language, Node, Parser

from fuzzer_llm.ir.harness_spec import HarnessSpec
from fuzzer_llm.ir.static_checks import StaticAuditReport, StaticCheckStep, ValidationIssue

GO_ALLOWED_FUZZ_TYPES: frozenset[str] = frozenset(
    {
        "string",
        "[]byte",
        "int",
        "int8",
        "int16",
        "int32",
        "rune",
        "int64",
        "uint",
        "uint8",
        "byte",
        "uint16",
        "uint32",
        "uint64",
        "float32",
        "float64",
        "bool",
    }
)

_FORBIDDEN_IMPORTS = ('"os/exec"', '"syscall"', '"math/rand"', '"crypto/rand"')
_FORBIDDEN_CALLS = ("time.Now(", "os.Exit(", "os.RemoveAll(")
_FUZZ_SIG_RE = re.compile(r"f\.Fuzz\s*\(\s*func\s*\(\s*t\s*\*testing\.T\s*(?:,\s*([^)]*))?\)")
_ADD_CALL_START_RE = re.compile(r"\bf\.Add\s*\(")
_STUB_PANIC_TODO_RE = re.compile(r"\bpanic\s*\(\s*\"TODO\"\s*\)")
_STUB_FATAL_NOT_IMPL_RE = re.compile(r"\bt\.Fatal\s*\(\s*\"not implemented\"\s*\)")
_EMPTY_FUZZ_BODY_RE = re.compile(r"f\.Fuzz\s*\(\s*func\s*\([^)]*\)\s*\{\s*\}")


def _iter_f_add_args(code: str) -> list[str]:
    """Extract argument slices for each `f.Add(...)` call using quote-aware balanced parens."""
    results: list[str] = []
    n = len(code)
    for m in _ADD_CALL_START_RE.finditer(code):
        i = m.end()
        start = i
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
            if ch == "`":
                i += 1
                while i < n and code[i] != "`":
                    i += 1
                i += 1
                continue
            if ch == "'":
                i += 1
                while i < n and code[i] != "'":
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
                    results.append(code[start:i])
                    break
            i += 1
    return results


def _go_parse_issues(code: str) -> list[ValidationIssue]:
    parser = Parser(Language(tree_sitter_go.language()))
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


def _check_go_delimiters(code: str) -> ValidationIssue | None:
    """Check balanced `{}` / `()` / `[]` outside strings, raw strings, and comments."""
    pairs = {"}": "{", ")": "(", "]": "["}
    stack: list[str] = []
    i = 0
    n = len(code)
    while i < n:
        ch = code[i]
        nxt = code[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and code[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            i += 2
            while i + 1 < n and not (code[i] == "*" and code[i + 1] == "/"):
                i += 1
            i = min(i + 2, n)
            continue
        if ch == '"':
            i += 1
            while i < n and code[i] != '"':
                if code[i] == "\\":
                    i += 1
                i += 1
            i = min(i + 1, n)
            continue
        if ch == "`":
            i += 1
            while i < n and code[i] != "`":
                i += 1
            i = min(i + 1, n)
            continue
        if ch == "'":
            i += 1
            while i < n and code[i] != "'":
                if code[i] == "\\":
                    i += 1
                i += 1
            i = min(i + 1, n)
            continue
        if ch in "{([":
            stack.append(ch)
        elif ch in "})]":
            if not stack or stack[-1] != pairs[ch]:
                return ValidationIssue(
                    code="unbalanced_delimiters",
                    message=f"Unbalanced delimiter {ch!r} in Go harness source.",
                )
            stack.pop()
        i += 1
    if stack:
        return ValidationIssue(
            code="unbalanced_delimiters",
            message=f"Unclosed delimiter {stack[-1]!r} in Go harness source.",
        )
    return None


def _check_go_stub_body(code: str) -> ValidationIssue | None:
    """Flag placeholder stub bodies that must not pass as clean harnesses."""
    if _STUB_PANIC_TODO_RE.search(code):
        return ValidationIssue(
            code="stub_harness_body",
            message='Placeholder `panic("TODO")` body detected in Go fuzz harness.',
        )
    if _STUB_FATAL_NOT_IMPL_RE.search(code):
        return ValidationIssue(
            code="stub_harness_body",
            message='Placeholder `t.Fatal("not implemented")` body detected in Go fuzz harness.',
        )
    if _EMPTY_FUZZ_BODY_RE.search(code):
        return ValidationIssue(
            code="stub_harness_body",
            message="Empty `f.Fuzz` closure body detected in Go fuzz harness.",
        )
    return None


def _split_go_params(raw: str) -> list[tuple[str, str]]:
    """Parse `a, b string, c []byte` into `[(a, string), (b, string), (c, []byte)]`."""
    parts = [p.strip() for p in raw.split(",") if p.strip()]
    out: list[tuple[str, str]] = []
    pending: list[str] = []
    for part in parts:
        toks = part.split(None, 1)
        if len(toks) == 2:
            for prev in pending:
                out.append((prev, toks[1].strip()))
            pending.clear()
            out.append((toks[0].strip(), toks[1].strip()))
        else:
            pending.append(toks[0].strip())
    return out


def _split_top_level_args(args_str: str) -> list[str]:
    """Split `a, b, c` on top-level commas, honoring (), [], {} and "..." / `...` strings.

    `\"` inside a double-quoted string is treated as an escaped quote, not a delimiter.
    """
    args: list[str] = []
    depth = 0
    current: list[str] = []
    i = 0
    n = len(args_str)
    while i < n:
        ch = args_str[i]
        if ch in "([{":
            depth += 1
            current.append(ch)
        elif ch in ")]}":
            depth -= 1
            current.append(ch)
        elif ch == '"':
            current.append(ch)
            i += 1
            while i < n and args_str[i] != '"':
                if args_str[i] == "\\":
                    if i + 1 < n:
                        current.append(args_str[i])
                        current.append(args_str[i + 1])
                        i += 1
                    else:
                        current.append(args_str[i])
                else:
                    current.append(args_str[i])
                i += 1
            if i < n:
                current.append('"')
        elif ch == "`":
            current.append(ch)
            i += 1
            while i < n and args_str[i] != "`":
                current.append(args_str[i])
                i += 1
            if i < n:
                current.append("`")
        elif ch == "'":
            current.append(ch)
            i += 1
            while i < n and args_str[i] != "'":
                if args_str[i] == "\\":
                    if i + 1 < n:
                        current.append(args_str[i])
                        current.append(args_str[i + 1])
                        i += 1
                    else:
                        current.append(args_str[i])
                else:
                    current.append(args_str[i])
                i += 1
            if i < n:
                current.append("'")
        elif ch == "," and depth == 0:
            args.append("".join(current))
            current = []
        else:
            current.append(ch)
        i += 1
    trailing = "".join(current).strip()
    if trailing:
        args.append(trailing)
    return args


def validate_go_code(spec: HarnessSpec, emitted_code: str) -> StaticAuditReport:
    """Run all static rules for Go `testing.F` harnesses."""
    parse_issues = _go_parse_issues(emitted_code)
    issues: list[ValidationIssue] = []

    # 1. Stub harness body (M126)
    stub_issue = _check_go_stub_body(emitted_code)
    if stub_issue is not None:
        issues.append(stub_issue)

    # 1b. Unbalanced delimiters outside strings/raw strings/comments (M126)
    delim_issue = _check_go_delimiters(emitted_code)
    if delim_issue is not None:
        issues.append(delim_issue)

    # 2. Entrypoint
    has_func = bool(re.search(r"\bfunc\s+Fuzz[A-Z]\w*\s*\(\s*f\s*\*testing\.F\s*\)", emitted_code))
    fuzz_match = _FUZZ_SIG_RE.search(emitted_code)
    if not (has_func and fuzz_match):
        issues.append(
            ValidationIssue(
                code="entrypoint_present",
                message="Go fuzz test must define `func Fuzz<Name>(f *testing.F)` calling `f.Fuzz(func(t *testing.T, ...) { ... })`.",
            )
        )

    # 3. Valid fuzz arg types
    fuzz_params: list[tuple[str, str]] = []
    if fuzz_match and fuzz_match.group(1):
        fuzz_params = _split_go_params(fuzz_match.group(1))
        for pname, ptype in fuzz_params:
            if ptype not in GO_ALLOWED_FUZZ_TYPES:
                issues.append(
                    ValidationIssue(
                        code="valid_fuzz_arg_types",
                        message=f"Fuzz parameter {pname!r} has unsupported Go fuzz type {ptype!r}.",
                    )
                )

    # 4. Forbidden imports
    for imp in _FORBIDDEN_IMPORTS:
        if imp in emitted_code:
            issues.append(
                ValidationIssue(
                    code="forbidden_imports",
                    message=f"Forbidden import {imp} found in Go fuzz harness.",
                )
            )
    if '"net/http/httptest"' in emitted_code and spec.strategy != "mock_isolated":
        issues.append(
            ValidationIssue(
                code="forbidden_imports",
                message='Import "net/http/httptest" requires strategy="mock_isolated".',
            )
        )

    # 5. Forbidden calls
    for call in _FORBIDDEN_CALLS:
        if call in emitted_code:
            issues.append(
                ValidationIssue(
                    code="forbidden_calls",
                    message=f"Forbidden call {call!r} found in Go fuzz harness.",
                )
            )
    if re.search(r"f\.Fuzz\([^{]*\{\s*t\.Skip\(", emitted_code):
        issues.append(
            ValidationIssue(
                code="forbidden_calls",
                message="Unconditional `t.Skip(` at top of `f.Fuzz` closure is forbidden.",
            )
        )
    if re.search(r"\bt\.Skip(?:Now)?\s*\(", emitted_code) and not any(
        i.code == "forbidden_calls" and "t.Skip" in i.message for i in issues
    ):
        issues.append(
            ValidationIssue(
                code="go_skip_in_fuzz",
                message="Avoid t.Skip() inside f.Fuzz; return early instead so libFuzzer/go test keeps fuzzing.",
                severity="warning",
            )
        )

    # 6. Empty recover
    if re.search(r"defer\s+func\s*\(\s*\)\s*\{\s*recover\s*\(\s*\)\s*;?\s*\}\s*\(\s*\)", emitted_code):
        issues.append(
            ValidationIssue(
                code="empty_recover",
                message="Empty `defer func() { recover() }()` swallows panics.",
            )
        )

    # 7. Target called
    target_bare = spec.target_callable.split(".")[-1]
    calls_target = bool(re.search(rf"\b{re.escape(target_bare)}\s*\(", emitted_code))
    if not calls_target:
        issues.append(
            ValidationIssue(
                code="target_not_called",
                message=f"Target callable {spec.target_callable!r} is never called.",
            )
        )

    # 8. Unused fuzz params warning
    body_text = spec.harness_body
    for pname, _ in fuzz_params:
        if pname == "_" or not re.search(rf"\b{re.escape(pname)}\b", body_text):
            issues.append(
                ValidationIssue(
                    code="input_ignored",
                    message=f"Fuzz parameter {pname!r} is unused in harness body.",
                    severity="warning",
                )
            )

    # 9. Seed arity match
    if fuzz_params:
        for raw_args in _iter_f_add_args(emitted_code):
            args_str = raw_args.strip()
            arg_count = len(_split_top_level_args(args_str)) if args_str else 0
            if arg_count != len(fuzz_params):
                issues.append(
                    ValidationIssue(
                        code="seed_arity_match",
                        message=f"`f.Add(...)` has {arg_count} args but `f.Fuzz` expects {len(fuzz_params)}.",
                    )
                )

    # 10. M79 Go deep hardening
    if '"unsafe"' in emitted_code:
        issues.append(
            ValidationIssue(
                code="go_unsafe_import",
                message="The `unsafe` package must not be imported in generated Go fuzz harnesses.",
                severity="error",
            )
        )

    if re.search(r"\bgo\s+func\s*\(", emitted_code):
        issues.append(
            ValidationIssue(
                code="go_goroutine_in_fuzz",
                message="A goroutine (`go func(`) should not be spawned inside a Go fuzz body.",
                severity="warning",
            )
        )

    if (
        re.search(r"\bos\.(?:Open|Create)\s*\(", emitted_code)
        and not ("defer" in emitted_code and "Close()" in emitted_code)
    ):
        issues.append(
            ValidationIssue(
                code="go_missing_defer_close",
                message="`os.Open`/`os.Create` call is missing a matching `defer ... Close()`.",
                severity="warning",
            )
        )

    if re.search(r"\bpanic\s*\(", spec.harness_body):
        issues.append(
            ValidationIssue(
                code="go_panic_in_harness",
                message="`panic(...)` is used inside the Go harness body.",
                severity="warning",
            )
        )

    steps = [
        StaticCheckStep(
            name="tree_sitter_parse",
            status="failed" if parse_issues else "passed",
            tool_used="tree-sitter-go",
            issues=parse_issues,
        ),
        StaticCheckStep(
            name="go_anti_cheat",
            status=(
                "failed"
                if any(i.severity == "error" for i in issues)
                else ("warning" if issues else "passed")
            ),
            tool_used="builtin",
            issues=issues,
        ),
    ]
    err_cnt = sum(1 for s in steps if s.status == "failed")
    warn_cnt = sum(1 for s in steps if s.status == "warning")
    return StaticAuditReport(
        language=spec.language,
        engine=spec.engine,
        overall_status="HARNESS_DEFECT" if err_cnt else ("WARNING_ONLY" if warn_cnt else "CLEAN"),
        steps=steps,
        api_calls=["testing.F", "f.Fuzz"],
        calls_target=calls_target,
        has_assertions=("t.Fatal" in emitted_code or "t.Error" in emitted_code),
        error_count=err_cnt,
        warning_count=warn_cnt,
    )


def validate_go_spec(spec: HarnessSpec) -> StaticAuditReport:
    from fuzzer_llm.backends.go.emitter import render_go_source

    return validate_go_code(spec, render_go_source(spec))
