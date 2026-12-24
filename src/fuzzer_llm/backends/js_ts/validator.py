"""Static-only tree-sitter validator for Jazzer.js JS/TS harnesses (10 rules)."""

from __future__ import annotations

import re

import tree_sitter_javascript
import tree_sitter_typescript
from tree_sitter import Language, Node, Parser

from fuzzer_llm.ir.harness_spec import HarnessSpec
from fuzzer_llm.ir.static_checks import StaticAuditReport, StaticCheckStep, ValidationIssue

# Verified Jazzer.js/core FuzzedDataProvider allowlist (@jazzer.js/core methods).
JS_VALID_FDP_METHODS: frozenset[str] = frozenset(
    {
        "consumeBoolean",
        "consumeIntegral",
        "consumeIntegralInRange",
        "consumeNumber",
        "consumeNumberInRange",
        "consumeString",
        "consumeRemainingAsString",
        "consumeBytes",
        "consumeRemainingAsBytes",
        "pickValue",
        "remainingBytes",
    }
)

_FORBIDDEN_MARKERS = (
    "child_process",
    "eval(",
    "new Function(",
    "process.exit(",
    "fs.rmSync(",
    "fs.unlinkSync(",
    "vm.runInNewContext(",
)
_FDP_CALL_RE = re.compile(r"\b(?:fdp|provider)\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(")
_EMPTY_CATCH_RE = re.compile(r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}")


def _js_ts_parse_issues(code: str, is_ts: bool) -> list[ValidationIssue]:
    lang_ptr = (
        tree_sitter_typescript.language_typescript()
        if is_ts
        else tree_sitter_javascript.language()
    )
    parser = Parser(Language(lang_ptr))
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


def _check_balanced_delimiters(code: str) -> list[ValidationIssue]:
    """Check balanced {} and () outside strings, template literals, and comments."""
    issues: list[ValidationIssue] = []
    stack: list[str] = []
    i = 0
    n = len(code)
    while i < n:
        ch = code[i]
        nxt = code[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            i = code.find("\n", i)
            if i == -1:
                break
            continue
        if ch == "/" and nxt == "*":
            end = code.find("*/", i + 2)
            i = n if end == -1 else end + 2
            continue
        if ch in ("'", '"'):
            quote = ch
            i += 1
            while i < n:
                if code[i] == "\\":
                    i += 2
                    continue
                if code[i] == quote:
                    i += 1
                    break
                i += 1
            continue
        if ch == "`":
            i += 1
            while i < n:
                if code[i] == "\\":
                    i += 2
                    continue
                if code[i] == "`":
                    i += 1
                    break
                i += 1
            continue
        if ch in "({":
            stack.append(ch)
        elif ch in ")}":
            if not stack:
                issues.append(
                    ValidationIssue(
                        code="unbalanced_delimiters",
                        message=f"Unbalanced {ch!r} at line {code.count(chr(10), 0, i).count(chr(10)) + 1}.",
                        line=code.count("\n", 0, i) + 1,
                        column=i - (code.rfind("\n", 0, i) + 1) + 1,
                    )
                )
                if len(issues) >= 10:
                    return issues
            else:
                opener = stack.pop()
                if (opener == "{" and ch != "}") or (opener == "(" and ch != ")"):
                    issues.append(
                        ValidationIssue(
                            code="unbalanced_delimiters",
                            message=f"Mismatched {opener!r} and {ch!r} at line {code.count(chr(10), 0, i).count(chr(10)) + 1}.",
                            line=code.count("\n", 0, i) + 1,
                            column=i - (code.rfind("\n", 0, i) + 1) + 1,
                        )
                    )
                    if len(issues) >= 10:
                        return issues
        i += 1
    if stack:
        opener = stack[-1]
        issues.append(
            ValidationIssue(
                code="unbalanced_delimiters",
                message=f"Unclosed {opener!r} at end of file.",
                line=n,
                column=0,
            )
        )
    return issues


def _check_stub_harness_body(code: str) -> list[ValidationIssue]:
    """Flag placeholder bodies that never actually exercise the target."""
    issues: list[ValidationIssue] = []
    patterns = (
        r'\bthrow\s+new\s+Error\s*\(\s*["\'](?:TODO|not implemented|Not implemented)["\']\s*\)',
        r'\bthrow\s+new\s+Error\s*\(\s*["\'][^"\']*TODO[^"\']*["\']\s*\)',
        r'\bnot\s+implemented\b',
    )
    for pat in patterns:
        if re.search(pat, code):
            issues.append(
                ValidationIssue(
                    code="stub_harness_body",
                    message="Placeholder or stub body detected; harness must contain real logic.",
                )
            )
            break
    return issues


def validate_js_ts_code(spec: HarnessSpec, emitted_code: str) -> StaticAuditReport:
    """Run all 10 static anti-cheat & safety rules on emitted JS/TS Jazzer.js source."""
    is_ts = spec.language == "ts"
    parse_issues = _js_ts_parse_issues(emitted_code, is_ts)
    issues: list[ValidationIssue] = []

    # 2. Entrypoint
    has_entry = bool(
        re.search(
            r"(?:module\.exports\.fuzz\s*=\s*(?:async\s+)?function|export\s+(?:async\s+)?function\s+fuzz)\s*\(",
            emitted_code,
        )
    )
    if not has_entry:
        issues.append(
            ValidationIssue(
                code="entrypoint_present",
                message="Harness must export `module.exports.fuzz = function (data)` or `export function fuzz(data)`.",
            )
        )

    # 3. Forbidden constructs
    for marker in _FORBIDDEN_MARKERS:
        if marker in emitted_code:
            issues.append(
                ValidationIssue(
                    code="forbidden_construct",
                    message=f"Forbidden construct {marker!r} found.",
                )
            )

    # 4. Swallowed catch
    if _EMPTY_CATCH_RE.search(emitted_code):
        issues.append(
            ValidationIssue(
                code="swallowed_catch",
                message="Empty `catch {}` block swallows errors/crashes.",
            )
        )

    # 5. Target called
    target_bare = spec.target_callable.split(".")[-1]
    calls_target = bool(re.search(rf"\b{re.escape(target_bare)}\s*\(", emitted_code))
    if not calls_target:
        issues.append(
            ValidationIssue(
                code="target_not_called",
                message=f"Target callable {spec.target_callable!r} is never called.",
            )
        )

    # 6. Input ignored
    if not re.search(r"\bdata\b", spec.harness_body):
        issues.append(
            ValidationIssue(
                code="input_ignored",
                message="Fuzz input parameter `data` is unused in harness_body.",
            )
        )

    # 7. FDP method allowlist
    api_calls: list[str] = []
    for m in _FDP_CALL_RE.finditer(emitted_code):
        method = m.group(1)
        if method not in JS_VALID_FDP_METHODS:
            issues.append(
                ValidationIssue(
                    code="invalid_fdp_method",
                    message=f"Jazzer.js FuzzedDataProvider method {method!r} is not in verified allowlist.",
                )
            )
        else:
            api_calls.append(method)

    # 7b. Jazzer.js consumeIntegral(maxBytes) takes exactly 1 argument
    if re.search(r"\b(?:fdp|provider)\s*\.\s*consumeIntegral\s*\([^,)]+,", emitted_code):
        issues.append(
            ValidationIssue(
                code="jazzer_wrong_arity",
                message="Jazzer.js consumeIntegral(maxBytes) takes 1 argument; use consumeIntegralInRange(min, max) for bounded integers.",
            )
        )

    # 8. Async unawaited warning
    if spec.strategy == "async_coroutine" and not re.search(
        rf"\b(?:await|return)\s+[^\n;]*\b{re.escape(target_bare)}\s*\(", emitted_code
    ):
        issues.append(
            ValidationIssue(
                code="async_unawaited",
                message="Async fuzz target should `await` or `return` the target call.",
                severity="warning",
            )
        )

    # M80 (JS) & M81 (TS) deep hardening
    if "__proto__" in emitted_code or "constructor.prototype" in emitted_code:
        issues.append(
            ValidationIssue(
                code="js_prototype_pollution_risk",
                message="Code may write to `__proto__`/`constructor.prototype`, risking prototype pollution.",
                severity="warning",
            )
        )
    if "Buffer.allocUnsafe(" in emitted_code:
        issues.append(
            ValidationIssue(
                code="js_buffer_alloc_unsafe",
                message="`Buffer.allocUnsafe()` allocates uninitialized memory; use `Buffer.alloc()`.",
                severity="warning",
            )
        )
    if re.search(r"\bfs\.writeFile(?:Sync)?\s*\(", emitted_code) and not any(
        k in emitted_code for k in ("mkdtemp", "tmpdir")
    ):
        issues.append(
            ValidationIssue(
                code="js_unsandboxed_write",
                message="Unsandboxed `fs.writeFile`/`fs.writeFileSync` to arbitrary path; prefer a temp dir (`mkdtemp`/`tmpdir`).",
                severity="warning",
            )
        )
    if (
        ("data.toString(" in spec.harness_body or "consumeRemainingAsString(" in spec.harness_body)
        and "data.length" not in spec.harness_body
    ):
        issues.append(
            ValidationIssue(
                code="js_unbounded_length_guard",
                message="Unbounded decode of `data` without checking length; guard against unbounded allocations.",
                severity="warning",
            )
        )
    if is_ts:
        if "@ts-ignore" in emitted_code or "@ts-nocheck" in emitted_code:
            issues.append(
                ValidationIssue(
                    code="ts_ignore_directive",
                    message="Type suppression directive (`@ts-ignore`/`@ts-nocheck`) disables type checking.",
                    severity="warning",
                )
            )
        if re.search(r"\bas\s+unknown\s+as\b", emitted_code):
            issues.append(
                ValidationIssue(
                    code="ts_double_cast_unknown",
                    message="Double cast through `unknown` can hide type errors; narrow explicitly instead.",
                    severity="warning",
                )
            )
        if re.search(r"""from\s+['"]\.[^'"]*\.ts['"]""", emitted_code):
            issues.append(
                ValidationIssue(
                    code="ts_explicit_extension_import",
                    message="Import with explicit `.ts` extension may break bundlers/TS config; omit the extension.",
                    severity="warning",
                )
            )
        if len(re.findall(r":\s*any\b", emitted_code)) >= 3:
            issues.append(
                ValidationIssue(
                    code="ts_excessive_any",
                    message="Excessive `any` usage (>=3); prefer concrete types to preserve type safety.",
                    severity="warning",
                )
            )

    # 9. Stub harness body detection
    issues.extend(_check_stub_harness_body(emitted_code))

    # 10. Balanced delimiters check
    issues.extend(_check_balanced_delimiters(emitted_code))

    steps = [
        StaticCheckStep(
            name="tree_sitter_parse",
            status="failed" if parse_issues else "passed",
            tool_used="tree-sitter-typescript" if is_ts else "tree-sitter-javascript",
            issues=parse_issues,
        ),
        StaticCheckStep(
            name="js_ts_anti_cheat",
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
        api_calls=sorted(set(api_calls)),
        calls_target=calls_target,
        has_assertions=("assert" in emitted_code),
        error_count=err_cnt,
        warning_count=warn_cnt,
    )


def validate_js_ts_spec(spec: HarnessSpec) -> StaticAuditReport:
    from fuzzer_llm.backends.js_ts.emitter import render_js_ts_source

    return validate_js_ts_code(spec, render_js_ts_source(spec))
