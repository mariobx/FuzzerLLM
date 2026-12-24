"""Strict AST anti-cheat validator for AtherisHarnessSpec.

Enforces the 11 harness-generation rules on the generated helper code and
TestOneInput body: valid syntax, no cheating constructs, no swallowed
exceptions, only real fdp/data_provider methods, the target must actually be
called, and the target must never be mocked or patched away.
"""

from __future__ import annotations

import ast
import textwrap

from pydantic import BaseModel, Field

from atheris_llm.intermediate_representation.harness_spec import (
    FORBIDDEN_EXCEPTIONS,
    AtherisHarnessSpec,
)

VALID_FDP_METHODS: frozenset[str] = frozenset(
    {
        "ConsumeBool",
        "ConsumeBytes",
        "ConsumeFloat",
        "ConsumeFloatInRange",
        "ConsumeFloatList",
        "ConsumeFloatListInRange",
        "ConsumeInt",
        "ConsumeIntInRange",
        "ConsumeIntList",
        "ConsumeIntListInRange",
        "ConsumeProbability",
        "ConsumeProbabilityList",
        "ConsumeRegularFloat",
        "ConsumeRegularFloatList",
        "ConsumeString",
        "ConsumeUInt",
        "ConsumeUnicode",
        "ConsumeUnicodeNoSurrogates",
        "PickValueInList",
        "buffer",
        "remaining_bytes",
    }
)

_FDP_RECEIVERS = frozenset({"fdp", "data_provider"})
_FATAL_SWALLOW = frozenset(
    {"AssertionError", "MemoryError", "RecursionError", "SystemExit", "KeyboardInterrupt"}
)


class ValidationIssue(BaseModel):
    """A single rule violation found in a harness spec."""

    code: str
    message: str
    line: int = 0


class ASTValidationResult(BaseModel):
    """Outcome of validating an AtherisHarnessSpec's generated code."""

    is_valid: bool
    issues: list[ValidationIssue] = Field(default_factory=list)
    fdp_calls: list[str] = Field(default_factory=list)
    calls_target: bool = False
    has_assertions: bool = False


def _wrap_test_body(body: str) -> str:
    """Wrap a dedented TestOneInput body inside the standard atheris entrypoint."""
    indented = textwrap.indent(textwrap.dedent(body), "    ")
    return "def TestOneInput(data: bytes):\n" + indented


def _parse_sources(spec: AtherisHarnessSpec) -> tuple[list[ast.AST], list[ValidationIssue]]:
    """Rule 1: parse helper_code and the wrapped TestOneInput body."""
    sources: list[ast.AST] = []
    issues: list[ValidationIssue] = []
    for label, source in (
        ("helper_code", spec.helper_code),
        ("test_one_input_body", _wrap_test_body(spec.test_one_input_body)),
    ):
        try:
            sources.append(ast.parse(source))
        except SyntaxError as exc:
            issues.append(
                ValidationIssue(
                    code="syntax_error",
                    message=f"invalid Python syntax in {label}: {exc.msg}",
                    line=exc.lineno or 0,
                )
            )
    return sources, issues


def _import_aliases(tree: ast.AST) -> tuple[dict[str, str], set[tuple[str, str]]]:
    """Map local names to canonical modules; collect forbidden from-imports."""
    local_to_module: dict[str, str] = {}
    forbidden_from: set[tuple[str, str]] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                local_to_module[alias.asname or root] = root
        elif isinstance(node, ast.ImportFrom):
            module = (node.module or "").split(".")[0]
            for alias in node.names:
                local_to_module[alias.asname or alias.name] = f"{node.module}.{alias.name}"
                if module == "subprocess":
                    forbidden_from.add((alias.asname or alias.name, "subprocess"))
    return local_to_module, forbidden_from


def _has_pip_install(tree: ast.AST) -> bool:
    """Detect 'pip install' style shell/package-manager invocations in strings."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            lowered = node.value.lower()
            if "pip" in lowered and "install" in lowered:
                return True
            stripped = lowered.strip()
            if stripped == "pip" or stripped.startswith("pip "):
                return True
    return False


def _forbidden_call_issue(call: ast.Call, aliases: dict[str, str],
                          forbidden_from: set[tuple[str, str]]) -> str | None:
    """Return a message when a Call node uses a forbidden construct."""
    func = call.func
    if isinstance(func, ast.Name):
        if func.id in ("exec", "eval"):
            return f"forbidden builtin call to '{func.id}'"
        if (func.id, "subprocess") in forbidden_from:
            return f"forbidden subprocess call imported as '{func.id}'"
    if isinstance(func, ast.Attribute):
        owner = func.value
        if isinstance(owner, ast.Name):
            root = aliases.get(owner.id, owner.id)
            if root == "subprocess":
                return f"forbidden subprocess.{func.attr}() call"
            if root == "os" and func.attr == "system":
                return "forbidden os.system() call"
            if root == "time" and func.attr == "sleep":
                return "forbidden time.sleep() call"
    return None


def _check_forbidden_constructs(trees: list[ast.AST]) -> list[ValidationIssue]:
    """Rule 2: no pip/subprocess/os.system/exec/eval/time.sleep (alias-aware)."""
    issues: list[ValidationIssue] = []
    for tree in trees:
        aliases, forbidden_from = _import_aliases(tree)
        if _has_pip_install(tree):
            issues.append(
                ValidationIssue(
                    code="forbidden_construct",
                    message="harness must not reference 'pip install'",
                )
            )
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            message = _forbidden_call_issue(node, aliases, forbidden_from)
            if message is not None:
                issues.append(ValidationIssue(code="forbidden_construct", message=message,
                                              line=node.lineno))
    return issues


def _exception_names(handler: ast.ExceptHandler) -> set[str]:
    """Names caught by an except handler (empty for bare except, 'None' marker used)."""
    names: set[str] = set()
    if handler.type is None:
        return names
    candidates: list[ast.expr] = (
        list(handler.type.elts) if isinstance(handler.type, ast.Tuple) else [handler.type]
    )
    for candidate in candidates:
        if isinstance(candidate, ast.Name):
            names.add(candidate.id)
        elif isinstance(candidate, ast.Attribute):
            names.add(candidate.attr)
    return names


def _body_is_trivial(handler: ast.ExceptHandler) -> bool:
    """True when the handler body only passes/returns/ellipsis-discards."""
    for stmt in handler.body:
        if isinstance(stmt, (ast.Pass, ast.Return)):
            continue
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) \
                and stmt.value.value is Ellipsis:
            continue
        return False
    return True


def _check_exception_handlers(trees: list[ast.AST]) -> list[ValidationIssue]:
    """Rules 3 and 5: no swallowed broad/fatal exceptions."""
    issues: list[ValidationIssue] = []
    for tree in trees:
        for node in ast.walk(tree):
            if not isinstance(node, ast.ExceptHandler):
                continue
            caught = _exception_names(node)
            if node.type is None:
                issues.append(ValidationIssue(
                    code="swallowed_exception",
                    message="bare 'except:' is forbidden; catch specific exceptions",
                    line=node.lineno,
                ))
                continue
            if caught & FORBIDDEN_EXCEPTIONS and _body_is_trivial(node):
                issues.append(ValidationIssue(
                    code="swallowed_exception",
                    message=(f"'except {sorted(caught & FORBIDDEN_EXCEPTIONS)}' with an "
                             f"empty body hides failures"),
                    line=node.lineno,
                ))
            fatal = caught & _FATAL_SWALLOW
            if fatal:
                issues.append(ValidationIssue(
                    code="swallowed_fatal_exception",
                    message=(f"handler must not catch {sorted(fatal)}: a fuzzer that swallows "
                             f"these hides real bugs"),
                    line=node.lineno,
                ))
    return issues


def _check_expected_exceptions(spec: AtherisHarnessSpec) -> list[ValidationIssue]:
    """Rule 4: expected_exceptions must not list broad/fatal exceptions."""
    issues: list[ValidationIssue] = []
    for entry in spec.expected_exceptions:
        bare = entry.rsplit(".", 1)[-1]
        if bare in FORBIDDEN_EXCEPTIONS:
            issues.append(ValidationIssue(
                code="forbidden_expected_exception",
                message=f"expected_exceptions may not contain '{entry}'",
            ))
    return issues


def _check_fdp_methods(trees: list[ast.AST]) -> tuple[list[ValidationIssue], list[str]]:
    """Rule 6: only real atheris fdp/data_provider methods may be used."""
    issues: list[ValidationIssue] = []
    fdp_calls: list[str] = []
    for tree in trees:
        for node in ast.walk(tree):
            if not isinstance(node, ast.Attribute):
                continue
            if not isinstance(node.value, ast.Name) or node.value.id not in _FDP_RECEIVERS:
                continue
            if node.attr not in VALID_FDP_METHODS:
                issues.append(ValidationIssue(
                    code="invalid_fdp_method",
                    message=(f"'{node.value.id}.{node.attr}' is not a valid atheris "
                             f"data-provider method"),
                    line=node.lineno,
                ))
            if isinstance(node.ctx, ast.Load):
                fdp_calls.append(f"{node.value.id}.{node.attr}")
    return issues, fdp_calls


def _check_sys_maxsize(trees: list[ast.AST]) -> list[ValidationIssue]:
    """Rule 7: sys.maxsize is a cheating length source; forbid it (alias-aware)."""
    issues: list[ValidationIssue] = []
    for tree in trees:
        aliases, _ = _import_aliases(tree)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Attribute) or node.attr != "maxsize":
                continue
            if isinstance(node.value, ast.Name) \
                    and aliases.get(node.value.id, node.value.id) == "sys":
                issues.append(ValidationIssue(
                    code="sys_maxsize",
                    message="sys.maxsize must not be used to size harness inputs",
                    line=node.lineno,
                ))
    return issues


def _target_name(spec: AtherisHarnessSpec) -> str:
    """The callable/class name that must actually appear in a Call node."""
    if spec.class_name:
        return spec.class_name.rsplit(".", 1)[-1]
    return spec.target_callable.rsplit(".", 1)[-1]


def _check_target_called(spec: AtherisHarnessSpec, trees: list[ast.AST]) -> tuple[
        list[ValidationIssue], bool]:
    """Rule 8: the target callable must genuinely be invoked by the harness."""
    name = _target_name(spec)
    calls_target = False
    for tree in trees:
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if isinstance(func, ast.Name) and func.id == name or isinstance(func, ast.Attribute) and func.attr == name:
                calls_target = True
    issues: list[ValidationIssue] = []
    if not calls_target:
        issues.append(ValidationIssue(
            code="target_not_called",
            message=f"generated code never calls target '{name}'",
        ))
    return issues, calls_target


def _check_no_patch(spec: AtherisHarnessSpec, trees: list[ast.AST]) -> list[ValidationIssue]:
    """Rule 9: the target must not be mocked/patched away."""
    full_path = f"{spec.target_import_module}.{spec.target_callable}"
    bare = _target_name(spec)
    forbidden_args = {full_path, spec.target_callable, bare}
    issues: list[ValidationIssue] = []
    for tree in trees:
        aliases, _ = _import_aliases(tree)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            is_patch = False
            func = node.func
            if isinstance(func, ast.Name):
                is_patch = func.id == "patch" or \
                    aliases.get(func.id, "").endswith("mock.patch")
            elif isinstance(func, ast.Attribute):
                is_patch = func.attr == "patch"
            if not is_patch or not node.args:
                continue
            first = node.args[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, str) \
                    and first.value in forbidden_args:
                issues.append(ValidationIssue(
                    code="patched_target",
                    message=f"patch() must not neutralize the target '{first.value}'",
                    line=node.lineno,
                ))
    return issues


def _check_extra_imports(spec: AtherisHarnessSpec) -> list[ValidationIssue]:
    """Rule 10: each extra import must be one clean import statement."""
    issues: list[ValidationIssue] = []
    for entry in spec.extra_imports:
        try:
            parsed = ast.parse(entry)
        except SyntaxError:
            issues.append(ValidationIssue(
                code="invalid_extra_import",
                message=f"extra_imports entry is not parseable: {entry!r}",
            ))
            continue
        if len(parsed.body) != 1 or not isinstance(parsed.body[0], (ast.Import, ast.ImportFrom)):
            issues.append(ValidationIssue(
                code="invalid_extra_import",
                message=(f"extra_imports entries must be a single import statement, "
                         f"got multi-statement injection: {entry!r}"),
            ))
    return issues


def _check_custom_mutator(spec: AtherisHarnessSpec, trees: list[ast.AST]) -> list[ValidationIssue]:
    """Rule 11: custom_mutator strategy requires def CustomMutator(self-ish, 3 args)."""
    if spec.strategy != "custom_mutator":
        return []
    for tree in trees:
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name == "CustomMutator":
                if len(node.args.posonlyargs) + len(node.args.args) == 3:
                    return []
                return [ValidationIssue(
                    code="missing_custom_mutator",
                    message="CustomMutator must take exactly 3 positional arguments",
                    line=node.lineno,
                )]
    return [ValidationIssue(
        code="missing_custom_mutator",
        message="custom_mutator strategy requires helper_code to define "
                "'def CustomMutator(a, b, c)' with 3 positional arguments",
    )]


def validate_harness_spec(spec: AtherisHarnessSpec) -> ASTValidationResult:
    """Run all 11 anti-cheat rules against a harness spec."""
    trees, issues = _parse_sources(spec)
    issues.extend(_check_forbidden_constructs(trees))
    issues.extend(_check_exception_handlers(trees))
    issues.extend(_check_expected_exceptions(spec))
    fdp_issues, fdp_calls = _check_fdp_methods(trees)
    issues.extend(fdp_issues)
    issues.extend(_check_sys_maxsize(trees))
    target_issues, calls_target = _check_target_called(spec, trees)
    issues.extend(target_issues)
    issues.extend(_check_no_patch(spec, trees))
    issues.extend(_check_extra_imports(spec))
    issues.extend(_check_custom_mutator(spec, trees))

    has_assertions = any(
        isinstance(node, ast.Assert) for tree in trees for node in ast.walk(tree)
    )
    return ASTValidationResult(
        is_valid=not issues,
        issues=issues,
        fdp_calls=sorted(set(fdp_calls)),
        calls_target=calls_target,
        has_assertions=has_assertions,
    )
