"""Static-only AST validator for Python/Atheris harness specs (11 rules)."""

from __future__ import annotations

import ast
import builtins
import re

from fuzzer_llm.ir.harness_spec import HarnessSpec
from fuzzer_llm.ir.static_checks import StaticAuditReport, StaticCheckStep, ValidationIssue

PYTHON_VALID_FDP_METHODS: frozenset[str] = frozenset(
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

FORBIDDEN_EXCEPTIONS: frozenset[str] = frozenset(
    {
        "Exception",
        "BaseException",
        "AssertionError",
        "MemoryError",
        "RecursionError",
        "SystemExit",
        "KeyboardInterrupt",
    }
)

_FORBIDDEN_SUBSTRINGS = ("subprocess", "os.system", "os.popen", "pip install", "__import__")
_FORBIDDEN_CALL_NAMES = frozenset({"eval", "exec", "__import__"})
_FDP_ALIASES = frozenset({"fdp", "data_provider", "provider"})
_INDENT_SPACE = "    "
_TARGET_QUAL_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*$")


def _wrap_body(body: str) -> str:
    indented = "\n".join(
        (_INDENT_SPACE + line) if line.strip() else "" for line in (body.splitlines() or ["pass"])
    )
    return f"def TestOneInput(data: bytes) -> None:\n{indented}\n"


def _exception_names(exc_type: ast.expr | None) -> list[str]:
    if exc_type is None:
        return []
    if isinstance(exc_type, ast.Name):
        return [exc_type.id]
    if isinstance(exc_type, ast.Attribute):
        return [exc_type.attr]
    if isinstance(exc_type, ast.Tuple):
        names: list[str] = []
        for elt in exc_type.elts:
            names.extend(_exception_names(elt))
        return names
    return []


def _extract_bare_patch_names(trees: list[ast.AST]) -> set[str]:
    names: set[str] = set()
    for tree in trees:
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module in ("unittest.mock", "mock"):
                for alias in node.names:
                    if alias.name == "patch":
                        names.add(alias.asname or alias.name)
    return names


def _is_patch_call(fn: ast.expr, bare_patch_names: set[str]) -> bool:
    if isinstance(fn, ast.Name):
        return fn.id in bare_patch_names
    if isinstance(fn, ast.Attribute):
        if fn.attr == "patch":
            if isinstance(fn.value, ast.Name) and fn.value.id in ("mock", "unittest"):
                return True
            if (
                isinstance(fn.value, ast.Attribute)
                and fn.value.attr == "mock"
                and isinstance(fn.value.value, ast.Name)
                and fn.value.value.id == "unittest"
            ):
                return True
        if fn.attr == "object" and isinstance(fn.value, ast.Attribute):
            return _is_patch_call(fn.value, bare_patch_names)
    return False


def _walk_common_rules(
    tree: ast.AST,
    target_bare: str,
    issues: list[ValidationIssue],
    *,
    bare_patch_names: set[str] | None = None,
) -> tuple[list[str], bool, bool]:
    api_calls: list[str] = []
    calls_target = False
    has_assertions = False
    patch_names = bare_patch_names or set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Assert):
            has_assertions = True

        if isinstance(node, ast.ExceptHandler):
            if node.type is None:
                issues.append(
                    ValidationIssue(
                        code="forbidden_exception_swallow",
                        message="Bare `except:` clause is forbidden.",
                        line=getattr(node, "lineno", 0),
                    )
                )
            else:
                names = _exception_names(node.type)
                for name in names:
                    if name in FORBIDDEN_EXCEPTIONS:
                        issues.append(
                            ValidationIssue(
                                code="forbidden_exception_swallow",
                                message=f"Swallowing {name!r} is forbidden.",
                                line=getattr(node, "lineno", 0),
                            )
                        )
                if not any(n in FORBIDDEN_EXCEPTIONS for n in names) and len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                    issues.append(
                        ValidationIssue(
                            code="silent_narrow_except_pass",
                            message="Narrow except handler silently passes.",
                            severity="warning",
                            line=getattr(node, "lineno", 0),
                        )
                    )

        if isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Name):
                if fn.id in _FORBIDDEN_CALL_NAMES:
                    issues.append(
                        ValidationIssue(
                            code="forbidden_construct",
                            message=f"Call to {fn.id}() is forbidden.",
                            line=getattr(node, "lineno", 0),
                        )
                    )
                if target_bare and fn.id == target_bare:
                    calls_target = True
                if _is_patch_call(fn, patch_names):
                    for arg in node.args:
                        if isinstance(arg, ast.Constant) and isinstance(arg.value, str) and target_bare in arg.value:
                            issues.append(
                                ValidationIssue(
                                    code="patched_target",
                                    message=f"Mock-patching target {target_bare!r} is forbidden.",
                                    line=getattr(node, "lineno", 0),
                                )
                            )
            elif isinstance(fn, ast.Attribute):
                attr = fn.attr
                if target_bare and attr == target_bare:
                    calls_target = True
                if isinstance(fn.value, ast.Name) and fn.value.id in _FDP_ALIASES:
                    if attr not in PYTHON_VALID_FDP_METHODS:
                        issues.append(
                            ValidationIssue(
                                code="invalid_fdp_method",
                                message=f"{fn.value.id}.{attr} is not in PYTHON_VALID_FDP_METHODS.",
                                line=getattr(node, "lineno", 0),
                            )
                        )
                    else:
                        api_calls.append(f"{fn.value.id}.{attr}")
                    if attr.startswith("Consume"):
                        for arg in [*node.args, *(kw.value for kw in node.keywords)]:
                            if (
                                isinstance(arg, ast.Attribute)
                                and isinstance(arg.value, ast.Name)
                                and arg.value.id == "sys"
                                and arg.attr == "maxsize"
                            ):
                                issues.append(
                                    ValidationIssue(
                                        code="sys_maxsize_abuse",
                                        message="Passing sys.maxsize to Consume* can hang or OOM.",
                                        line=getattr(node, "lineno", 0),
                                    )
                                )
                if attr in ("ConsumeInt", "ConsumeUInt") and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, int) and not isinstance(node.args[0].value, bool) and (node.args[0].value <= 0 or node.args[0].value > 64):
                    issues.append(
                        ValidationIssue(
                            code="fdp_invalid_width",
                            message="ConsumeInt/ConsumeUInt width must be 1..64.",
                            line=getattr(node, "lineno", 0),
                        )
                    )
                if _is_patch_call(fn, patch_names):
                    for arg in node.args:
                        if isinstance(arg, ast.Constant) and isinstance(arg.value, str) and target_bare in arg.value:
                            issues.append(
                                ValidationIssue(
                                    code="patched_target",
                                    message=f"Mock-patching target {target_bare!r} is forbidden.",
                                    line=getattr(node, "lineno", 0),
                                )
                            )

    return sorted(set(api_calls)), calls_target, has_assertions


_BUILTIN_NAMES: frozenset[str] = frozenset(dir(builtins)) | frozenset(
    {"__name__", "__file__", "__doc__", "__package__", "__spec__", "__annotations__"}
)


def _extract_target_names(node: ast.AST) -> set[str]:
    names: set[str] = set()
    if isinstance(node, ast.Name):
        names.add(node.id)
    elif isinstance(node, (ast.Tuple, ast.List)):
        for elt in node.elts:
            names.update(_extract_target_names(elt))
    elif isinstance(node, ast.Starred):
        names.update(_extract_target_names(node.value))
    return names


def _extract_pattern_names(pattern: ast.AST) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(pattern):
        if isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
            names.add(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            names.add(node.rest)
    return names


def _import_bound_names(stmt: ast.Import | ast.ImportFrom) -> tuple[set[str], bool]:
    bound: set[str] = set()
    if isinstance(stmt, ast.Import):
        for alias in stmt.names:
            bound.add(alias.asname or alias.name.split(".", 1)[0])
        return bound, False
    for alias in stmt.names:
        if alias.name == "*":
            return bound, True
        bound.add(alias.asname or alias.name)
    return bound, False


def _collect_local_bindings(stmts: list[ast.stmt]) -> tuple[set[str], bool]:
    """Collect names bound directly in a scope (without recursing into nested defs/classes)."""
    bound: set[str] = set()
    has_star = False
    stack: list[ast.AST] = list(stmts)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound.add(node.name)
            continue
        if isinstance(node, ast.Lambda):
            continue
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            continue
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names, star = _import_bound_names(node)
            bound.update(names)
            has_star = has_star or star
            continue
        if isinstance(node, ast.Assign):
            for t in node.targets:
                bound.update(_extract_target_names(t))
        elif isinstance(node, ast.AnnAssign) and node.target is not None or isinstance(node, (ast.For, ast.AsyncFor)):
            bound.update(_extract_target_names(node.target))
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if item.optional_vars is not None:
                    bound.update(_extract_target_names(item.optional_vars))
        elif isinstance(node, ast.ExceptHandler) and node.name:
            bound.add(node.name)
        elif isinstance(node, ast.NamedExpr):
            bound.update(_extract_target_names(node.target))
        elif isinstance(node, ast.match_case):
            bound.update(_extract_pattern_names(node.pattern))
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            bound.update(node.names)
        for child in ast.iter_child_nodes(node):
            stack.append(child)
    return bound, has_star


def _arg_names(args: ast.arguments) -> set[str]:
    names = {a.arg for a in (*args.posonlyargs, *args.args, *args.kwonlyargs)}
    if args.vararg:
        names.add(args.vararg.arg)
    if args.kwarg:
        names.add(args.kwarg.arg)
    return names


def _find_undefined_names(
    spec: HarnessSpec,
    extra_import_trees: list[ast.AST],
    helper_tree: ast.Module | None,
    body_tree: ast.Module | None,
) -> list[tuple[str, int]]:
    """Detect loaded names not bound by imports, builtins, emitter prelude, or local scopes."""
    module_scope: set[str] = set(_BUILTIN_NAMES) | {"os", "sys", "atheris"}
    if spec.strategy == "async_coroutine":
        module_scope.add("asyncio")
    target_mod = (spec.target_import_or_header or "").strip()
    if target_mod:
        module_scope.add(target_mod.split(".", 1)[0])
    if "." in spec.target_callable:
        cls_name = spec.target_callable.split(".", 1)[0]
        if (
            cls_name
            and cls_name.isidentifier()
            and not re.search(rf"\b{re.escape(target_mod)}\.{re.escape(cls_name)}\b", spec.harness_body)
            and re.search(rf"\b{re.escape(cls_name)}\s*\.", spec.harness_body)
        ):
            module_scope.add(cls_name)

    has_star = False
    # Handle bare dotted imports in spec.extra_imports (e.g. "re", "urllib.parse")
    for raw_imp in spec.extra_imports:
        stripped = raw_imp.strip()
        if (
            not stripped.startswith(("import ", "from "))
            and re.fullmatch(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$", stripped)
        ):
            module_scope.add(stripped.split(".", 1)[0])
    for tree in extra_import_trees:
        for node in getattr(tree, "body", ()):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                names, star = _import_bound_names(node)
                module_scope.update(names)
                has_star = has_star or star

    if helper_tree is not None:
        h_names, h_star = _collect_local_bindings(helper_tree.body)
        module_scope.update(h_names)
        has_star = has_star or h_star

    if has_star:
        return []

    undefined: list[tuple[str, int]] = []
    seen: set[str] = set()

    def _visit_expr(node: ast.AST, env: set[str]) -> None:
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            if node.id not in env and node.id not in seen:
                seen.add(node.id)
                undefined.append((node.id, getattr(node, "lineno", 0)))
            return
        if isinstance(node, ast.Lambda):
            inner = env | _arg_names(node.args)
            for d in (*node.args.defaults, *(x for x in node.args.kw_defaults if x is not None)):
                _visit_expr(d, env)
            _visit_expr(node.body, inner)
            return
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            inner = set(env)
            for gen in node.generators:
                _visit_expr(gen.iter, inner)
                inner.update(_extract_target_names(gen.target))
                for cond in gen.ifs:
                    _visit_expr(cond, inner)
            if isinstance(node, ast.DictComp):
                _visit_expr(node.key, inner)
                _visit_expr(node.value, inner)
            else:
                _visit_expr(node.elt, inner)
            return
        if isinstance(node, ast.NamedExpr):
            _visit_expr(node.value, env)
            env.update(_extract_target_names(node.target))
            return
        for child in ast.iter_child_nodes(node):
            _visit_expr(child, env)

    def _visit_stmt_list(stmts: list[ast.stmt], env: set[str]) -> None:
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for dec in stmt.decorator_list:
                    _visit_expr(dec, env)
                for d in (*stmt.args.defaults, *(x for x in stmt.args.kw_defaults if x is not None)):
                    _visit_expr(d, env)
                if stmt.returns is not None:
                    _visit_expr(stmt.returns, env)
                for a in (*stmt.args.posonlyargs, *stmt.args.args, *stmt.args.kwonlyargs):
                    if a.annotation is not None:
                        _visit_expr(a.annotation, env)
                local_bound, local_star = _collect_local_bindings(stmt.body)
                if local_star:
                    continue
                inner = env | _arg_names(stmt.args) | local_bound
                if stmt.name == "TestOneInput" and re.search(r"\bfdp\s*\.", spec.harness_body):
                    inner.add("fdp")
                _visit_stmt_list(stmt.body, inner)
            elif isinstance(stmt, ast.ClassDef):
                for dec in stmt.decorator_list:
                    _visit_expr(dec, env)
                for base in stmt.bases:
                    _visit_expr(base, env)
                for kw in stmt.keywords:
                    _visit_expr(kw.value, env)
                cls_bound, cls_star = _collect_local_bindings(stmt.body)
                if cls_star:
                    continue
                _visit_stmt_list(stmt.body, env | cls_bound)
            elif isinstance(stmt, (ast.Import, ast.ImportFrom)):
                continue
            else:
                # Visit expressions inside statement while skipping nested defs/classes
                for child in ast.iter_child_nodes(stmt):
                    if isinstance(child, ast.stmt):
                        _visit_stmt_list([child], env)
                    elif isinstance(child, ast.ExceptHandler):
                        if child.type is not None:
                            _visit_expr(child.type, env)
                        _visit_stmt_list(child.body, env)
                    elif isinstance(child, ast.match_case):
                        if child.guard is not None:
                            _visit_expr(child.guard, env | _extract_pattern_names(child.pattern))
                        _visit_stmt_list(child.body, env | _extract_pattern_names(child.pattern))
                    elif isinstance(child, ast.withitem):
                        _visit_expr(child.context_expr, env)
                    elif isinstance(child, ast.expr):
                        _visit_expr(child, env)

    if helper_tree is not None:
        _visit_stmt_list(helper_tree.body, set(module_scope))
    if body_tree is not None:
        _visit_stmt_list(body_tree.body, set(module_scope))
    return undefined


def validate_python_spec(spec: HarnessSpec) -> StaticAuditReport:
    """Validate a Python/Atheris HarnessSpec using all 11 static anti-cheat rules."""
    issues: list[ValidationIssue] = []

    # Rule 4: forbidden expected errors
    for err in spec.expected_errors:
        if err in FORBIDDEN_EXCEPTIONS:
            issues.append(
                ValidationIssue(
                    code="forbidden_expected_exception",
                    message=f"Expected error {err!r} is too broad or fatal.",
                )
            )

    # Rule 9: valid extra imports
    extra_import_trees: list[ast.AST] = []
    for imp in spec.extra_imports:
        stripped = imp.strip()
        if (
            not stripped.startswith(("import ", "from "))
            and re.fullmatch(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$", stripped)
        ):
            # A bare dotted module identifier is treated as `import <module>`.
            continue
        try:
            imp_tree = ast.parse(stripped)
        except SyntaxError as exc:
            issues.append(
                ValidationIssue(
                    code="invalid_extra_import",
                    message=f"Invalid extra import {imp!r}: {exc.msg}",
                )
            )
            continue
        if len(imp_tree.body) != 1 or not isinstance(imp_tree.body[0], (ast.Import, ast.ImportFrom)):
            issues.append(
                ValidationIssue(
                    code="invalid_extra_import",
                    message=f"Extra import must be a single import statement: {imp!r}",
                )
            )
        else:
            extra_import_trees.append(imp_tree)

    # Rule 2: forbidden substrings
    combined_raw = f"{spec.helper_code}\n{spec.harness_body}"
    for marker in _FORBIDDEN_SUBSTRINGS:
        if marker in combined_raw:
            issues.append(
                ValidationIssue(
                    code="forbidden_construct",
                    message=f"Forbidden construct {marker!r} found in harness code.",
                )
            )

    # Rule 1: syntax parse on helper_code and wrapped TestOneInput
    helper_tree: ast.Module | None = None
    if spec.helper_code.strip():
        try:
            helper_tree = ast.parse(spec.helper_code)
        except SyntaxError as exc:
            issues.append(
                ValidationIssue(
                    code="syntax_error",
                    message=f"helper_code syntax error: {exc.msg}",
                    line=exc.lineno or 0,
                    column=exc.offset or 0,
                )
            )

    wrapped = _wrap_body(spec.harness_body)
    body_tree: ast.Module | None = None
    try:
        body_tree = ast.parse(wrapped)
    except SyntaxError as exc:
        issues.append(
            ValidationIssue(
                code="syntax_error",
                message=f"harness_body syntax error: {exc.msg}",
                line=exc.lineno or 0,
                column=exc.offset or 0,
            )
        )

    target_bare = spec.target_callable.split(".")[-1] if _TARGET_QUAL_RE.match(spec.target_callable) else spec.target_callable
    api_calls: list[str] = []
    calls_target = False
    has_assertions = False

    bare_patch_names = _extract_bare_patch_names(
        [*extra_import_trees, *(t for t in (helper_tree, body_tree) if t is not None)]
    )
    if helper_tree is not None:
        h_api, _, h_asserted = _walk_common_rules(
            helper_tree, target_bare, issues, bare_patch_names=bare_patch_names
        )
        api_calls.extend(h_api)
        has_assertions = has_assertions or h_asserted
    if body_tree is not None:
        b_api, b_called, b_asserted = _walk_common_rules(
            body_tree, target_bare, issues, bare_patch_names=bare_patch_names
        )
        api_calls.extend(b_api)
        calls_target = b_called
        has_assertions = has_assertions or b_asserted

    # Rule 7: target must be called
    if body_tree is not None and not calls_target:
        issues.append(
            ValidationIssue(
                code="target_not_called",
                message=f"Target callable {spec.target_callable!r} is never invoked.",
            )
        )

    # Rule 12: undefined name detection (pure AST, no external linter required)
    if helper_tree is not None or body_tree is not None:
        for name, lineno in _find_undefined_names(spec, extra_import_trees, helper_tree, body_tree):
            issues.append(
                ValidationIssue(
                    code="undefined_name",
                    message=f"Undefined name {name!r}; add the required import to extra_imports or define it in helper_code.",
                    line=lineno,
                )
            )

    if spec.strategy == "async_coroutine" and "asyncio.run(" in spec.harness_body:
        issues.append(
            ValidationIssue(
                code="async_run_in_harness",
                message="Use a persistent event loop instead of asyncio.run() per input.",
            )
        )

    if spec.strategy == "file_io_sandbox" and "open(" in spec.harness_body and not any(k in spec.harness_body for k in ("TemporaryDirectory", "NamedTemporaryFile", "mkdtemp")):
        issues.append(
            ValidationIssue(
                code="file_io_unsandboxed",
                message="Use tempfile sandbox inside file_io_sandbox strategy.",
                severity="warning",
            )
        )

    # Rule 10: custom mutator signature
    if spec.strategy == "custom_mutator":
        found_mutator = False
        if helper_tree is not None:
            for node in helper_tree.body:
                if (
                    isinstance(node, ast.FunctionDef)
                    and node.name == "CustomMutator"
                    and len(node.args.args) == 3
                ):
                    found_mutator = True
                    break
        if not found_mutator:
            issues.append(
                ValidationIssue(
                    code="missing_custom_mutator",
                    message="strategy='custom_mutator' requires `def CustomMutator(data, max_size, seed)` in helper_code.",
                )
            )

    error_count = sum(1 for iss in issues if iss.severity == "error")
    warning_count = sum(1 for iss in issues if iss.severity == "warning")
    step = StaticCheckStep(
        name="python_anti_cheat",
        status="failed" if error_count else ("warning" if warning_count else "passed"),
        tool_used="builtin-ast",
        issues=issues,
    )
    overall = "HARNESS_DEFECT" if error_count else ("WARNING_ONLY" if warning_count else "CLEAN")
    return StaticAuditReport(
        language=spec.language,
        engine=spec.engine,
        overall_status=overall,
        steps=[step],
        api_calls=sorted(set(api_calls)),
        calls_target=calls_target,
        has_assertions=has_assertions,
        error_count=error_count,
        warning_count=warning_count,
    )
