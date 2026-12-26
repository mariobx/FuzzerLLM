"""Stateful API State-Machine Harness Synthesizer.

Discovers stateful classes/types with lifecycle methods across Python, C++,
Rust, and Go, then synthesizes state-machine fuzz harnesses driven by
``FuzzedDataProvider.ConsumeIntInRange(0, N-1)`` step loops with guaranteed
teardown.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

LifecycleRole = Literal["init", "mutator", "reader", "teardown"]

_INIT_NAMES = {
    "__init__",
    "open",
    "connect",
    "begin",
    "start",
    "create",
    "new",
    "init",
    "setup",
}
_MUTATOR_NAMES = {
    "write",
    "push",
    "put",
    "set",
    "add",
    "insert",
    "append",
    "update",
    "send",
    "feed",
    "parse",
    "decode",
    "delete",
    "remove",
    "pop",
    "reset",
    "seek",
    "commit",
    "rollback",
}
_READER_NAMES = {
    "read",
    "get",
    "peek",
    "len",
    "size",
    "status",
    "state",
    "is_open",
    "check",
    "validate",
    "dump",
    "export",
    "serialize",
}
_TEARDOWN_NAMES = {
    "close",
    "disconnect",
    "end",
    "stop",
    "destroy",
    "free",
    "dispose",
    "shutdown",
    "drop",
    "release",
    "finish",
}

_SKIP_DIRS = {
    ".git",
    ".venv",
    "node_modules",
    "target",
    "build",
    "dist",
    "tests",
    "__pycache__",
}

_MAX_STEPS_CAP = 64


def classify_method_role(name: str) -> LifecycleRole | None:
    """Classify a method name into a lifecycle role, or ``None`` if unknown."""
    key = name.lower()
    if key in _INIT_NAMES:
        return "init"
    if key in _MUTATOR_NAMES:
        return "mutator"
    if key in _READER_NAMES:
        return "reader"
    if key in _TEARDOWN_NAMES:
        return "teardown"
    return None


@dataclass
class StatefulMethod:
    """A single classified lifecycle method."""

    name: str
    role: LifecycleRole
    arg_count: int = 0


@dataclass
class StatefulTarget:
    """A discovered stateful type with classified lifecycle methods."""

    type_name: str
    language: Literal["python", "cpp", "rust", "go"]
    file_path: str
    init_methods: list[StatefulMethod] = field(default_factory=list)
    mutator_methods: list[StatefulMethod] = field(default_factory=list)
    reader_methods: list[StatefulMethod] = field(default_factory=list)
    teardown_methods: list[StatefulMethod] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the target into a plain dictionary."""
        return {
            "type_name": self.type_name,
            "language": self.language,
            "file_path": self.file_path,
            "init_methods": [m.__dict__ for m in self.init_methods],
            "mutator_methods": [m.__dict__ for m in self.mutator_methods],
            "reader_methods": [m.__dict__ for m in self.reader_methods],
            "teardown_methods": [m.__dict__ for m in self.teardown_methods],
        }


@dataclass
class StatefulHarness:
    """A synthesized state-machine fuzz harness."""

    target: StatefulTarget
    filename: str
    language: str
    code: str
    max_steps: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize the harness into a plain dictionary."""
        return {
            "target": self.target.to_dict(),
            "filename": self.filename,
            "language": self.language,
            "code": self.code,
            "max_steps": self.max_steps,
        }


def _method_arg_count(node: ast.FunctionDef) -> int:
    """Return the number of positional arguments excluding ``self``/``cls``."""
    args = node.args.args
    count = len(args)
    if count and args[0].arg in {"self", "cls"}:
        count -= 1
    return count


def _discover_python(file_path: Path) -> list[StatefulTarget]:
    """Discover stateful classes from a Python source file."""
    targets: list[StatefulTarget] = []
    try:
        tree = ast.parse(file_path.read_text(encoding="utf-8"))
    except (OSError, SyntaxError):
        return targets

    for cls in ast.walk(tree):
        if not isinstance(cls, ast.ClassDef):
            continue
        init_methods: list[StatefulMethod] = []
        mutator_methods: list[StatefulMethod] = []
        reader_methods: list[StatefulMethod] = []
        teardown_methods: list[StatefulMethod] = []
        for item in cls.body:
            if not isinstance(item, ast.FunctionDef):
                continue
            role = classify_method_role(item.name)
            if role is None:
                continue
            method = StatefulMethod(
                name=item.name, role=role, arg_count=_method_arg_count(item)
            )
            if role == "init":
                init_methods.append(method)
            elif role == "mutator":
                mutator_methods.append(method)
            elif role == "reader":
                reader_methods.append(method)
            elif role == "teardown":
                teardown_methods.append(method)
        if not mutator_methods:
            continue
        if len(init_methods + mutator_methods + reader_methods + teardown_methods) < 2:
            continue
        targets.append(
            StatefulTarget(
                type_name=cls.name,
                language="python",
                file_path=str(file_path),
                init_methods=init_methods,
                mutator_methods=mutator_methods,
                reader_methods=reader_methods,
                teardown_methods=teardown_methods,
            )
        )
    return targets


_CPP_METHOD_RE = re.compile(r"\b(?:virtual\s+)?(?:static\s+)?[\w:<>,\s\*&]+\b(\w+)\s*\([^;]*\)")


def _discover_cpp(file_path: Path) -> list[StatefulTarget]:
    """Discover stateful classes from a C++ source file."""
    targets: list[StatefulTarget] = []
    try:
        source = file_path.read_text(encoding="utf-8")
    except OSError:
        return targets

    class_re = re.compile(r"\bclass\s+(\w+)")
    for match in class_re.finditer(source):
        type_name = match.group(1)
        start = match.end()
        brace = source.find("{", start)
        if brace == -1:
            continue
        depth = 0
        end = -1
        for idx in range(brace, len(source)):
            char = source[idx]
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    end = idx
                    break
        if end == -1:
            continue
        body = source[brace + 1 : end]
        init_methods: list[StatefulMethod] = []
        mutator_methods: list[StatefulMethod] = []
        reader_methods: list[StatefulMethod] = []
        teardown_methods: list[StatefulMethod] = []
        for method_match in _CPP_METHOD_RE.finditer(body):
            name = method_match.group(1)
            if name == type_name:
                continue
            role = classify_method_role(name)
            if role is None:
                continue
            method = StatefulMethod(name=name, role=role, arg_count=0)
            if role == "init":
                init_methods.append(method)
            elif role == "mutator":
                mutator_methods.append(method)
            elif role == "reader":
                reader_methods.append(method)
            elif role == "teardown":
                teardown_methods.append(method)
        if not mutator_methods:
            continue
        if len(init_methods + mutator_methods + reader_methods + teardown_methods) < 2:
            continue
        targets.append(
            StatefulTarget(
                type_name=type_name,
                language="cpp",
                file_path=str(file_path),
                init_methods=init_methods,
                mutator_methods=mutator_methods,
                reader_methods=reader_methods,
                teardown_methods=teardown_methods,
            )
        )
    return targets


_RUST_METHOD_RE = re.compile(r"\bpub\s+fn\s+(\w+)\s*\(")


def _discover_rust(file_path: Path) -> list[StatefulTarget]:
    """Discover stateful impl blocks from a Rust source file."""
    targets: list[StatefulTarget] = []
    try:
        source = file_path.read_text(encoding="utf-8")
    except OSError:
        return targets

    impl_re = re.compile(r"\bimpl\s+(?:<[^>]*>\s+)?(\w+)\s*\{")
    for match in impl_re.finditer(source):
        type_name = match.group(1)
        start = match.end()
        depth = 1
        end = -1
        for idx in range(start, len(source)):
            char = source[idx]
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    end = idx
                    break
        if end == -1:
            continue
        body = source[start : end]
        init_methods: list[StatefulMethod] = []
        mutator_methods: list[StatefulMethod] = []
        reader_methods: list[StatefulMethod] = []
        teardown_methods: list[StatefulMethod] = []
        for method_match in _RUST_METHOD_RE.finditer(body):
            name = method_match.group(1)
            role = classify_method_role(name)
            if role is None:
                continue
            method = StatefulMethod(name=name, role=role, arg_count=0)
            if role == "init":
                init_methods.append(method)
            elif role == "mutator":
                mutator_methods.append(method)
            elif role == "reader":
                reader_methods.append(method)
            elif role == "teardown":
                teardown_methods.append(method)
        if not mutator_methods:
            continue
        if len(init_methods + mutator_methods + reader_methods + teardown_methods) < 2:
            continue
        targets.append(
            StatefulTarget(
                type_name=type_name,
                language="rust",
                file_path=str(file_path),
                init_methods=init_methods,
                mutator_methods=mutator_methods,
                reader_methods=reader_methods,
                teardown_methods=teardown_methods,
            )
        )
    return targets


_GO_METHOD_RE = re.compile(r"\bfunc\s+\(\s*\w+\s+\*?(\w+)\s*\)\s+(\w+)\s*\(")


def _discover_go(file_path: Path) -> list[StatefulTarget]:
    """Discover stateful types from a Go source file."""
    targets: list[StatefulTarget] = []
    try:
        source = file_path.read_text(encoding="utf-8")
    except OSError:
        return targets

    by_type: dict[str, StatefulTarget] = {}
    for match in _GO_METHOD_RE.finditer(source):
        type_name = match.group(1)
        method_name = match.group(2)
        role = classify_method_role(method_name)
        if role is None:
            continue
        method = StatefulMethod(name=method_name, role=role, arg_count=0)
        target = by_type.get(type_name)
        if target is None:
            target = StatefulTarget(
                type_name=type_name,
                language="go",
                file_path=str(file_path),
            )
            by_type[type_name] = target
        if role == "init":
            target.init_methods.append(method)
        elif role == "mutator":
            target.mutator_methods.append(method)
        elif role == "reader":
            target.reader_methods.append(method)
        elif role == "teardown":
            target.teardown_methods.append(method)
    for target in by_type.values():
        if not target.mutator_methods:
            continue
        if len(
            target.init_methods
            + target.mutator_methods
            + target.reader_methods
            + target.teardown_methods
        ) < 2:
            continue
        targets.append(target)
    return targets


def discover_stateful_targets(
    source_root: Path, *, max_files: int = 200
) -> list[StatefulTarget]:
    """Scan ``source_root`` for stateful types with lifecycle methods."""
    targets: list[StatefulTarget] = []
    seen: set[tuple[str, str]] = set()
    ext_to_lang = {
        ".py": "python",
        ".cpp": "cpp",
        ".hpp": "cpp",
        ".cc": "cpp",
        ".rs": "rust",
        ".go": "go",
    }
    root = Path(source_root)
    if not root.exists():
        return targets

    file_count = 0
    for path in sorted(root.rglob("*")):
        if file_count >= max_files:
            break
        if not path.is_file():
            continue
        if any(part in _SKIP_DIRS for part in path.parts):
            continue
        lang = ext_to_lang.get(path.suffix.lower())
        if lang is None:
            continue
        file_count += 1
        if lang == "python":
            found = _discover_python(path)
        elif lang == "cpp":
            found = _discover_cpp(path)
        elif lang == "rust":
            found = _discover_rust(path)
        else:
            found = _discover_go(path)
        for target in found:
            key = (target.type_name, target.file_path)
            if key in seen:
                continue
            seen.add(key)
            targets.append(target)
    return targets


# ---------------------------------------------------------------------------
# M500 hardening helpers
# ---------------------------------------------------------------------------


def has_finally_block(code: str) -> bool:
    """Return True when ``code`` contains a ``finally`` block."""
    return bool(re.search(r"(?m)^\s*finally\s*:", code))


def has_guarded_teardown(code: str) -> bool:
    """Return True when teardown calls are guarded (e.g. inside try/except)."""
    return bool(re.search(r"(?m)^\s*try\s*:", code)) and bool(
        re.search(r"(?m)^\s*finally\s*:", code)
    )


def is_teardown_hardened(code: str) -> bool:
    """Return True when ``code`` shows evidence of M500 teardown hardening."""
    has_finally = has_finally_block(code)
    has_guarded = has_guarded_teardown(code)
    return not (has_finally and not has_guarded and (".close(" in code or ".disconnect(" in code or ".shutdown(" in code))


# ---------------------------------------------------------------------------
# Harness synthesis
# ---------------------------------------------------------------------------


def _python_harness_code(
    target: StatefulTarget,
    *,
    module_import: str,
    max_steps: int,
) -> str:
    """Generate a Python state-machine fuzz harness."""
    init = target.init_methods[0] if target.init_methods else None
    mutators = target.mutator_methods
    readers = target.reader_methods
    teardown = target.teardown_methods[0] if target.teardown_methods else None

    lines: list[str] = []
    lines.append(
        "from fuzzer_llm.fuzzing.fuzzed_data_provider import FuzzedDataProvider"
    )
    lines.append("")
    if module_import:
        lines.append(f"from {module_import} import {target.type_name}")
    else:
        lines.append(f"# TODO: import {target.type_name}")
    lines.append("")
    lines.append("def fuzz(data: bytes) -> None:")
    lines.append("    provider = FuzzedDataProvider(data)")
    if init is not None:
        lines.append(f"    obj = {target.type_name}()")
    else:
        lines.append(f"    obj = {target.type_name}()")
    lines.append("    try:")
    lines.append(f"        steps = provider.ConsumeIntInRange(0, {max_steps - 1})")
    lines.append("        for _ in range(steps):")
    lines.append(f"            op = provider.ConsumeIntInRange(0, {max(len(mutators) + len(readers), 1) - 1})")
    branches: list[tuple[str, StatefulMethod]] = []
    for m in mutators:
        branches.append(("mutator", m))
    for r in readers:
        branches.append(("reader", r))
    for idx, (kind, m) in enumerate(branches):
        kw = "if" if idx == 0 else "elif"
        lines.append(f"            {kw} op == {idx}:")
        if kind == "mutator":
            if m.arg_count > 0:
                lines.append(
                    "                obj."
                    + m.name
                    + "(*[provider.ConsumeIntInRange(-10, 10) for _ in range("
                    + str(m.arg_count)
                    + ")])"
                )
            else:
                lines.append(f"                obj.{m.name}()")
        else:
            if m.arg_count > 0:
                lines.append(
                    "                obj."
                    + m.name
                    + "(*[provider.ConsumeIntInRange(-10, 10) for _ in range("
                    + str(m.arg_count)
                    + ")])"
                )
            else:
                lines.append(f"                obj.{m.name}()")
    if not branches:
        lines.append("            pass")
    lines.append("    finally:")
    if teardown is not None:
        lines.append("        try:")
        lines.append(f"            obj.{teardown.name}()")
        lines.append("        except Exception:")
        lines.append("            pass")
    else:
        lines.append("        pass")
    return "\n".join(lines) + "\n"


def _cpp_harness_code(
    target: StatefulTarget,
    *,
    max_steps: int,
) -> str:
    """Generate a C++ state-machine fuzz harness."""
    teardown = target.teardown_methods[0] if target.teardown_methods else None
    mutators = target.mutator_methods
    readers = target.reader_methods
    lines: list[str] = []
    lines.append("#include <cstdint>")
    lines.append("#include <cstddef>")
    lines.append("")
    lines.append("extern \"C\" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {")
    lines.append("    FuzzedDataProvider provider(data, size);")
    lines.append(f"    {target.type_name} obj;")
    lines.append(f"    int steps = provider.ConsumeIntegralInRange<int>(0, {max_steps - 1});")
    lines.append("    for (int i = 0; i < steps; ++i) {")
    branches = mutators + readers
    lines.append(
        f"        int op = provider.ConsumeIntegralInRange<int>(0, {max(len(branches), 1) - 1});"
    )
    lines.append("        switch (op) {")
    for idx, m in enumerate(branches):
        lines.append(f"            case {idx}: obj.{m.name}(); break;")
    lines.append("            default: break;")
    lines.append("        }")
    lines.append("    }")
    if teardown is not None:
        lines.append(f"    obj.{teardown.name}();")
    lines.append("    return 0;")
    lines.append("}")
    return "\n".join(lines) + "\n"


def _rust_harness_code(
    target: StatefulTarget,
    *,
    max_steps: int,
) -> str:
    """Generate a Rust state-machine fuzz harness."""
    teardown = target.teardown_methods[0] if target.teardown_methods else None
    branches = target.mutator_methods + target.reader_methods
    lines: list[str] = []
    lines.append("pub fn fuzz(data: &[u8]) {")
    lines.append("    let mut provider = FuzzedDataProvider::new(data);")
    lines.append(f"    let mut obj = {target.type_name}::new();")
    lines.append(
        f"    let steps = provider.consume_int_in_range(0, {max_steps - 1});"
    )
    lines.append("    for _ in 0..steps {")
    lines.append(
        f"        let op = provider.consume_int_in_range(0, {max(len(branches), 1) - 1});"
    )
    lines.append("        match op {")
    for idx, m in enumerate(branches):
        lines.append(f"            {idx} => obj.{m.name}(),")
    lines.append("            _ => {}")
    lines.append("        }")
    lines.append("    }")
    if teardown is not None:
        lines.append(f"    obj.{teardown.name}();")
    lines.append("}")
    return "\n".join(lines) + "\n"


def _go_harness_code(
    target: StatefulTarget,
    *,
    max_steps: int,
) -> str:
    """Generate a Go state-machine fuzz harness."""
    teardown = target.teardown_methods[0] if target.teardown_methods else None
    branches = target.mutator_methods + target.reader_methods
    lines: list[str] = []
    lines.append("package fuzz")
    lines.append("")
    lines.append("func Fuzz(data []byte) int {")
    lines.append("    provider := NewFuzzedDataProvider(data)")
    lines.append(f"    var obj {target.type_name}")
    lines.append(f"    steps := provider.ConsumeIntInRange(0, {max_steps - 1})")
    lines.append("    for i := 0; i < steps; i++ {")
    lines.append(
        f"        op := provider.ConsumeIntInRange(0, {max(len(branches), 1) - 1})"
    )
    lines.append("        switch op {")
    for idx, m in enumerate(branches):
        lines.append(f"        case {idx}:")
        lines.append(f"            obj.{m.name}()")
    lines.append("        }")
    lines.append("    }")
    if teardown is not None:
        lines.append(f"    obj.{teardown.name}()")
    lines.append("    return 0")
    lines.append("}")
    return "\n".join(lines) + "\n"


def synthesize_stateful_harness(
    target: StatefulTarget,
    *,
    module_import: str = "",
    max_steps: int = 64,
) -> StatefulHarness:
    """Synthesize a state-machine fuzz harness for ``target``."""
    steps = max(1, min(int(max_steps), _MAX_STEPS_CAP))
    if target.language == "python":
        code = _python_harness_code(
            target, module_import=module_import, max_steps=steps
        )
        filename = f"fuzz_{target.type_name.lower()}.py"
    elif target.language == "cpp":
        code = _cpp_harness_code(target, max_steps=steps)
        filename = f"fuzz_{target.type_name.lower()}.cpp"
    elif target.language == "rust":
        code = _rust_harness_code(target, max_steps=steps)
        filename = f"fuzz_{target.type_name.lower()}.rs"
    else:
        code = _go_harness_code(target, max_steps=steps)
        filename = f"fuzz_{target.type_name.lower()}_test.go"
    return StatefulHarness(
        target=target,
        filename=filename,
        language=target.language,
        code=code,
        max_steps=steps,
    )


def validate_stateful_harness(harness: StatefulHarness) -> tuple[bool, list[str]]:
    """Validate that a synthesized harness meets M500 hardening requirements."""
    issues: list[str] = []
    if not harness.code.strip():
        issues.append("harness code is empty")
    if harness.max_steps < 1 or harness.max_steps > _MAX_STEPS_CAP:
        issues.append(f"max_steps out of range: {harness.max_steps}")
    if harness.language == "python":
        if not has_finally_block(harness.code):
            issues.append("missing finally block for teardown")
        if not is_teardown_hardened(harness.code):
            issues.append("teardown is not properly guarded")
    return len(issues) == 0, issues