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
    count = 0
    for file_path in sorted(source_root.rglob("*")):
        if count >= max_files:
            break
        if not file_path.is_file():
            continue
        if any(part in _SKIP_DIRS for part in file_path.parts):
            continue
        ext = file_path.suffix.lower()
        language = ext_to_lang.get(ext)
        if language is None:
            continue
        count += 1
        if language == "python":
            found = _discover_python(file_path)
        elif language == "cpp":
            found = _discover_cpp(file_path)
        elif language == "rust":
            found = _discover_rust(file_path)
        else:
            found = _discover_go(file_path)
        for target in found:
            key = (target.type_name, target.file_path)
            if key in seen:
                continue
            seen.add(key)
            targets.append(target)
    return targets


def _python_dispatch(target: StatefulTarget, max_steps: int) -> str:
    """Build the Python Atheris dispatch loop body."""
    mutators = target.mutator_methods
    readers = target.reader_methods
    teardown = target.teardown_methods
    mutator_names = [m.name for m in mutators]
    reader_names = [m.name for m in readers]
    teardown_names = [m.name for m in teardown]
    lines: list[str] = []
    lines.append("    try:")
    lines.append(f"        obj = target_pkg.{target.type_name}()")
    if mutators:
        lines.append(f"        for _ in range(fdp.ConsumeIntInRange(1, {max_steps})):")
        lines.append(
            "            op = fdp.ConsumeIntInRange(0, "
            f"{len(mutator_names) - 1})"
        )
        lines.append("            if op == 0:")
        lines.append(f"                obj.{mutator_names[0]}()")
        for i, name in enumerate(mutator_names[1:], start=1):
            lines.append(f"            elif op == {i}:")
            lines.append(f"                obj.{name}()")
    if readers:
        lines.append(f"        for _ in range(fdp.ConsumeIntInRange(1, {max_steps})):")
        lines.append(
            "            op = fdp.ConsumeIntInRange(0, "
            f"{len(reader_names) - 1})"
        )
        lines.append("            if op == 0:")
        lines.append(f"                obj.{reader_names[0]}()")
        for i, name in enumerate(reader_names[1:], start=1):
            lines.append(f"            elif op == {i}:")
            lines.append(f"                obj.{name}()")
    lines.append("    except (ValueError, TypeError, KeyError, IndexError):")
    lines.append("        pass")
    lines.append("    finally:")
    lines.append("        try:")
    for name in teardown_names:
        lines.append(f"            obj.{name}()")
    lines.append("        except Exception:")
    lines.append("            pass")
    return "\n".join(lines)


def _synthesize_python(
    target: StatefulTarget, module_import: str, max_steps: int
) -> str:
    """Generate a real Atheris Python harness."""
    body = _python_dispatch(target, max_steps)
    code = (
        "import atheris\n"
        "import sys\n\n"
        "sys.path.insert(0, 'src')\n"
        f"import {module_import} as target_pkg\n\n\n"
        "if __name__ == \"__main__\":\n"
        "    atheris.Setup(sys.argv, TestOneInput)\n"
        "    atheris.Fuzz()\n\n\n"
        "def TestOneInput(data: bytes) -> None:\n"
        "    fdp = atheris.FuzzedDataProvider(data)\n"
        + body
    )
    return code


def _synthesize_cpp(target: StatefulTarget, max_steps: int) -> str:
    """Generate a C++ LLVMFuzzerTestOneInput harness."""
    mutators = [m.name for m in target.mutator_methods]
    readers = [m.name for m in target.reader_methods]
    teardown = [m.name for m in target.teardown_methods]
    lines: list[str] = []
    lines.append("#include <FuzzedDataProvider.h>")
    lines.append("#include <string>")
    lines.append('extern "C" {')
    lines.append(
        "int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size);"
    )
    lines.append("}")
    lines.append("")
    lines.append(
        'extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {'
    )
    lines.append("  FuzzedDataProvider fdp(Data, Size);")
    lines.append(f"  {target.type_name} obj;")
    if mutators:
        lines.append(
            f"  for (int i = fdp.ConsumeIntInRange(1, {max_steps}); i > 0; --i) {{"
        )
        lines.append(
            f"    switch (fdp.ConsumeIntInRange(0, {len(mutators) - 1})) {{"
        )
        for i, name in enumerate(mutators):
            lines.append(f"      case {i}: obj.{name}(); break;")
        lines.append("    }")
        lines.append("  }")
    if readers:
        lines.append(
            f"  for (int i = fdp.ConsumeIntInRange(1, {max_steps}); i > 0; --i) {{"
        )
        lines.append(
            f"    switch (fdp.ConsumeIntInRange(0, {len(readers) - 1})) {{"
        )
        for i, name in enumerate(readers):
            lines.append(f"      case {i}: obj.{name}(); break;")
        lines.append("    }")
        lines.append("  }")
    lines.append(f"  for (const auto &fn : {{[] {{ obj.{teardown[0]}(); }}")
    for name in teardown[1:]:
        lines.append(f"              , [] {{ obj.{name}(); }}")
    lines.append("  }) {")
    lines.append("    try { fn(); } catch (...) {}")
    lines.append("  }")
    lines.append("  return 0;")
    lines.append("}")
    return "\n".join(lines)


def _synthesize_rust(target: StatefulTarget, max_steps: int) -> str:
    """Generate a Rust libfuzzer harness."""
    mutators = [m.name for m in target.mutator_methods]
    readers = [m.name for m in target.reader_methods]
    teardown = [m.name for m in target.teardown_methods]
    lines: list[str] = []
    lines.append("#![deny(warnings)]")
    lines.append("use libfuzzer_sys::fuzz_target")
    lines.append("")
    lines.append("fuzz_target!(|data: &[u8]| {")
    lines.append(f"    let mut obj = {target.type_name}::new()")
    if mutators:
        lines.append(
            f"    for _ in 0..(data.first().copied().unwrap_or(0) as usize).min({max_steps}) {{"
        )
        lines.append(
            f"        match data.get(1).copied().unwrap_or(0) as usize % {len(mutators)} {{"
        )
        for i, name in enumerate(mutators):
            lines.append(f"            {i} => obj.{name}()")
        lines.append("            _ => {}")
        lines.append("        }")
        lines.append("    }")
    if readers:
        lines.append(
            f"    for _ in 0..(data.first().copied().unwrap_or(0) as usize).min({max_steps}) {{"
        )
        lines.append(
            f"        match data.get(1).copied().unwrap_or(0) as usize % {len(readers)} {{"
        )
        for i, name in enumerate(readers):
            lines.append(f"            {i} => {{ let _ = obj.{name}() }}")
        lines.append("            _ => {}")
        lines.append("        }")
        lines.append("    }")
    for name in teardown:
        lines.append(f"    let _ = obj.{name}()")
    lines.append("})")
    return "\n".join(lines)


def _synthesize_go(target: StatefulTarget, max_steps: int) -> str:
    """Generate a Go testing.F harness."""
    mutators = [m.name for m in target.mutator_methods]
    readers = [m.name for m in target.reader_methods]
    teardown = [m.name for m in target.teardown_methods]
    func_name = f"FuzzStateful{target.type_name}"
    lines: list[str] = []
    lines.append("package fuzzer")
    lines.append("")
    lines.append("import (")
    lines.append('    "bytes"')
    lines.append('    "testing"')
    lines.append(")")
    lines.append("")
    lines.append(f"func {func_name}(t *testing.F) {{")
    lines.append("    t.Fuzz(func(t *testing.T, data []byte) {{")
    lines.append("        fdp := bytes.NewReader(data)")
    lines.append(f"        obj := &{target.type_name}{{}}")
    if mutators:
        lines.append(f"        for i := 0; i < {max_steps}; i++ {{")
        lines.append(
            f"            switch fdp.ReadByte() % {len(mutators)} {{"
        )
        for i, name in enumerate(mutators):
            lines.append(f"            case {i}: obj.{name}()")
        lines.append("            }")
        lines.append("        }")
    if readers:
        lines.append(f"        for i := 0; i < {max_steps}; i++ {{")
        lines.append(
            f"            switch fdp.ReadByte() % {len(readers)} {{"
        )
        for i, name in enumerate(readers):
            lines.append(f"            case {i}: obj.{name}()")
        lines.append("            }")
        lines.append("        }")
    for name in teardown:
        lines.append(f"        obj.{name}()")
    lines.append("    })")
    lines.append("}")
    return "\n".join(lines)


def synthesize_stateful_harness(
    target: StatefulTarget, *, module_import: str = "target_pkg", max_steps: int = 16
) -> StatefulHarness:
    """Synthesize a state-machine fuzz harness for ``target``."""
    language = target.language
    if language == "python":
        code = _synthesize_python(target, module_import, max_steps)
        filename = f"harness_{target.type_name}_fuzz.py"
    elif language == "cpp":
        code = _synthesize_cpp(target, max_steps)
        filename = f"harness_{target.type_name}_fuzz.cpp"
    elif language == "rust":
        code = _synthesize_rust(target, max_steps)
        filename = f"harness_{target.type_name}_fuzz.rs"
    else:
        code = _synthesize_go(target, max_steps)
        filename = f"harness_{target.type_name}_fuzz.go"
    return StatefulHarness(
        target=target,
        filename=filename,
        language=language,
        code=code,
        max_steps=max_steps,
    )
