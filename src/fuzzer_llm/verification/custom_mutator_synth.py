"""Wave F M529: Static Structure-Aware Custom Mutator Synthesizer and Validator.

Pure stdlib, fully static/offline. Synthesized mutators are NEVER executed.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from typing import Any

FORBIDDEN_IMPORTS = {
    "os", "sys", "subprocess", "socket", "ctypes",
    "shutil", "http", "urllib", "importlib",
}
FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__", "open"}
C_FORBIDDEN_CALLS = ("system(", "popen(", "execve(", "fork(", "strcpy(", "gets(")


def _extract_tokens(grammar: Any) -> list[str]:
    if isinstance(grammar, dict):
        items = grammar.get("tokens")
        if isinstance(items, list):
            return items
        return []
    if isinstance(grammar, (list, tuple)):
        return list(grammar)
    tokens = getattr(grammar, "tokens", None)
    if tokens:
        return list(tokens)
    return []


def _sanitize_tokens(raw: list[str]) -> list[str]:
    out: list[str] = []
    for tok in raw:
        s = str(tok).strip()
        safe = s.encode("ascii", "ignore").decode("ascii")
        safe = re.sub(r"[^A-Za-z0-9_.\-/]", "", safe)
        if safe:
            out.append(safe)
    return out[:64]


def _format_family(tokens: list[str]) -> str:
    joined = " ".join(tokens)
    if "{" in joined and "}" in joined:
        return "braces"
    if ":" in joined:
        return "colon"
    return "flat"


_PY_TEMPLATE = '''\
"""Auto-generated custom mutator (static, stdlib-only)."""
import random
import struct


def custom_mutator(data: bytes, max_size: int, seed: int) -> bytes:
    max_size = int(max_size)
    if max_size <= 0:
        return data
    rng = random.Random(seed)
    tokens = {tokens!r}
    buf = bytearray()
    if data:
        buf.extend(data)
    if tokens:
        n = rng.randint(0, 3)
        for _ in range(n):
            buf.extend(b" ")
            buf.extend(rng.choice(tokens).encode("ascii"))
            buf.extend(b" ")
    for _ in range(rng.randint(0, 4)):
        idx = rng.randrange(len(buf)) if buf else 0
        buf[idx] = rng.getrandbits(8)
    framing = struct.pack("<I", len(buf))
    buf = framing + bytes(buf)
    if len(buf) > max_size:
        buf = buf[:max_size]
    return bytes(buf)
'''


_C_TEMPLATE = '''\
/* Auto-generated custom mutator (static, stdlib-only). */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define MUTATOR_TOKENS {tokens}

size_t LLVMFuzzerCustomMutator(uint8_t *Data, size_t Size,
                               size_t MaxSize, unsigned int Seed) {
  if (MaxSize == 0) return Size;
  if (Size == 0 || Data == NULL) return MaxSize;
  if (Size > MaxSize) Size = MaxSize;

  uint8_t *out = malloc(MaxSize);
  if (out == NULL) return Size;
  memcpy(out, Data, Size);

  static const char *tokens[] = {splice};
  unsigned int seed = (Seed == 0) ? 1 : Seed;
  srand(seed);
  int ntok = (int)(sizeof(tokens) / sizeof(tokens[0]));
  for (unsigned int i = 0; i < (unsigned int)(Seed % 4 + 1); i++) {
    if (Size >= MaxSize) break;
    if (ntok > 0) {
      int tl = (int)strlen(tokens[Seed % (unsigned int)ntok]);
      if (Size + (size_t)tl < MaxSize) {
        memcpy(out + Size, tokens[Seed % (unsigned int)ntok], (size_t)tl);
        Size += (size_t)tl;
      }
    }
  }

  if (Size > 0) {
    unsigned int idx = Seed % (unsigned int)Size;
    out[idx] = (uint8_t)(Seed % 256u);
  }

  return Size;
}
'''


def _build_c_source(tokens: list[str]) -> str:
    splice_tokens = ", ".join(f'"{t}"' for t in tokens)
    if not splice_tokens:
        splice_tokens = '"__none__"'
    return _C_TEMPLATE.replace("{tokens}", repr(tokens)).replace("{splice}", splice_tokens)


def synthesize_custom_mutator(grammar: Any, language: str = "python", *,
                              target_name: str = "target") -> MutatorSpec:
    raw = _extract_tokens(grammar)
    tokens = _sanitize_tokens(raw)
    family = _format_family(tokens)

    if language == "c":
        source = _build_c_source(tokens)
        entry = "LLVMFuzzerCustomMutator"
    else:
        language = "python"
        source = _PY_TEMPLATE.format(tokens=tokens)
        entry = "custom_mutator"

    return MutatorSpec(
        language=language,
        target_name=target_name,
        entry_point=entry,
        source_code=source,
        tokens=tokens,
        format_family=family,
    )


def validate_mutator_source(spec: MutatorSpec) -> MutatorValidation:
    issues: list[str] = []
    ok = True
    has_entry = False
    has_bounds = False

    if spec.language == "python":
        try:
            tree = ast.parse(spec.source_code)
        except SyntaxError as exc:
            issues.append(f"python syntax error: {exc}")
            return MutatorValidation(
                ok=False, language=spec.language, issues=issues,
                has_entry_point=False, has_bounds_guard=False,
            )
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.split(".")[0] in FORBIDDEN_IMPORTS:
                        issues.append(f"forbidden import: {alias.name}")
            elif isinstance(node, ast.ImportFrom):
                if node.module and node.module.split(".")[0] in FORBIDDEN_IMPORTS:
                    issues.append(f"forbidden relative import: {node.module}")
            elif isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name) and func.id in FORBIDDEN_CALLS:
                    issues.append(f"forbidden call: {func.id}")
                if isinstance(func, ast.Attribute) and func.attr == "system":
                    issues.append(f"forbidden call: {func.attr}")
            elif isinstance(node, ast.FunctionDef) and node.name == "custom_mutator":
                has_entry = True
                for stmt in ast.walk(node):
                    if isinstance(stmt, ast.Compare) and any(
                        isinstance(op, (ast.Lt, ast.LtE, ast.GtE))
                        for op in stmt.ops
                    ):
                        has_bounds = True
        if not has_entry:
            issues.append("missing custom_mutator entry point")
        ok = not issues
    else:
        src = spec.source_code
        if "LLVMFuzzerCustomMutator" not in src:
            issues.append("missing LLVMFuzzerCustomMutator entry point")
        if "MaxSize" not in src:
            issues.append("missing MaxSize bounds parameter")
        elif "(" in src and ")" in src and "MaxSize" in src:
            has_bounds = True
        if src.count("{") != src.count("}"):
            issues.append("unbalanced braces")
        for dangerous in C_FORBIDDEN_CALLS:
            if dangerous in src:
                issues.append("forbidden call: {}".format(dangerous.strip("()")))
        ok = not issues

    return MutatorValidation(
        ok=ok, language=spec.language, issues=issues,
        has_entry_point=has_entry, has_bounds_guard=has_bounds,
    )


@dataclass
class MutatorSpec:
    language: str
    target_name: str
    entry_point: str
    source_code: str
    tokens: list[str] = field(default_factory=list)
    format_family: str = "flat"

    def to_dict(self) -> dict:
        return {
            "language": self.language,
            "target_name": self.target_name,
            "entry_point": self.entry_point,
            "source_code": self.source_code,
            "tokens": self.tokens,
            "format_family": self.format_family,
        }


@dataclass
class MutatorValidation:
    ok: bool
    language: str
    issues: list[str] = field(default_factory=list)
    has_entry_point: bool = False
    has_bounds_guard: bool = False

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "language": self.language,
            "issues": self.issues,
            "has_entry_point": self.has_entry_point,
            "has_bounds_guard": self.has_bounds_guard,
        }