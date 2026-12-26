"""G2FUZZ-style executable Python input-generator synthesis & zero-network bwrap execution."""

from __future__ import annotations

import ast
import contextlib
import hashlib
import json
import math
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fuzzer_llm.verification.seed_synth import (
    run_seed_generator_in_bwrap,
    validate_seed_generator_ast,
)

__all__ = [
    "BlockerHint",
    "GeneratedSeed",
    "G2FuzzBatchResult",
    "GeneratorVariant",
    "shannon_entropy",
    "extract_literals_from_blockers",
    "synthesize_g2fuzz_script",
    "validate_generator_script_ast",
    "run_g2fuzz_generator_in_bwrap",
    "run_g2fuzz_boost",
    "evolve_generator_scripts",
]


@dataclass
class BlockerHint:
    """A single coverage blocker hint extracted from a target's source or trace."""

    file: str = ""
    line: int = 0
    function: str = ""
    literals: list[str] = field(default_factory=list)
    reason: str = ""


@dataclass
class GeneratedSeed:
    """A single generated seed file with metadata."""

    filename: str
    path: str
    sha256: str
    size_bytes: int
    entropy: float
    generator_name: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "filename": self.filename,
            "path": self.path,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "entropy": self.entropy,
            "generator_name": self.generator_name,
        }


@dataclass
class G2FuzzBatchResult:
    """Result of a G2FUZZ seed-generation batch."""

    ok: bool
    target_id: str
    seeds_generated: int
    unique_seeds_added: int
    seeds: list[GeneratedSeed]
    sandbox_used: bool
    generator_script: str
    stderr_tail: str = ""
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "target_id": self.target_id,
            "seeds_generated": self.seeds_generated,
            "unique_seeds_added": self.unique_seeds_added,
            "seeds": [s.to_dict() for s in self.seeds],
            "sandbox_used": self.sandbox_used,
            "generator_script": self.generator_script,
            "stderr_tail": self.stderr_tail,
            "error": self.error,
        }


@dataclass
class GeneratorVariant:
    """A single candidate generator script evaluated during evolutionary mutation."""

    generation: int
    variant_id: str
    script_src: str
    edge_count: int
    new_edges: int
    parent_id: str | None = None
    kept: bool = False
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "generation": self.generation,
            "variant_id": self.variant_id,
            "script_src": self.script_src,
            "edge_count": self.edge_count,
            "new_edges": self.new_edges,
            "parent_id": self.parent_id,
            "kept": self.kept,
            "error": self.error,
        }


def shannon_entropy(data: bytes) -> float:
    """Exact Shannon entropy in bits/byte (0.0 for empty, up to 8.0)."""
    if not data:
        return 0.0
    freq: dict[int, int] = {}
    for b in data:
        freq[b] = freq.get(b, 0) + 1
    total = len(data)
    entropy = 0.0
    for count in freq.values():
        p = count / total
        entropy -= p * math.log2(p)
    return entropy


def _blocker_to_hint(b: dict[str, Any] | BlockerHint) -> BlockerHint:
    if isinstance(b, BlockerHint):
        return b
    return BlockerHint(
        file=str(b.get("file", "")),
        line=int(b.get("line", 0)),
        function=str(b.get("function", "")),
        literals=[str(x) for x in b.get("literals", [])],
        reason=str(b.get("reason", "")),
    )


def extract_literals_from_blockers(
    blockers: list[dict[str, Any]] | list[BlockerHint],
) -> list[bytes]:
    """Extract quoted strings, hex integers, and multi-char ASCII tokens from blockers."""
    seen: set[bytes] = set()
    out: list[bytes] = []

    def _add(raw: bytes) -> None:
        if raw and raw not in seen:
            seen.add(raw)
            out.append(raw)

    for b in blockers:
        hint = _blocker_to_hint(b)
        texts: list[str] = []
        if hint.reason:
            texts.append(hint.reason)
        if hint.function:
            texts.append(hint.function)
        for lit in hint.literals:
            texts.append(lit)
        if isinstance(b, dict):
            kind = b.get("kind", "")
            if kind:
                texts.append(str(kind))

        for text in texts:
            i = 0
            while i < len(text):
                if text[i] == '"' or text[i] == "'":
                    q = text[i]
                    j = i + 1
                    while j < len(text) and text[j] != q:
                        j += 1
                    if j < len(text):
                        _add(text[i + 1 : j].encode("utf-8", errors="replace"))
                    i = j + 1
                else:
                    i += 1

            k = 0
            while k < len(text):
                if text[k] == "0" and k + 1 < len(text) and text[k + 1] in ("x", "X"):
                    m = k + 2
                    while m < len(text) and text[m] in "0123456789abcdefABCDEF":
                        m += 1
                    if m > k + 2:
                        hex_str = text[k + 2 : m]
                        val = int(hex_str, 16)
                        _add(val.to_bytes((val.bit_length() + 7) // 8, "big"))
                        _add(val.to_bytes((val.bit_length() + 7) // 8, "little"))
                    k = m
                else:
                    k += 1

            for m in re.finditer(r"[A-Za-z0-9_\-\.]{3,}", text):
                tok = m.group(0)
                _add(tok.encode("ascii", errors="replace"))

    return out


def _strip_python_fences(source: str) -> str:
    """Strip surrounding ```python ... ``` fences if present."""
    text = source.strip()
    fence = "```"
    if not text.startswith(fence):
        return text
    lines = text.splitlines()
    if lines and lines[0].strip().startswith(fence):
        lines = lines[1:]
    if lines and lines[-1].strip() == fence:
        lines = lines[:-1]
    return "\n".join(lines).strip()


def _build_llm_synth_prompt(
    target_id: str,
    blockers: list[dict[str, Any]] | list[BlockerHint],
    literals: list[bytes],
    *,
    max_seeds: int,
) -> str:
    """Build a concise prompt describing the target, blockers, and literals."""
    hints = [_blocker_to_hint(b) for b in blockers]
    lit_hex = [lit.hex() for lit in literals[:32]]
    parts = [
        "Synthesize a self-contained Python 3 seed-generator script (stdlib only).",
        f"Target id: {target_id}",
        f"Goal: generate up to {max_seeds} diverse binary inputs into `Path(sys.argv[1])`.",
        "The script must expose `main()` and be runnable with `python gen.py <out_dir>`.",
        "Forbidden: network modules, subprocess, ctypes, eval/exec/__import__.",
        f"Blocker count: {len(hints)}",
    ]
    for h in hints[:8]:
        parts.append(
            f"- file={h.file} line={h.line} function={h.function} reason={h.reason}"
        )
    parts.append(f"Extracted literal hex tokens ({len(lit_hex)}): {lit_hex}")
    parts.append("Return ONLY the Python source code, optionally in a ```python fence.")
    return "\n".join(parts)


def synthesize_g2fuzz_script(
    target_id: str,
    blockers: list[dict[str, Any]] | list[BlockerHint],
    *,
    max_seeds: int = 24,
    extra_tokens: list[bytes] | None = None,
    llm_synthesizer: Callable[[str], str] | None = None,
) -> str:
    """Emit a self-contained Python 3 generator script (stdlib only)."""
    literals = extract_literals_from_blockers(blockers)
    if extra_tokens:
        for t in extra_tokens:
            if t not in literals:
                literals.append(t)

    if llm_synthesizer is not None:
        try:
            prompt = _build_llm_synth_prompt(
                target_id, blockers, literals, max_seeds=max_seeds
            )
            raw = llm_synthesizer(prompt)
            candidate = _strip_python_fences(raw) if isinstance(raw, str) else ""
            if candidate:
                seed_errs = validate_seed_generator_ast(candidate)
                gen_ok, gen_err = validate_generator_script_ast(candidate)
                if not seed_errs and gen_ok:
                    return candidate
        except Exception:
            # Fall back cleanly to the deterministic template.
            pass

    lit_json = json.dumps([lit.hex() for lit in literals])
    max_seeds_str = str(max_seeds)

    script = f'''"""G2FUZZ auto-generated seed generator for target: {target_id!r}."""
import json
import struct
import sys
import zlib
from pathlib import Path

LITERALS = [bytes.fromhex(h) for h in {lit_json}]
MAX_SEEDS = {max_seeds_str}

def _write(out_dir: Path, name: str, data: bytes) -> None:
    p = out_dir / name
    p.write_bytes(data)

def main() -> None:
    out_dir = Path(sys.argv[1])
    out_dir.mkdir(parents=True, exist_ok=True)
    count = 0

    def emit(name: str, data: bytes) -> None:
        nonlocal count
        if count >= MAX_SEEDS:
            return
        _write(out_dir, name, data)
        count += 1

    for i, lit in enumerate(LITERALS):
        if count >= MAX_SEEDS:
            break
        emit(f"lit_{{i:03d}}_raw.bin", lit + b"\\n")
        emit(f"lit_{{i:03d}}_pad.bin", lit + b"\\x00" * 16)
        emit(f"lit_{{i:03d}}_len16be.bin", struct.pack(">H", len(lit)) + lit)
        emit(f"lit_{{i:03d}}_len32le.bin", struct.pack("<I", len(lit)) + lit)
        crc = zlib.crc32(lit) & 0xFFFFFFFF
        emit(f"lit_{{i:03d}}_crcbe.bin", lit + struct.pack(">I", crc))
        emit(f"lit_{{i:03d}}_crcele.bin", lit + struct.pack("<I", crc))

    for i, lit in enumerate(LITERALS):
        if count >= MAX_SEEDS:
            break
        magic = lit[:4].ljust(4, b"\\x00")
        payload = lit
        frame = magic + struct.pack(">H", len(payload)) + payload + struct.pack(">I", zlib.crc32(payload) & 0xFFFFFFFF)
        emit(f"tlv_{{i:03d}}.bin", frame)

    emit("empty.bin", b"")
    emit("one_byte.bin", b"\\x00")
    emit("zeros_64.bin", b"\\x00" * 64)
    emit("ones_64.bin", b"\\xff" * 64)
    emit("boundary_7f.bin", struct.pack(">I", 0x7FFFFFFF))
    emit("boundary_80.bin", struct.pack(">I", 0x80000000))

    if LITERALS:
        nested = {{"token": LITERALS[0].decode("ascii", "replace"), "meta": {{"v": 1}}}}
        emit("nested_json.bin", json.dumps(nested).encode("utf-8"))

    seps = [b"\\x00", b"\\n", b":", b"=", b"/", b" "]
    for i in range(len(LITERALS)):
        for j in range(i + 1, len(LITERALS)):
            for s_idx, sep in enumerate(seps):
                if count >= MAX_SEEDS:
                    break
                emit(f"pair_{{i:02d}}_{{j:02d}}_s{{s_idx}}.bin", LITERALS[i] + sep + LITERALS[j])

if __name__ == "__main__":
    main()
'''
    return script


def validate_generator_script_ast(script: str) -> tuple[bool, str]:
    """Parse with ast.parse and statically block forbidden imports/calls."""
    try:
        tree = ast.parse(script)
    except SyntaxError as e:
        return False, f"SyntaxError: {e}"

    forbidden_modules = {"socket", "urllib", "http", "ftplib", "subprocess", "ctypes"}
    forbidden_calls = {"eval", "exec", "__import__"}
    forbidden_attr_calls = {("os", "system"), ("os", "popen"), ("shutil", "rmtree")}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                if top in forbidden_modules:
                    return False, f"Forbidden import: {alias.name}"
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                top = node.module.split(".")[0]
                if top in forbidden_modules:
                    return False, f"Forbidden from-import: {node.module}"
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                if func.id in forbidden_calls:
                    return False, f"Forbidden call: {func.id}"
            elif isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                pair = (func.value.id, func.attr)
                if pair in forbidden_attr_calls:
                    return False, f"Forbidden call: {func.value.id}.{func.attr}"
    return True, ""


def run_g2fuzz_generator_in_bwrap(
    script: str,
    out_dir: Path,
    *,
    dangerously_execute_created_code: bool,
    timeout_secs: int = 10,
    max_seed_bytes: int = 262144,
) -> tuple[bool, list[Path], str]:
    """Execute the generator script inside a zero-network bwrap sandbox."""
    if not dangerously_execute_created_code:
        raise PermissionError(
            "G2FUZZ script execution requires --dangerously-execute-created-code"
        )

    ok, err = validate_generator_script_ast(script)
    if not ok:
        return False, [], err

    bwrap = shutil.which("bwrap")
    if not bwrap:
        return False, [], "bwrap not found in PATH"

    python_exe = "/usr/bin/python3"
    if not Path(python_exe).is_file():
        python_exe = sys.executable

    out_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="g2fuzz_") as tmp:
        tmp_path = Path(tmp)
        work_dir = tmp_path / "work"
        scratch_out = tmp_path / "out"
        work_dir.mkdir()
        scratch_out.mkdir()
        gen_script = work_dir / "gen.py"
        gen_script.write_text(script, encoding="utf-8")

        cmd = [
            bwrap,
            "--unshare-all",
            "--unshare-net",
            "--die-with-parent",
            "--cap-drop", "ALL",
            "--clearenv",
            "--setenv", "PATH", "/usr/bin:/bin",
            "--ro-bind", "/usr", "/usr",
            "--ro-bind", "/lib", "/lib",
            "--ro-bind-try", "/lib64", "/lib64",
            "--ro-bind-try", "/bin", "/bin",
            "--proc", "/proc",
            "--dev", "/dev",
            "--tmpfs", "/tmp",
            "--ro-bind", str(work_dir), "/work",
            "--bind", str(scratch_out), "/out",
            "--chdir", "/tmp",
        ]

        py_parent = Path(python_exe).resolve().parent.parent
        if str(py_parent) != "/usr":
            cmd.extend(["--ro-bind", str(py_parent), str(py_parent)])

        cmd.extend([python_exe, "/work/gen.py", "/out"])

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout_secs,
            )
        except subprocess.TimeoutExpired:
            return False, [], f"bwrap timed out after {timeout_secs}s"
        except OSError as e:
            return False, [], f"bwrap spawn error: {e}"

        if result.returncode != 0:
            stderr_tail = result.stderr[-2048:] if result.stderr else ""
            return False, [], f"bwrap exit {result.returncode}: {stderr_tail}"

        seen_hashes: set[str] = set()
        for existing in out_dir.iterdir():
            if existing.is_file() and not existing.is_symlink():
                with contextlib.suppress(OSError):
                    seen_hashes.add(hashlib.sha256(existing.read_bytes()).hexdigest())
        collected: list[Path] = []
        for f in sorted(scratch_out.iterdir()):
            if not f.is_file() or f.is_symlink():
                continue
            if f.stat().st_size == 0 or f.stat().st_size > max_seed_bytes:
                continue
            data = f.read_bytes()
            digest = hashlib.sha256(data).hexdigest()
            if digest in seen_hashes:
                continue
            seen_hashes.add(digest)
            dest = out_dir / f.name
            try:
                dest.write_bytes(data)
            except OSError:
                continue
            collected.append(dest)

        return True, collected, ""


def run_g2fuzz_boost(
    target_id: str,
    corpus_dir: Path,
    blockers: list[dict[str, Any]],
    *,
    dangerously_execute_created_code: bool,
    max_seeds: int = 24,
    custom_script: str | None = None,
    llm_synthesizer: Callable[[str], str] | None = None,
) -> G2FuzzBatchResult:
    """Synthesize (or use custom) generator script and run it inside bwrap."""
    script = custom_script or synthesize_g2fuzz_script(
        target_id,
        blockers,
        max_seeds=max_seeds,
        llm_synthesizer=llm_synthesizer,
    )

    if not dangerously_execute_created_code:
        raise PermissionError(
            "Refusing to execute G2FUZZ generator inside bwrap without --dangerously-execute-created-code"
        )

    out_dir = corpus_dir
    try:
        ok, paths, err = run_g2fuzz_generator_in_bwrap(
            script,
            out_dir,
            dangerously_execute_created_code=dangerously_execute_created_code,
        )
    except PermissionError as e:
        return G2FuzzBatchResult(
            ok=False,
            target_id=target_id,
            seeds_generated=0,
            unique_seeds_added=0,
            seeds=[],
            sandbox_used=False,
            generator_script=script,
            error=str(e),
        )

    if not ok:
        return G2FuzzBatchResult(
            ok=False,
            target_id=target_id,
            seeds_generated=0,
            unique_seeds_added=0,
            seeds=[],
            sandbox_used=True,
            generator_script=script,
            error=err,
        )

    seeds: list[GeneratedSeed] = []
    new_seeds = 0
    for p in paths:
        try:
            data = p.read_bytes()
        except OSError:
            continue
        seeds.append(
            GeneratedSeed(
                filename=p.name,
                path=str(p),
                sha256=hashlib.sha256(data).hexdigest(),
                size_bytes=len(data),
                entropy=shannon_entropy(data),
                generator_name="g2fuzz_bwrap",
            )
        )
        new_seeds += 1

    return G2FuzzBatchResult(
        ok=True,
        target_id=target_id,
        seeds_generated=len(seeds),
        unique_seeds_added=new_seeds,
        seeds=seeds,
        sandbox_used=True,
        generator_script=script,
        error=None,
    )


def evolve_generator_scripts(
    initial_script: str,
    eval_coverage_fn: Callable[[Path], int],
    mutate_fn: Callable[[str, int, int], str],
    *,
    generations: int = 5,
    pop_size: int = 4,
    timeout_seconds: float = 10.0,
) -> list[GeneratorVariant]:
    """ELFuzz-style evolutionary mutation of generator scripts scored via coverage."""
    variants: list[GeneratorVariant] = []

    def _evaluate(
        generation: int,
        variant_id: str,
        script_src: str,
        parent_id: str | None,
    ) -> GeneratorVariant | None:
        seed_errs = validate_seed_generator_ast(script_src)
        if seed_errs:
            variants.append(
                GeneratorVariant(
                    generation=generation,
                    variant_id=variant_id,
                    script_src=script_src,
                    edge_count=0,
                    new_edges=0,
                    parent_id=parent_id,
                    kept=False,
                    error="; ".join(seed_errs),
                )
            )
            return None

        with tempfile.TemporaryDirectory(prefix="evolve_gen_") as tmp:
            out_dir = Path(tmp) / "out"
            out_dir.mkdir(parents=True, exist_ok=True)
            try:
                result = run_seed_generator_in_bwrap(
                    script_src,
                    out_dir,
                    timeout_seconds=int(timeout_seconds),
                )
            except Exception as e:  # pragma: no cover - defensive
                variants.append(
                    GeneratorVariant(
                        generation=generation,
                        variant_id=variant_id,
                        script_src=script_src,
                        edge_count=0,
                        new_edges=0,
                        parent_id=parent_id,
                        kept=False,
                        error=str(e),
                    )
                )
                return None

            if not getattr(result, "ok", False):
                variants.append(
                    GeneratorVariant(
                        generation=generation,
                        variant_id=variant_id,
                        script_src=script_src,
                        edge_count=0,
                        new_edges=0,
                        parent_id=parent_id,
                        kept=False,
                        error=getattr(result, "error", "") or "generator failed",
                    )
                )
                return None

            try:
                edges = int(eval_coverage_fn(out_dir))
            except Exception as e:
                variants.append(
                    GeneratorVariant(
                        generation=generation,
                        variant_id=variant_id,
                        script_src=script_src,
                        edge_count=0,
                        new_edges=0,
                        parent_id=parent_id,
                        kept=False,
                        error=str(e),
                    )
                )
                return None

        variant = GeneratorVariant(
            generation=generation,
            variant_id=variant_id,
            script_src=script_src,
            edge_count=edges,
            new_edges=edges,
            parent_id=parent_id,
            kept=False,
            error="",
        )
        variants.append(variant)
        return variant

    best = _evaluate(0, "gen0-v0", initial_script, None)
    if best is None:
        return variants
    best.kept = True
    best_script = initial_script
    best_edges = best.edge_count
    best_id = best.variant_id

    for gen in range(1, generations + 1):
        for idx in range(pop_size):
            variant_id = f"gen{gen}-v{idx}"
            try:
                mutant_src = mutate_fn(best_script, gen, idx)
            except Exception as e:
                variants.append(
                    GeneratorVariant(
                        generation=gen,
                        variant_id=variant_id,
                        script_src="",
                        edge_count=0,
                        new_edges=0,
                        parent_id=best_id,
                        kept=False,
                        error=str(e),
                    )
                )
                continue

            cand = _evaluate(gen, variant_id, mutant_src, best_id)
            if cand is None:
                continue
            if cand.edge_count > best_edges:
                cand.new_edges = cand.edge_count - best_edges
                cand.kept = True
                best_edges = cand.edge_count
                best_script = mutant_src
                best_id = variant_id
            else:
                cand.new_edges = 0
                cand.kept = False

    return variants