from __future__ import annotations

import ast
import hashlib
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from fuzzer_llm.verification.sandbox import SandboxPolicy, build_bwrap_cmd, build_scrubbed_env


@dataclass(frozen=True)
class SeedSynthResult:
    ok: bool
    seeds_written: int
    seed_files: list[str] = field(default_factory=list)
    rejected_reasons: list[str] = field(default_factory=list)
    error: str = ""


def validate_seed_generator_ast(script_src: str) -> list[str]:
    """Static AST safety check: reject subprocess, os.system, socket, urllib, http, shutil.rmtree, eval, exec, __import__."""
    forbidden_names = {
        "subprocess",
        "os.system",
        "socket",
        "urllib",
        "http",
        "shutil.rmtree",
        "eval",
        "exec",
        "__import__",
        "symlink_to",
        "hardlink_to",
        "importlib",
    }
    forbidden_modules = {"subprocess", "socket", "urllib", "http", "shutil", "os"}
    errors: list[str] = []
    try:
        tree = ast.parse(script_src)
    except SyntaxError as exc:
        return [f"Syntax error: {exc}"]

    for node in ast.walk(tree):
        # Check function calls
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec", "__import__"}:
                errors.append(f"Forbidden function call: {node.func.id}")
            elif (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and f"{node.func.value.id}.{node.func.attr}" in forbidden_names
            ):
                errors.append(f"Forbidden attribute call: {node.func.value.id}.{node.func.attr}")
            elif (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in forbidden_modules
            ):
                errors.append(f"Forbidden module access: {node.func.value.id}")

        # Check imports
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] in forbidden_modules:
                    errors.append(f"Forbidden import: {alias.name}")
        elif (
            isinstance(node, ast.ImportFrom)
            and node.module
            and node.module.split(".")[0] in forbidden_modules
        ):
            errors.append(f"Forbidden import from: {node.module}")

    return errors


def run_seed_generator_in_bwrap(
    script_src: str,
    out_dir: Path,
    *,
    max_seeds: int = 32,
    max_seed_bytes: int = 16384,
    timeout_seconds: int = 10,
    policy: SandboxPolicy | None = None,
) -> SeedSynthResult:
    """Validate script AST, execute strictly inside zero-network bwrap, copy bounded unique seeds to out_dir."""
    if shutil.which("bwrap") is None:
        return SeedSynthResult(ok=False, seeds_written=0, error="bwrap unavailable")

    ast_errors = validate_seed_generator_ast(script_src)
    if ast_errors:
        return SeedSynthResult(
            ok=False,
            seeds_written=0,
            rejected_reasons=ast_errors,
        )

    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    seed_dest_dir = out_dir

    active_policy = policy or SandboxPolicy(timeout_seconds=float(timeout_seconds))

    with tempfile.TemporaryDirectory(prefix="fuzzerllm-g2fuzz-") as tmp_dir:
        tmp_path = Path(tmp_dir)
        work_dir = tmp_path / "work"
        gen_seeds_dir = work_dir / "gen_seeds"
        work_dir.mkdir()
        gen_seeds_dir.mkdir()

        script_path = work_dir / "gen.py"
        script_path.write_text(script_src, encoding="utf-8")

        # Wrapper ensures generate_seeds("/work/gen_seeds") is called if script defines it.
        wrapper_path = work_dir / "_run_gen.py"
        wrapper_path.write_text(
            "import importlib.util, pathlib\n"
            "out = pathlib.Path('/work/gen_seeds')\n"
            "out.mkdir(parents=True, exist_ok=True)\n"
            "spec = importlib.util.spec_from_file_location('gen', '/work/gen.py')\n"
            "mod = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(mod)\n"
            "if callable(getattr(mod, 'generate_seeds', None)):\n"
            "    mod.generate_seeds(out)\n",
            encoding="utf-8",
        )

        bwrap_args = build_bwrap_cmd(
            argv=["/usr/bin/python3", "-s", "/work/_run_gen.py"],
            work_dir=work_dir,
            env=build_scrubbed_env(extra={"PYTHONDONTWRITEBYTECODE": "1"}),
            policy=active_policy,
        )

        try:
            subprocess.run(
                bwrap_args,
                stdin=subprocess.DEVNULL,
                check=True,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
            )
        except subprocess.TimeoutExpired:
            return SeedSynthResult(ok=False, seeds_written=0, error="Timeout during execution")
        except subprocess.CalledProcessError as exc:
            return SeedSynthResult(
                ok=False,
                seeds_written=0,
                error=f"Execution failed: {(exc.stderr or '').strip()}",
            )
        except Exception as exc:  # noqa: BLE001
            return SeedSynthResult(ok=False, seeds_written=0, error=str(exc))

        seen_hashes: set[bytes] = set()
        final_seed_paths: list[str] = []
        count = 0

        gen_seeds_resolved = gen_seeds_dir.resolve()

        for seed_file in sorted(gen_seeds_dir.iterdir()):
            if seed_file.is_symlink():
                continue
            if not seed_file.is_file():
                continue
            if count >= max_seeds:
                break
            resolved_path = seed_file.resolve()
            if not resolved_path.is_relative_to(gen_seeds_resolved):
                continue
            file_size = seed_file.stat().st_size
            if file_size == 0 or file_size > max_seed_bytes:
                continue
            file_hash = hashlib.sha256(seed_file.read_bytes()).digest()
            if file_hash in seen_hashes:
                continue
            seen_hashes.add(file_hash)
            dest_path = seed_dest_dir / f"gen_seed_{count:03d}.bin"
            shutil.copy2(seed_file, dest_path)
            final_seed_paths.append(str(dest_path))
            count += 1

        return SeedSynthResult(
            ok=True,
            seeds_written=count,
            seed_files=final_seed_paths,
        )
