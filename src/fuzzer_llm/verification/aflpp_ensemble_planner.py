"""AFL++ Multi-Core Heterogeneous Ensemble Planner.

Implements a deterministic planner that produces a heterogeneous AFL++
deployment plan following official AFL++ best practices. The plan assigns a
dedicated ``-M main`` worker on core 0, optional specialized workers
(``cmplog``, ``asan``, ``ubsan``, ``mopt``) and distributes the remaining
cores across diverse power schedules.

Pure standard library only.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from typing import Any, Literal

__all__ = [
    "AflRole",
    "AflWorkerPlan",
    "AflEnsemblePlan",
    "plan_aflpp_ensemble",
]

AflRole = Literal[
    "main",
    "cmplog",
    "mopt",
    "explore",
    "rare",
    "coe",
    "asan",
    "ubsan",
    "laf_intel",
]

_POWER_SCHEDULES: tuple[str, ...] = ("explore", "rare", "coe", "lin", "quad", "mmopt")

_DEFAULT_ENV_VARS: dict[str, str] = {
    "AFL_SKIP_CPUFREQ": "1",
    "AFL_NO_AFFINITY": "1",
    "AFL_AUTORESUME": "1",
}

_SIMPLE_TOKEN_RE = re.compile(r"[A-Za-z0-9._/-]+")


def _safe_assign(name: str, value: str) -> str:
    """Return a shell assignment line for ``name=value``.

    Uses single quotes when ``value`` is a simple token (so ``parser`` becomes
    ``'parser'``) and falls back to :func:`shlex.quote` otherwise. This keeps
    ``bash -n`` happy while preventing ``$(...)``, backticks, and other
    metacharacters from executing.
    """

    if _SIMPLE_TOKEN_RE.fullmatch(value):
        return f"{name}='{value}'"
    return f"{name}={shlex.quote(value)}"


@dataclass(frozen=True)
class AflWorkerPlan:
    """Plan for a single AFL++ worker instance."""

    instance_id: str
    role: AflRole
    is_main: bool
    power_schedule: str
    binary_variant: str
    cli_flags: list[str] = field(default_factory=list)
    env_vars: dict[str, str] = field(default_factory=dict)
    rationale: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of this worker plan."""

        return {
            "instance_id": self.instance_id,
            "role": self.role,
            "is_main": self.is_main,
            "power_schedule": self.power_schedule,
            "binary_variant": self.binary_variant,
            "cli_flags": list(self.cli_flags),
            "env_vars": dict(self.env_vars),
            "rationale": self.rationale,
        }


@dataclass(frozen=True)
class AflEnsemblePlan:
    """Complete AFL++ heterogeneous ensemble deployment plan."""

    target_name: str
    total_cores: int
    sync_dir: str
    input_dir: str
    has_cmplog_binary: bool
    has_asan_binary: bool
    workers: list[AflWorkerPlan] = field(default_factory=list)
    recommended_env: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of the ensemble plan."""

        return {
            "target_name": self.target_name,
            "total_cores": self.total_cores,
            "sync_dir": self.sync_dir,
            "input_dir": self.input_dir,
            "has_cmplog_binary": self.has_cmplog_binary,
            "has_asan_binary": self.has_asan_binary,
            "workers": [worker.to_dict() for worker in self.workers],
            "recommended_env": dict(self.recommended_env),
        }

    def to_markdown(self) -> str:
        """Return a clean Markdown deployment table for the ensemble plan."""

        lines: list[str] = [
            f"# AFL++ Ensemble Deployment Plan: `{self.target_name}`",
            "",
            f"- **Total cores:** {self.total_cores}",
            f"- **Sync directory:** `{self.sync_dir}`",
            f"- **Input directory:** `{self.input_dir}`",
            f"- **CMPLOG binary:** {self.has_cmplog_binary}",
            f"- **ASAN binary:** {self.has_asan_binary}",
            "",
            "| Instance | Role | Main | Power Schedule | Binary Variant |",
            "|----------|------|:----:|----------------|----------------|",
        ]

        for worker in self.workers:
            lines.append(
                f"| `{worker.instance_id}` | {worker.role} "
                f"| {'**yes**' if worker.is_main else 'no'} "
                f"| {worker.power_schedule} "
                f"| {worker.binary_variant} |",
            )

        return "\n".join(lines) + "\n"

    def to_shell_script(self) -> str:
        """Return a POSIX-safe launch script template.

        All paths and arguments are quoted with :func:`shlex.quote` to prevent
        command injection.
        """

        lines: list[str] = [
            "#!/usr/bin/env bash",
            "# AFL++ heterogeneous ensemble launch script (generated).",
            "set -euo pipefail",
            "",
            _safe_assign("TARGET", self.target_name),
            _safe_assign("SYNC_DIR", self.sync_dir),
            _safe_assign("INPUT_DIR", self.input_dir),
            "",
            'mkdir -p "$SYNC_DIR"',
            "",
        ]

        for worker in self.workers:
            quoted_flags = " ".join(shlex.quote(flag) for flag in worker.cli_flags)
            lines.append(f"# {worker.instance_id} ({worker.role})")
            lines.append(f'AFL_POWERSCHEDULE="{worker.power_schedule}"')
            lines.append(f'AFL_BINARY_VARIANT="{worker.binary_variant}"')
            lines.append(_safe_assign("AFL_INSTANCE_ID", worker.instance_id))
            for key, value in worker.env_vars.items():
                lines.append(f'export {key}={shlex.quote(value)}')
            lines.append(
                'AFL_TARGET="$TARGET" AFL_SYNC="$SYNC_DIR" '
                'AFL_INPUT="$INPUT_DIR" '
                f'AFL_FLAGS={shlex.quote(quoted_flags)}',
            )
            lines.append(
                'echo "Launching $AFL_INSTANCE_ID with flags $AFL_FLAGS '
                'and schedule $AFL_POWERSCHEDULE"',
            )
            lines.append(
                f'afl-fuzz -i "$INPUT_DIR" -o "$SYNC_DIR" '
                f'{quoted_flags} -- "$TARGET" @@ &',
            )
            lines.append("")

        lines.append("wait")

        return "\n".join(lines)


def _build_main_worker(instance_id: str, binary_path: str) -> AflWorkerPlan:
    return AflWorkerPlan(
        instance_id=instance_id,
        role="main",
        is_main=True,
        power_schedule="fast",
        binary_variant="standard",
        cli_flags=["-M", "main", "-p", "fast"],
        env_vars={
            **_DEFAULT_ENV_VARS,
            "AFL_FINAL_SYNC": "1",
        },
        rationale=(
            "Core 0 is the dedicated main fuzzer (-M main) using the fast power "
            "schedule with final corpus sync enabled."
        ),
    )


def _build_cmplog_worker(
    instance_id: str,
    cmplog_binary_path: str,
    binary_path: str,
) -> AflWorkerPlan:
    return AflWorkerPlan(
        instance_id=instance_id,
        role="cmplog",
        is_main=False,
        power_schedule="lin",
        binary_variant="cmplog",
        cli_flags=[
            "-S",
            instance_id,
            "-c",
            cmplog_binary_path,
            "-l",
            "2",
        ],
        env_vars={
            **_DEFAULT_ENV_VARS,
            "AFL_DISABLE_TRIM": "1",
        },
        rationale=(
            "Dedicated cmplog mutation node (-S cmplog -c) running the cmplog "
            "instrumented binary with trimming disabled for maximal coverage."
        ),
    )


def _build_asan_worker(
    instance_id: str,
    asan_binary_path: str,
) -> AflWorkerPlan:
    return AflWorkerPlan(
        instance_id=instance_id,
        role="asan",
        is_main=False,
        power_schedule="exploit",
        binary_variant="asan",
        cli_flags=["-S", instance_id, "-p", "exploit"],
        env_vars={
            **_DEFAULT_ENV_VARS,
            "AFL_DISABLE_TRIM": "1",
        },
        rationale=(
            "Dedicated ASAN worker (-S asan) using the exploit power schedule "
            "to aggressively trigger memory-safety violations."
        ),
    )


def _build_ubsan_worker(
    instance_id: str,
    ubsan_binary_path: str,
) -> AflWorkerPlan:
    return AflWorkerPlan(
        instance_id=instance_id,
        role="ubsan",
        is_main=False,
        power_schedule="exploit",
        binary_variant="ubsan",
        cli_flags=["-S", instance_id, "-p", "exploit"],
        env_vars={
            **_DEFAULT_ENV_VARS,
            "AFL_DISABLE_TRIM": "1",
        },
        rationale=(
            "Dedicated UBSAN worker (-S ubsan) using the exploit power schedule "
            "to detect undefined-behavior violations."
        ),
    )


def _build_mopt_worker(instance_id: str) -> AflWorkerPlan:
    return AflWorkerPlan(
        instance_id=instance_id,
        role="mopt",
        is_main=False,
        power_schedule="explore",
        binary_variant="standard",
        cli_flags=["-S", instance_id, "-L", "0", "-p", "explore"],
        env_vars={
            **_DEFAULT_ENV_VARS,
            "AFL_DISABLE_TRIM": "1",
        },
        rationale=(
            "Dedicated MOpt worker (-S mopt -L 0) using the explore power "
            "schedule with minimal-length optimization enabled."
        ),
    )


def _build_secondary_worker(
    instance_id: str,
    power_schedule: str,
    disable_trim: bool,
) -> AflWorkerPlan:
    return AflWorkerPlan(
        instance_id=instance_id,
        role="explore",
        is_main=False,
        power_schedule=power_schedule,
        binary_variant="standard",
        cli_flags=["-S", instance_id, "-p", power_schedule],
        env_vars={
            **_DEFAULT_ENV_VARS,
            **({"AFL_DISABLE_TRIM": "1"} if disable_trim else {}),
        },
        rationale=(
            f"Heterogeneous secondary worker using the '{power_schedule}' power "
            "schedule to diversify exploration across the corpus."
        ),
    )


def plan_aflpp_ensemble(
    target_name: str,
    *,
    total_cores: int = 8,
    input_dir: str = "corpus_in",
    sync_dir: str = "afl_out",
    binary_path: str = "./target.afl",
    cmplog_binary_path: str | None = None,
    asan_binary_path: str | None = None,
    ubsan_binary_path: str | None = None,
    dict_path: str | None = None,
) -> AflEnsemblePlan:
    """Plan a heterogeneous AFL++ multi-core ensemble.

    Args:
        target_name: Logical name of the fuzzing target.
        total_cores: Number of cores to use, clamped to ``1..128``.
        input_dir: Input corpus directory.
        sync_dir: Shared sync directory for corpus exchange.
        binary_path: Path to the target binary.
        cmplog_binary_path: Path to the cmplog binary (enables cmplog worker).
        asan_binary_path: Path to the ASAN binary (enables asan worker).
        ubsan_binary_path: Path to the UBSAN binary (enables ubsan worker).
        dict_path: Optional dictionary file path.

    Returns:
        A fully resolved :class:`AflEnsemblePlan`.
    """

    total_cores = max(1, min(128, total_cores))

    workers: list[AflWorkerPlan] = []
    used = 0

    # Core 0 is always the dedicated main fuzzer.
    workers.append(_build_main_worker("main", binary_path))
    used += 1

    def _assign(builder) -> bool:
        nonlocal used
        if used >= total_cores:
            return False
        workers.append(builder())
        used += 1
        return True

    # Specialized workers, gated by core count and binary availability.
    if cmplog_binary_path and total_cores >= 2:
        _assign(
            lambda: _build_cmplog_worker(
                f"cmplog_{used:02d}",
                cmplog_binary_path,
                binary_path,
            ),
        )

    if asan_binary_path and total_cores >= 3:
        _assign(
            lambda: _build_asan_worker(f"asan_{used:02d}", asan_binary_path),
        )

    if total_cores >= 3:
        _assign(lambda: _build_mopt_worker(f"mopt_{used:02d}"))

    if ubsan_binary_path and total_cores >= 5:
        _assign(
            lambda: _build_ubsan_worker(f"ubsan_{used:02d}", ubsan_binary_path),
        )

    # Distribute remaining cores across diverse power schedules.
    while used < total_cores:
        power_schedule = _POWER_SCHEDULES[used % len(_POWER_SCHEDULES)]
        disable_trim = (used % 100) < 35
        _assign(
            lambda ps=power_schedule, dt=disable_trim: _build_secondary_worker(
                f"worker_{used:02d}",
                ps,
                dt,
            ),
        )

    return AflEnsemblePlan(
        target_name=target_name,
        total_cores=total_cores,
        sync_dir=sync_dir,
        input_dir=input_dir,
        has_cmplog_binary=cmplog_binary_path is not None,
        has_asan_binary=asan_binary_path is not None,
        workers=workers,
        recommended_env=dict(_DEFAULT_ENV_VARS),
    )
