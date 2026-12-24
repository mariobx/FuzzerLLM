# M121: Tiered Sandbox Policy, Detector & Install Guidance

## Goal
Create `src/fuzzer_llm/verification/sandbox.py` — a **zero-execution-by-default** sandbox policy, availability detector, command builder, and OS-aware install-guidance formatter for FuzzerLLM's opt-in `--dangerously-execute-created-code` / `fuzzerllm verify` runner.

## Hard Constraints
- **Pure stdlib only** (`dataclasses`, `os`, `platform`, `shutil`, `typing`, `pathlib`). Zero new dependencies.
- **Zero execution** inside this module (`shutil.which` and filesystem/OS checks only — never run `subprocess.run`).
- Must stay 100% machine-agnostic (no hardcoded user names, hosts, or paths).
- Must pass `.venv/bin/ruff check` (rules `E,F,I,UP,B,SIM`) and type hints cleanly (`from __future__ import annotations`).

## Exact File to Create
`src/fuzzer_llm/verification/sandbox.py`

## Exact Public API (Implement Verbatim)

```python
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

SandboxTier = Literal[
    "incus",
    "docker",
    "podman",
    "bwrap",
    "rlimit-unsandboxed",
]

SANDBOX_PRIORITY: tuple[SandboxTier, ...] = (
    "incus",
    "docker",
    "podman",
    "bwrap",
)


class SandboxUnavailableError(RuntimeError):
    """Raised when no acceptable sandbox backend is available for executing generated code."""

    def __init__(self, message: str, install_guide: str = "") -> None:
        super().__init__(message)
        self.install_guide = install_guide


@dataclass(frozen=True)
class SandboxInfo:
    tier: SandboxTier
    available: bool
    binary: str | None
    isolation_summary: str
    install_hints: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class SandboxPolicy:
    timeout_seconds: float = 5.0
    max_memory_mb: int = 512
    max_procs: int = 32
    max_file_size_mb: int = 64
    allow_network: bool = False
    allow_unsandboxed: bool = False
```

### Functions to Implement
1. `detect_sandboxes() -> list[SandboxInfo]`
   - Checks `shutil.which` for `incus`, `docker`, `podman`, `bwrap`, and records `rlimit-unsandboxed` as available only on POSIX (`os.name == "posix"`).
   - Populates concise `isolation_summary` and `install_hints` (`arch`, `debian`, `fedora`, `macos`) for each backend.
2. `select_sandbox(requested: str = "auto", *, allow_unsandboxed: bool = False) -> SandboxInfo`
   - `requested == "auto"`: returns the first available tier in `SANDBOX_PRIORITY`. If none are available:
     - if `allow_unsandboxed` is True and POSIX `rlimit-unsandboxed` is available, returns `rlimit-unsandboxed`;
     - otherwise raises `SandboxUnavailableError` with `format_install_guide()` attached.
   - `requested == "unsandboxed"` or `"rlimit-unsandboxed"`: requires `allow_unsandboxed=True`, else raises `SandboxUnavailableError` explaining `--allow-unsandboxed`.
   - Specific tier (`"incus"`, `"docker"`, `"podman"`, `"bwrap"`): returns it if available, else raises `SandboxUnavailableError` with `format_install_guide(missing_tier=requested)`.
   - Unknown tier string: raises `ValueError`.
3. `format_install_guide(*, missing_tier: str | None = None, os_hint: str | None = None) -> str`
   - Plain-text, crisp Markdown-friendly guide listing `bwrap`, `podman`, `docker`, `incus`, and `--allow-unsandboxed` fallback, noting OS install commands (`pacman -S bubblewrap`, `apt install bubblewrap`, `dnf install bubblewrap`, `podman`, `docker`, `incus`, and macOS note that Linux namespaces/`bwrap` require Docker/Podman/VM).
   - Auto-detects distro hint from `/etc/os-release` (read safely with `OSError` suppressed) or `platform.system()` when `os_hint is None`.
4. `build_bwrap_cmd(argv: list[str], *, work_dir: Path, read_only_binds: list[tuple[Path, str]] | None = None, env: dict[str, str] | None = None, policy: SandboxPolicy | None = None) -> list[str]`
   - Uses strict hardened flags:
     - `--unshare-all` (and omits `--share-net` unless `policy.allow_network` is True — when `policy.allow_network` is True, adds `--share-net`)
     - `--cap-drop ALL`
     - `--die-with-parent`
     - `--new-session`
     - `--clearenv`
     - Read-only system binds for existing paths in `("/usr", "/lib", "/lib64", "/bin", "/sbin")`
     - `--dev /dev`, `--proc /proc`, `--tmpfs /tmp`, `--tmpfs /run`
     - `--bind <work_dir> /work`, `--chdir /work`
     - Any caller-supplied `read_only_binds` as `--ro-bind <src> <dst>` (only if `<src>` exists)
     - Explicit `--setenv` pairs from `env` plus defaults `PATH=/usr/bin:/bin`, `HOME=/work`, `TMPDIR=/tmp`, `PYTHONHASHSEED=0` (if not overridden)
     - `--` followed by `argv`
5. `build_container_cmd(tier: SandboxTier, argv: list[str], *, work_dir: Path, read_only_binds: list[tuple[Path, str]] | None = None, env: dict[str, str] | None = None, image: str = "python:3.12-slim", policy: SandboxPolicy | None = None) -> list[str]`
   - For `"docker"` / `"podman"`: `run --rm --init --read-only --tmpfs /tmp:rw,noexec,nosuid,size=64m --memory <N>m --pids-limit <P> --cap-drop ALL --security-opt no-new-privileges --network none` (omit `--network none` only if `policy.allow_network`), `-v <work_dir>:/work:rw`, `-w /work`, RO binds `-v <src>:<dst>:ro`, `-e K=V`, `<image>`, `argv`.
   - For `"incus"`: builds an explicit `incus exec` / error-safe template? Note: for `"incus"`, accept optional `instance: str | None = None` or default `"fuzzerllm-sandbox"`, emitting `["incus", "exec", instance, "--cwd", "/work", "--", *argv]` with `--env K=V` flags (caller is responsible for lifecycle; never run arbitrary host rootfs inside Incus without instance config).
   - Raises `ValueError` for non-container tiers (`"bwrap"`, `"rlimit-unsandboxed"`).
6. `build_scrubbed_env(extra: dict[str, str] | None = None) -> dict[str, str]`
   - Returns a minimal safe environment (`PATH`, `HOME`, `TMPDIR`, `LANG=C.UTF-8`, `PYTHONHASHSEED=0`, `PYTHONNOUSERSITE=1`) merged with `extra`, **never** copying `os.environ` secrets (`*_API_KEY`, `*_TOKEN`, `AWS_*`, `SSH_*`, etc.).

## Verification Gate (Host)
- `.venv/bin/ruff check src/fuzzer_llm/verification/sandbox.py`
- Import & unit checks: `SandboxInfo`, `SandboxPolicy`, `detect_sandboxes()`, `format_install_guide()`, `build_bwrap_cmd()`, `build_container_cmd()`, `build_scrubbed_env()`.
