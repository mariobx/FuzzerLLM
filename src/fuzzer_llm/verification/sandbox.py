from __future__ import annotations

import os
import platform
import shutil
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


_TIERS: tuple[str, ...] = ("incus", "docker", "podman", "bwrap")
_PACKAGE_BY_TIER: dict[str, str | None] = {
    "incus": "incus",
    "docker": "docker",
    "podman": "podman",
    "bwrap": "bubblewrap",
    "rlimit-unsandboxed": None,
}

_DISPLAY_NAME: dict[str, str] = {
    "incus": "incus virtual machine sandbox",
    "docker": "docker container sandbox",
    "podman": "podman container sandbox",
    "bwrap": "bubblewrap / bwrap user namespace sandbox",
    "rlimit-unsandboxed": "POSIX rlimit sandbox",
}

_MACOS_HINT = (
    "Linux namespaces (bwrap) require Docker, Podman, or a Linux VM on macOS."
)


def _install_hints(package: str | None) -> dict[str, str]:
    if package is None:
        hint = "No package required on POSIX: the rlimit sandbox is built in."
        return {
            "arch": hint,
            "debian": hint,
            "fedora": hint,
            "macos": _MACOS_HINT,
        }
    return {
        "arch": f"sudo pacman -S {package}",
        "debian": f"sudo apt install {package}",
        "fedora": f"sudo dnf install {package}",
        "macos": _MACOS_HINT,
    }


def _backend_info(tier: str, binary: str | None) -> SandboxInfo:
    available = binary is not None
    if available:
        summary = f"{tier} detected at {binary}"
    else:
        summary = f"{_DISPLAY_NAME[tier]} not found on PATH"
    package = _PACKAGE_BY_TIER.get(tier)
    return SandboxInfo(
        tier=tier,  # type: ignore[arg-type]
        available=available,
        binary=binary,
        isolation_summary=summary,
        install_hints=_install_hints(package),
    )


def detect_sandboxes() -> list[SandboxInfo]:
    infos: list[SandboxInfo] = []
    for tier in _TIERS:
        infos.append(_backend_info(tier, shutil.which(tier)))
    posix = os.name == "posix"
    if posix:
        summary = "rlimit sandbox available (POSIX only, no namespace isolation)"
    else:
        summary = "rlimit sandbox unavailable on non-POSIX platforms"
    infos.append(
        SandboxInfo(
            tier="rlimit-unsandboxed",
            available=posix,
            binary=None,
            isolation_summary=summary,
            install_hints=_install_hints(None),
        )
    )
    return infos


def _info_for(tier: str) -> SandboxInfo:
    for info in detect_sandboxes():
        if info.tier == tier:
            return info
    raise ValueError(f"Unknown sandbox tier: {tier!r}")


def _is_backend_usable(tier: str) -> bool:
    """Return True when a sandbox backend is actually runnable without extra setup."""
    if tier == "bwrap":
        return shutil.which("bwrap") is not None
    if tier in ("incus", "docker", "podman"):
        if shutil.which(tier) is None:
            return False
        # Container tiers require an explicit configured image to avoid picking
        # an uninitialized daemon/image over a working local bwrap sandbox.
        return bool(os.environ.get("FUZZER_LLM_CONTAINER_IMAGE", "").strip())
    return tier == "rlimit-unsandboxed" and os.name == "posix"


def select_sandbox(
    requested: str = "auto",
    *,
    allow_unsandboxed: bool = False,
) -> SandboxInfo:
    if requested == "auto":
        for tier in SANDBOX_PRIORITY:
            info = _info_for(tier)
            if info.available and _is_backend_usable(tier):
                return info
        rlimit_info = _info_for("rlimit-unsandboxed")
        if allow_unsandboxed and rlimit_info.available:
            return rlimit_info
        raise SandboxUnavailableError(
            "No supported sandbox backend is available on this host.",
            format_install_guide(),
        )
    if requested in ("unsandboxed", "rlimit-unsandboxed"):
        if not allow_unsandboxed:
            raise SandboxUnavailableError(
                f"{requested!r} execution is disabled; pass --allow-unsandboxed to opt in.",
                format_install_guide(),
            )
        rlimit_info = _info_for("rlimit-unsandboxed")
        if rlimit_info.available:
            return rlimit_info
        raise SandboxUnavailableError(
            f"{requested!r} is only supported on POSIX hosts.",
            format_install_guide(),
        )
    if requested in _TIERS:
        info = _info_for(requested)
        if info.available and _is_backend_usable(requested):
            return info
        raise SandboxUnavailableError(
            f"Sandbox tier {requested!r} is not available on this host.",
            format_install_guide(missing_tier=requested),
        )
    raise ValueError(f"Unknown sandbox tier: {requested!r}")


def _detect_os_hint() -> str:
    try:
        with open("/etc/os-release", encoding="utf-8", errors="replace") as handle:
            lines = handle.read().splitlines()
    except OSError:
        lines = []
    fields: dict[str, str] = {}
    for line in lines:
        if "=" in line:
            key, value = line.split("=", 1)
            fields[key.strip().lower()] = value.strip().strip('"').strip("'")
    distro_id = fields.get("id", "").lower()
    distro_like = fields.get("id_like", "").lower()
    combined = f"{distro_id} {distro_like}"
    if distro_id == "arch" or "arch" in distro_like:
        return "arch"
    if "debian" in combined or "ubuntu" in combined or "linuxmint" in combined:
        return "debian"
    if (
        "fedora" in combined
        or "redhat" in combined
        or "rhel" in combined
        or "rocky" in combined
        or "almalinux" in combined
    ):
        return "fedora"
    system = platform.system().lower()
    if system == "darwin":
        return "macos"
    return "debian"


def format_install_guide(
    *,
    missing_tier: str | None = None,
    os_hint: str | None = None,
) -> str:
    hint = _detect_os_hint() if os_hint is None else os_hint.lower()
    if missing_tier:
        lines = [
            "Sandbox backend is not available on this host.",
            f"Missing requested backend: `{missing_tier}`.",
        ]
    else:
        lines = [
            "Sandbox backend is not available on this host; install one below.",
        ]
    lines.append(f"Detected environment: {hint}")
    lines.append("")
    lines.append("### Install commands by distribution")
    lines.append("- Arch: `sudo pacman -S bubblewrap`")
    lines.append("- Debian/Ubuntu: `sudo apt install bubblewrap`")
    lines.append("- Fedora/RHEL: `sudo dnf install bubblewrap`")
    lines.append("")
    lines.append("### Backend packages")
    lines.append("- `incus` (virtual machine sandbox)")
    lines.append("- `docker` (container sandbox)")
    lines.append("- `podman` (container sandbox)")
    lines.append("- `bwrap` / `bubblewrap` (user namespace sandbox)")
    lines.append("")
    lines.append("### Fallback")
    lines.append(
        "`--allow-unsandboxed` runs the generated code with POSIX rlimits only, "
        "and is supported on POSIX hosts (no namespaces)."
    )
    lines.append("")
    lines.append("### macOS note")
    lines.append(
        "Linux namespaces and `bwrap` require Docker, Podman, or a Linux VM; "
        "macOS cannot create them natively."
    )
    return "\n".join(lines)


_SECRETS_PREFIXES: tuple[str, ...] = (
    "aws_",
    "ssh_",
    "gcp_",
    "azure_",
    "oci_",
    "token_",
    "auth_",
    "credential_",
    "secret_",
    "private_",
)
_SECRETS_SUFFIXES: tuple[str, ...] = (
    "_api_key",
    "_apikey",
    "_token",
    "_secret",
    "_password",
    "_passwd",
    "_credential",
    "_credentials",
    "_authorization",
    "_cookie",
    "_auth",
)
_SECRETS_EXACT: frozenset[str] = frozenset(
    {
        "api_key",
        "apikey",
        "token",
        "secret",
        "password",
        "passwd",
        "credential",
        "credentials",
        "authorization",
        "cookie",
        "session",
        "access_key",
        "secret_access_key",
        "private_key",
    }
)


def _is_secret_key(key: str) -> bool:
    lowered = key.lower()
    if lowered in _SECRETS_EXACT:
        return True
    if lowered.startswith(_SECRETS_PREFIXES):
        return True
    return lowered.endswith(_SECRETS_SUFFIXES)


def build_scrubbed_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": "/work",
        "TMPDIR": "/tmp",
        "LANG": "C.UTF-8",
        "PYTHONHASHSEED": "0",
        "PYTHONNOUSERSITE": "1",
    }
    if extra:
        for key, value in extra.items():
            if _is_secret_key(key):
                continue
            env[key] = value
    return env


_DEFAULT_SAFE_ENV: dict[str, str] = {
    "PATH": "/usr/bin:/bin",
    "HOME": "/work",
    "TMPDIR": "/tmp",
    "PYTHONHASHSEED": "0",
}


def build_bwrap_cmd(
    argv: list[str],
    *,
    work_dir: Path,
    read_only_binds: list[tuple[Path, str]] | None = None,
    env: dict[str, str] | None = None,
    policy: SandboxPolicy | None = None,
) -> list[str]:
    if policy is None:
        policy = SandboxPolicy()
    cmd: list[str] = ["bwrap", "--unshare-all"]
    if policy.allow_network:
        cmd.append("--share-net")
    cmd += ["--cap-drop", "ALL", "--die-with-parent", "--new-session", "--clearenv"]
    for system_path in ("/usr", "/lib", "/lib64", "/bin", "/sbin"):
        if Path(system_path).exists():
            cmd += ["--ro-bind", system_path, system_path]
    cmd += ["--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", "--tmpfs", "/run"]
    cmd += ["--bind", str(work_dir), "/work", "--chdir", "/work"]
    for src, dst in read_only_binds or []:
        if src and Path(src).exists():
            cmd += ["--ro-bind", str(src), str(dst)]
    merged_env: dict[str, str] = dict(_DEFAULT_SAFE_ENV)
    merged_env.update(build_scrubbed_env(env))
    for key, value in merged_env.items():
        cmd += ["--setenv", key, str(value)]
    cmd += ["--"]
    cmd += list(argv)
    return cmd


def build_container_cmd(
    tier: SandboxTier,
    argv: list[str],
    *,
    work_dir: Path,
    read_only_binds: list[tuple[Path, str]] | None = None,
    env: dict[str, str] | None = None,
    image: str = "python:3.12-slim",
    policy: SandboxPolicy | None = None,
    instance: str | None = None,
) -> list[str]:
    if tier not in ("incus", "docker", "podman"):
        raise ValueError(
            f"build_container_cmd only supports container tiers (incus, docker, podman); "
            f"got {tier!r}"
        )
    active_policy = policy if policy is not None else SandboxPolicy()
    if tier == "incus":
        name = instance if instance is not None else "fuzzerllm-sandbox"
        cmd: list[str] = ["incus", "exec", name, "--cwd", "/work"]
        merged_env: dict[str, str] = dict(_DEFAULT_SAFE_ENV)
        merged_env.update(build_scrubbed_env(env))
        for key, value in merged_env.items():
            cmd += ["--env", f"{key}={value}"]
        cmd += ["--"]
        cmd += list(argv)
        return cmd
    cmd = [
        tier,
        "run",
        "--rm",
        "--init",
        "--read-only",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=64m",
        f"--memory={active_policy.max_memory_mb}m",
        f"--pids-limit={active_policy.max_procs}",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
    ]
    if not active_policy.allow_network:
        cmd += ["--network", "none"]
    cmd += ["-v", f"{work_dir}:/work:rw", "-w", "/work"]
    for src, dst in read_only_binds or []:
        if src and Path(src).exists():
            cmd += ["-v", f"{src}:{dst}:ro"]
    if env:
        for key, value in build_scrubbed_env(env).items():
            if key in _DEFAULT_SAFE_ENV:
                continue
            cmd += ["-e", f"{key}={value}"]
    cmd += [image, *argv]
    return cmd
