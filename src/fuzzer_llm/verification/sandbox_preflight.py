"""Static zero-network bwrap sandbox preflight auditor."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

_MAX_CHARS = 200_000
_MAX_LINES = 4_000
_MAX_LINE_LEN = 512


@dataclass(frozen=True)
class PreflightFinding:
    """A single finding from sandbox preflight audit."""

    code: str
    severity: str  # "blocker" | "warning" | "info"
    line: int
    message: str
    hint: str

    def to_dict(self) -> dict[str, object]:
        return {
            "code": self.code,
            "severity": self.severity,
            "line": self.line,
            "message": self.message,
            "hint": self.hint,
        }


@dataclass(frozen=True)
class SandboxReadinessReport:
    """Aggregated readiness report for bwrap sandbox execution."""

    score: int  # 0..100
    ready: bool
    findings: tuple[PreflightFinding, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "score": self.score,
            "ready": self.ready,
            "findings": [f.to_dict() for f in self.findings],
        }


# (substring, code, severity, deduction, message, hint)
_CHECKS: list[tuple[str, str, str, int, str, str]] = [
    # Process spawn -> blocker -25
    ("system(", "PROCESS_SPAWN", "blocker", 25,
     "Process spawn detected via system()",
     "Remove subprocess invocation for sandbox safety"),
    ("popen(", "PROCESS_SPAWN", "blocker", 25,
     "Process spawn detected via popen()",
     "Remove subprocess invocation for sandbox safety"),
    ("execve(", "PROCESS_SPAWN", "blocker", 25,
     "Process spawn detected via execve()",
     "Remove direct exec call for sandbox safety"),
    ("fork(", "PROCESS_SPAWN", "blocker", 25,
     "Process spawn detected via fork()",
     "Avoid forking in sandboxed context"),
    ("subprocess.Popen", "PROCESS_SPAWN", "blocker", 25,
     "Process spawn detected via subprocess.Popen",
     "Remove subprocess usage for sandbox safety"),
    ("os.system", "PROCESS_SPAWN", "blocker", 25,
     "Process spawn detected via os.system",
     "Avoid os.system in sandboxed code"),
    ("Command::new", "PROCESS_SPAWN", "blocker", 25,
     "Process spawn detected via Command::new",
     "Remove process creation for sandbox safety"),
    # Raw network -> warning -15
    ("socket(", "NETWORK_CALL_BLOCKED_IN_BWRAP", "warning", 15,
     "Raw socket call detected",
     "Network is blocked in bwrap sandbox"),
    ("connect(", "NETWORK_CALL_BLOCKED_IN_BWRAP", "warning", 15,
     "Socket connect() call detected",
     "Network is blocked in bwrap sandbox"),
    ("TcpStream::connect", "NETWORK_CALL_BLOCKED_IN_BWRAP", "warning", 15,
     "TCP stream connect detected",
     "Network is blocked in bwrap sandbox"),
    ("urllib.request", "NETWORK_CALL_BLOCKED_IN_BWRAP", "warning", 15,
     "urllib.request usage detected",
     "Network is blocked in bwrap sandbox"),
    ("requests.get", "NETWORK_CALL_BLOCKED_IN_BWRAP", "warning", 15,
     "requests.get() call detected",
     "Network is blocked in bwrap sandbox"),
    ("http.Get(", "NETWORK_CALL_BLOCKED_IN_BWRAP", "warning", 15,
     "HTTP GET call detected",
     "Network is blocked in bwrap sandbox"),
    # Host filesystem writes -> blocker -20
    ('"/etc/', "HOST_PATH_ACCESS", "blocker", 20,
     "Host path access to /etc/",
     "Mount only necessary paths in bwrap"),
    ('"/var/', "HOST_PATH_ACCESS", "blocker", 20,
     "Host path access to /var/",
     "Mount only necessary paths in bwrap"),
    ('"/root/', "HOST_PATH_ACCESS", "blocker", 20,
     "Host path access to /root/",
     "Mount only necessary paths in bwrap"),
    ('"/home/', "HOST_PATH_ACCESS", "blocker", 20,
     "Host path access to /home/",
     "Mount only necessary paths in bwrap"),
    # Dynamic library load -> warning -10
    ("dlopen(", "DYNAMIC_LOAD_RISK", "warning", 10,
     "Dynamic library load via dlopen()",
     "Pre-load libraries or use static linking"),
    ("ctypes.CDLL", "DYNAMIC_LOAD_RISK", "warning", 10,
     "Dynamic library load via ctypes.CDLL",
     "Avoid runtime dynamic loading in sandbox"),
    ("libloading::", "DYNAMIC_LOAD_RISK", "warning", 10,
     "Dynamic library load via libloading",
     "Avoid runtime dynamic loading in sandbox"),
    # Secret env-var reads -> warning -10
    ("API_KEY", "ENV_SECRET_READ", "warning", 10,
     "Secret environment variable read (API_KEY)",
     "Pass secrets via restricted file descriptors"),
    ("SECRET_KEY", "ENV_SECRET_READ", "warning", 10,
     "Secret environment variable read (SECRET_KEY)",
     "Pass secrets via restricted file descriptors"),
    ("AWS_ACCESS_KEY", "ENV_SECRET_READ", "warning", 10,
     "Secret environment variable read (AWS_ACCESS_KEY)",
     "Pass secrets via restricted file descriptors"),
    ("PRIVATE_KEY", "ENV_SECRET_READ", "warning", 10,
     "Secret environment variable read (PRIVATE_KEY)",
     "Pass secrets via restricted file descriptors"),
]


def audit_sandbox_preflight(
    source: str, language: str = "c"
) -> SandboxReadinessReport:
    """Audit source code for bwrap sandbox readiness issues.

    Scans line-by-line with fast substring checks (no regex).
    Caps at 200k chars total and 4000 lines of 512 chars each.
    """
    if not isinstance(source, str) or not source:
        return SandboxReadinessReport(score=0, ready=False, findings=())

    # Cap input size (ReDoS / resource guard)
    if len(source) > _MAX_CHARS:
        source = source[:_MAX_CHARS]

    lines = source.split("\n")
    if len(lines) > _MAX_LINES:
        lines = lines[:_MAX_LINES]

    seen: set[tuple[str, int]] = set()
    findings_list: list[PreflightFinding] = []
    total_deduction = 0

    for line_idx, raw_line in enumerate(lines, start=1):
        line = raw_line[:_MAX_LINE_LEN]

        for substring, code, severity, deduction, message, hint in _CHECKS:
            if substring not in line:
                continue

            key = (code, line_idx)
            if key in seen:
                continue
            seen.add(key)

            total_deduction += deduction
            findings_list.append(
                PreflightFinding(
                    code=code,
                    severity=severity,
                    line=line_idx,
                    message=message,
                    hint=hint,
                )
            )

    score = max(0, min(100, 100 - total_deduction))
    has_blocker = any(f.severity == "blocker" for f in findings_list)
    ready = score >= 60 and not has_blocker

    return SandboxReadinessReport(
        score=score,
        ready=ready,
        findings=tuple(findings_list),
    )


def audit_sandbox_preflight_file(
    path: Path, language: str = "c"
) -> SandboxReadinessReport:
    """Read a file and audit it for bwrap sandbox readiness."""
    try:
        source = path.read_text(encoding="utf-8", errors="replace")
    except (OSError, ValueError):
        return SandboxReadinessReport(score=0, ready=False, findings=())

    return audit_sandbox_preflight(source, language)