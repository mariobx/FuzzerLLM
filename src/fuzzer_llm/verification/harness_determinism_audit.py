"""M654: Multi-Language Harness Determinism and Stability Static Auditor.

Offline static scanner that flags non-deterministic code signatures which
would undermine reproducible fuzzing harnesses. Pure stdlib, no execution.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

_MAX_BYTES = 128 * 1024
_MAX_FINDINGS = 100

_SEVERITY_WEIGHTS = {"high": 25, "medium": 12, "low": 5}

_EXTENSION_LANG = {
    ".py": "python",
    ".rs": "rust",
    ".c": "c_cpp",
    ".cpp": "c_cpp",
    ".cc": "c_cpp",
    ".h": "c_cpp",
    ".go": "go",
}

_CODE_CUES = {
    "python": ("import ", "from ", "print(", "def "),
    "rust": ("fn main", "use std::", "pub fn", "impl "),
    "c_cpp": ("#include", "int main", "struct ", "void ", "printf"),
    "go": ("package main", "func main", "fmt.", "import (", "import \"",
           "log.", "os.Exit"),
}

_WALL_CLOCK = ("time.time(", "datetime.now(", "time.monotonic(",
               "SystemTime::now", "Instant::now", "time.Now(",
               "gettimeofday(", "clock_gettime(")
_WALL_CLOCK_REMEDIATION = ("Remove wall-clock reads; inject a fixed or seeded "
                           "clock/timestamp for reproducible runs.")
_UNSEEDED_RNG = ("random.random(", "random.randint(", "os.urandom(",
                 "uuid.uuid4(", "rand::thread_rng", "rand::random", "rand()",
                 "math/rand")
_UNSEEDED_RNG_REMEDIATION = ("Seed the RNG deterministically (e.g. fixed seed) "
                             "instead of drawing entropy from the system.")
_NETWORK_IO = ("socket.socket(", "urllib.request", "requests.get(",
               "requests.post(", "TcpStream::connect", "reqwest::",
               "net.Dial(", "http.Get(")
_NETWORK_IO_REMEDIATION = ("Replace live network I/O with canned fixtures or a "
                           "stubbed transport for hermetic tests.")
_SUBPROCESS = ("subprocess.Popen(", "subprocess.run(", "os.system(",
               "Command::new(", "exec.Command(", "popen(")
_SUBPROCESS_REMEDIATION = ("Avoid spawning external processes; inline the logic "
                           "or stub the command for deterministic results.")
_FS_MUTATION = ("open(", "os.remove(", "shutil.rmtree(", "std::fs::write(",
                "os.WriteFile(", "fopen(")
_FS_MUTATION_REMEDIATION = ("Prefer in-memory buffers or scoped temp dirs with "
                            "cleanup; avoid mutating shared filesystem state.")
_GLOBAL_STATE = ("global ", "static mut ", "lazy_static!", "once_cell")
_GLOBAL_STATE_REMEDIATION = ("Prefer immutable values or a seeded state "
                             "container instead of mutable globals.")

_HIGH = "high"
_MEDIUM = "medium"
_LOW = "low"


@dataclass(frozen=True)
class DeterminismFinding:
    """A single non-determinism signature discovered in source."""

    category: str
    severity: str
    line_number: int
    matched_token: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "severity": self.severity,
            "line_number": self.line_number,
            "matched_token": self.matched_token,
            "remediation": self.remediation,
        }


@dataclass(frozen=True)
class DeterminismAuditReport:
    """Aggregate determinism audit outcome for a single source file."""

    language: str
    file_path: str
    determinism_score: float
    is_deterministic: bool
    findings: tuple[DeterminismFinding, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "language": self.language,
            "file_path": self.file_path,
            "determinism_score": round(self.determinism_score, 2),
            "is_deterministic": self.is_deterministic,
            "findings": [f.to_dict() for f in self.findings],
        }


def _detect_language(source: str, file_path: str) -> str:
    suffix = Path(file_path).suffix
    if suffix in _EXTENSION_LANG:
        return _EXTENSION_LANG[suffix]
    for language, cues in _CODE_CUES.items():
        for cue in cues:
            if cue in source:
                return language
    return "python"


def _clean_line(raw_line: str) -> str:
    stripped = raw_line.strip()
    if not stripped:
        return ""
    lowered = stripped.lower()
    if lowered.startswith("#") or lowered.startswith("//"):
        return ""
    if lowered.startswith("*"):
        return ""
    return stripped


def _iter_signatures() -> list[tuple[str, str, str, str]]:
    return [
        ("wall_clock", _HIGH, _WALL_CLOCK, _WALL_CLOCK_REMEDIATION),
        ("unseeded_rng", _HIGH, _UNSEEDED_RNG, _UNSEEDED_RNG_REMEDIATION),
        ("network_io", _HIGH, _NETWORK_IO, _NETWORK_IO_REMEDIATION),
        ("subprocess_exec", _HIGH, _SUBPROCESS, _SUBPROCESS_REMEDIATION),
        ("filesystem_mutation", _MEDIUM, _FS_MUTATION, _FS_MUTATION_REMEDIATION),
        ("global_mutable_state", _LOW, _GLOBAL_STATE,
         _GLOBAL_STATE_REMEDIATION),
    ]


def _is_read_only_open(line: str) -> bool:
    return ('"r"' in line) or ("'r'" in line) or ('"rb"' in line) or (
        "'rb'" in line)


def _scan(source: str, language: str) -> list[DeterminismFinding]:
    findings: list[DeterminismFinding] = []
    signatures = _iter_signatures()
    for line_number, raw_line in enumerate(source.splitlines(), start=1):
        line = _clean_line(raw_line)
        if not line:
            continue
        for category, severity, tokens, remediation in signatures:
            for token in tokens:
                if token not in line:
                    continue
                if category == "filesystem_mutation" and token == "open(" \
                        and _is_read_only_open(line):
                    continue
                findings.append(DeterminismFinding(
                    category=category,
                    severity=severity,
                    line_number=line_number,
                    matched_token=token,
                    remediation=remediation,
                ))
                break
    return findings[:_MAX_FINDINGS]


def audit_harness_determinism(
    source: str,
    *,
    language: str = "auto",
    file_path: str = "<memory>",
) -> DeterminismAuditReport:
    """Audit source text for non-deterministic harness signatures.

    Runs fully offline with bounded linear scanning; never executes code.
    """
    resolved_language = _detect_language(source, file_path) \
        if language == "auto" else language

    findings = _scan(source, resolved_language)

    score = 100.0
    for finding in findings:
        score -= _SEVERITY_WEIGHTS.get(finding.severity, 0)
    score = max(0.0, score)

    high_count = sum(1 for f in findings if f.severity == _HIGH)
    is_deterministic = high_count == 0 and score >= 75.0

    return DeterminismAuditReport(
        language=resolved_language,
        file_path=file_path,
        determinism_score=score,
        is_deterministic=is_deterministic,
        findings=tuple(findings),
    )


def audit_harness_file(path: Path) -> DeterminismAuditReport:
    """Read a file (bounded) and audit it for determinism issues."""
    text = path.read_bytes()[:131072].decode("utf-8", errors="replace")
    return audit_harness_determinism(
        text, language="auto", file_path=str(path))