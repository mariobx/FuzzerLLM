"""Multi-file attack surface inventory and ArenaManifest v1 stub synthesizer."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

_SKIP_DIRS = frozenset({".git", "target", "node_modules", ".venv", "__pycache__"})

_EXT_MAP: dict[str, str] = {
    ".c": "c", ".h": "c",
    ".cc": "cpp", ".cpp": "cpp", ".hpp": "cpp",
    ".rs": "rust",
    ".py": "python",
    ".go": "go",
    ".ts": "ts", ".js": "ts",
    ".kt": "kotlin",
    ".swift": "swift",
}

_SIGNAL_TABLE: dict[str, tuple[str, str, float]] = {
    "network": ("CWE-20", 0.6, (
        "recv(", "recvfrom(", "TcpListener", "http.HandleFunc",
        "axum::", "FastAPI", "socket.", "hyper::", "Request::",
    )),
    "deserialization": ("CWE-502", 1.0, (
        "serde_json::from_", "json.loads", "pickle.loads", "yaml.load",
        "protobuf", "bincode::", "xml.etree", "toml::from_str", "cJSON_Parse",
    )),
    "file_io": ("CWE-22", 0.7, (
        "fopen(", "read_to_string", "open(", "os.ReadFile",
        "mmap(", "tar::Archive", "zipfile",
    )),
    "ffi": ("CWE-119", 1.0, (
        'extern "C"', "ctypes.", "cffi", "unsafe {", "cgo", "JNIEnv",
    )),
    "ipc": ("CWE-284", 0.8, (
        "UnixStream", "shm_open", "NamedPipe", "dbus", "postMessage",
    )),
}

_MAX_BYTES = 131_072


@dataclass(frozen=True)
class EntrypointFinding:
    file_path: str
    language: str
    surface_kind: str
    cwe_id: str
    risk_score: float
    matched_signals: tuple[str, ...]

    def to_dict(self) -> dict:
        return {
            "file_path": self.file_path,
            "language": self.language,
            "surface_kind": self.surface_kind,
            "cwe_id": self.cwe_id,
            "risk_score": self.risk_score,
            "matched_signals": list(self.matched_signals),
        }


@dataclass(frozen=True)
class AttackSurfaceReport:
    root: str
    files_scanned: int
    findings: tuple[EntrypointFinding, ...]
    counts_by_surface: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "root": self.root,
            "files_scanned": self.files_scanned,
            "findings": [f.to_dict() for f in self.findings],
            "counts_by_surface": dict(self.counts_by_surface),
        }


def _scan_file(path: Path) -> list[tuple[str, str, tuple[str, ...]]]:
    """Return list of (surface_kind, cwe_id, matched_signals) for a file."""
    ext = path.suffix.lower()
    if ext not in _EXT_MAP:
        return []
    try:
        raw = path.read_bytes()[:_MAX_BYTES]
        content = raw.decode("utf-8", errors="replace")
    except OSError:
        return []

    results: list[tuple[str, str, tuple[str, ...]]] = []
    for surface_kind, (cwe_id, _weight, signals) in _SIGNAL_TABLE.items():
        matched = tuple(s for s in signals if s in content)
        if matched:
            results.append((surface_kind, cwe_id, matched))
    return results


def _compute_risk(matched_signals: tuple[str, ...], surface_weight: float) -> float:
    diversity = len(matched_signals) / 9.0
    raw = surface_weight * (0.5 + 0.5 * min(diversity, 1.0))
    return round(min(max(raw, 0.0), 1.0), 4)


def scan_attack_surface(root: Path, *, max_files: int = 500) -> AttackSurfaceReport:
    root = Path(root).resolve()
    if not root.is_dir():
        return AttackSurfaceReport(
            root=str(root), files_scanned=0, findings=(), counts_by_surface={},
        )

    findings_list: list[EntrypointFinding] = []
    files_scanned = 0

    for dirpath, dirnames, filenames in os.walk(str(root)):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for fname in filenames:
            if files_scanned >= max_files:
                break
            fpath = Path(dirpath) / fname
            ext = fpath.suffix.lower()
            if ext not in _EXT_MAP:
                continue
            files_scanned += 1
            lang = _EXT_MAP[ext]
            rel = str(fpath.relative_to(root))

            for surface_kind, cwe_id, matched in _scan_file(fpath):
                weight = _SIGNAL_TABLE[surface_kind][1]
                score = _compute_risk(matched, weight)
                findings_list.append(EntrypointFinding(
                    file_path=rel,
                    language=lang,
                    surface_kind=surface_kind,
                    cwe_id=cwe_id,
                    risk_score=score,
                    matched_signals=matched,
                ))

        if files_scanned >= max_files:
            break

    findings_list.sort(key=lambda f: (-f.risk_score, f.file_path))

    counts: dict[str, int] = {}
    for f in findings_list:
        counts[f.surface_kind] = counts.get(f.surface_kind, 0) + 1

    return AttackSurfaceReport(
        root=str(root),
        files_scanned=files_scanned,
        findings=tuple(findings_list),
        counts_by_surface=counts,
    )


def _sanitize_id(text: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return slug[:64] if slug else "target"


def emit_arena_manifest_stubs(
    report: AttackSurfaceReport, *, top_k: int = 10,
) -> dict[str, object]:
    top_findings = report.findings[:top_k]
    targets: list[dict[str, object]] = []

    for idx, finding in enumerate(top_findings):
        base = _sanitize_id(
            f"{finding.file_path}-{finding.surface_kind}-{idx}"
        )
        targets.append({
            "target_id": base,
            "source_file": finding.file_path,
            "language": finding.language,
            "surface_kind": finding.surface_kind,
            "cwe_id": finding.cwe_id,
            "risk_score": finding.risk_score,
            "matched_signals": list(finding.matched_signals),
        })

    campaign = _sanitize_id(Path(report.root).name or "campaign")

    return {
        "schema_version": 1,
        "campaign_name": f"{campaign}-attack-surface",
        "run_dir": str(Path(report.root) / ".arena" / "runs"),
        "source_root": report.root,
        "targets": targets,
    }