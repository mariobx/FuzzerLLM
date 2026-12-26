from __future__ import annotations

import json
import math
from dataclasses import dataclass
from pathlib import Path
from xml.etree import ElementTree as ET

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _clean_str(s: str | None) -> str:
    if s is None:
        return ""
    if not isinstance(s, str):
        s = str(s)
    out = []
    for ch in s:
        cp = ord(ch)
        if cp == 0:
            continue
        if 0xD800 <= cp <= 0xDFFF:
            out.append("\uFFFD")
            continue
        out.append(ch)
    return "".join(out)


def _clean_xml_text(s: str) -> str:
    if s is None:
        return ""
    if not isinstance(s, str):
        s = str(s)
    out = []
    for ch in s:
        cp = ord(ch)
        if cp == 0:
            continue
        if cp < 0x20 and ch not in ("\t", "\n", "\r"):
            continue
        if 0xD800 <= cp <= 0xDFFF:
            out.append("\uFFFD")
            continue
        out.append(ch)
    return "".join(out)


@dataclass
class AuditFinding:
    id: str
    target: str
    severity: str
    title: str
    message: str
    file_path: str = ""
    line: int = 1
    signature: str = ""
    cwe: str = ""
    exploitability: float = 0.0

    def __post_init__(self) -> None:
        self.id = _clean_str(self.id)
        self.target = _clean_str(self.target)
        sev = _clean_str(self.severity).strip().lower()
        if sev not in SEVERITY_RANK:
            sev = "medium"
        self.severity = sev
        self.title = _clean_str(self.title)
        self.message = _clean_str(self.message)
        self.file_path = _clean_str(self.file_path)
        self.signature = _clean_str(self.signature)
        self.cwe = _clean_str(self.cwe)
        try:
            self.line = int(self.line)
        except (TypeError, ValueError):
            self.line = 1
        if self.line < 1:
            self.line = 1
        try:
            exp = float(self.exploitability)
        except (TypeError, ValueError):
            exp = 0.0
        if not math.isfinite(exp):
            exp = 0.0
        self.exploitability = max(0.0, min(1.0, exp))

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "target": self.target,
            "severity": self.severity,
            "title": self.title,
            "message": self.message,
            "file_path": self.file_path,
            "line": self.line,
            "signature": self.signature,
            "cwe": self.cwe,
            "exploitability": self.exploitability,
        }

    @classmethod
    def from_dict(cls, data: dict) -> AuditFinding:
        d = data or {}
        return cls(
            id=d.get("id", ""),
            target=d.get("target", ""),
            severity=d.get("severity", "medium"),
            title=d.get("title", ""),
            message=d.get("message", ""),
            file_path=d.get("file_path", ""),
            line=d.get("line", 1),
            signature=d.get("signature", ""),
            cwe=d.get("cwe", ""),
            exploitability=d.get("exploitability", 0.0),
        )


def _sarif_level(severity: str) -> str:
    if severity in ("critical", "high"):
        return "error"
    if severity == "medium":
        return "warning"
    return "note"


def export_sarif(
    findings: list[AuditFinding],
    out_path: Path | None = None,
    *,
    tool_name: str = "FuzzerLLM",
    tool_version: str = "1.0.0",
) -> dict:
    rules_map: dict[str, dict] = {}
    results: list[dict] = []
    for f in findings:
        if f.id not in rules_map:
            rules_map[f.id] = {
                "id": f.id,
                "name": f.title or f.id,
                "shortDescription": {"text": f.title or f.id},
                "fullDescription": {"text": f.message or f.title or f.id},
                "properties": {
                    "severity": f.severity,
                    "cwe": f.cwe,
                    "signature": f.signature,
                    "exploitability": f.exploitability,
                },
            }
        loc = {}
        if f.file_path:
            loc = {
                "physicalLocation": {
                    "artifactLocation": {"uri": f.file_path},
                    "region": {"startLine": f.line},
                }
            }
        results.append(
            {
                "ruleId": f.id,
                "level": _sarif_level(f.severity),
                "message": {"text": f.message or f.title},
                "locations": [loc] if loc else [],
                "properties": {
                    "target": f.target,
                    "severity": f.severity,
                    "exploitability": f.exploitability,
                },
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": tool_version,
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    if out_path is not None:
        out_path = Path(out_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(sarif, indent=2, ensure_ascii=False), encoding="utf-8")
    return sarif


def export_junit(
    findings: list[AuditFinding],
    out_path: Path | None = None,
    *,
    suite_name: str = "fuzzerllm",
) -> str:
    failures = sum(1 for f in findings if SEVERITY_RANK.get(f.severity, 2) >= SEVERITY_RANK["medium"])
    suite = ET.Element(
        "testsuite",
        attrib={
            "name": _clean_xml_text(suite_name),
            "tests": str(len(findings)),
            "failures": str(failures),
        },
    )
    for f in findings:
        tc = ET.SubElement(
            suite,
            "testcase",
            attrib={
                "classname": _clean_xml_text(f.target),
                "name": _clean_xml_text(f.id),
            },
        )
        if SEVERITY_RANK.get(f.severity, 2) >= SEVERITY_RANK["medium"]:
            fail = ET.SubElement(
                tc,
                "failure",
                attrib={
                    "message": _clean_xml_text(f.title or f.message),
                    "type": _clean_xml_text(f.severity),
                },
            )
            fail.text = _clean_xml_text(f.message or f.title)
    raw = ET.tostring(suite, encoding="unicode")
    xml_str = '<?xml version="1.0" encoding="UTF-8"?>\n' + raw
    xml_str = _clean_xml_text(xml_str)
    if out_path is not None:
        out_path = Path(out_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(xml_str, encoding="utf-8")
    return xml_str


def evaluate_ci_gate(findings: list[AuditFinding], gate_threshold: str = "high") -> dict:
    thr = (gate_threshold or "").strip().lower()
    if thr not in SEVERITY_RANK:
        thr = "high"
    counts = {k: 0 for k in SEVERITY_RANK}
    blocking = 0
    for f in findings:
        sev = f.severity if f.severity in SEVERITY_RANK else "medium"
        counts[sev] += 1
        if SEVERITY_RANK[sev] >= SEVERITY_RANK[thr]:
            blocking += 1
    return {
        "verdict": "FAIL" if blocking > 0 else "PASS",
        "threshold": thr,
        "blocking_count": blocking,
        "total_findings": len(findings),
        "counts_by_severity": counts,
    }


def _md_escape(s: str) -> str:
    s = _clean_str(s)
    s = s.replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").replace("\r", " ")
    return s.replace("\u2014", "-").replace("\u2013", "-")


def export_markdown_summary(findings: list[AuditFinding], gate_threshold: str = "high") -> str:
    gate = evaluate_ci_gate(findings, gate_threshold)
    counts = gate["counts_by_severity"]
    lines: list[str] = []
    lines.append(f"### Audit Summary: {gate['verdict']}")
    lines.append("")
    lines.append(
        f"Threshold: **{_md_escape(gate['threshold'])}** | "
        f"Blocking: **{gate['blocking_count']}** | "
        f"Total: **{gate['total_findings']}**"
    )
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("| --- | --- |")
    for sev in ("critical", "high", "medium", "low", "info"):
        lines.append(f"| {sev} | {counts.get(sev, 0)} |")
    lines.append("")
    top = sorted(
        findings,
        key=lambda f: (-SEVERITY_RANK.get(f.severity, 2), -f.exploitability, f.id),
    )[:10]
    if top:
        lines.append("| ID | Target | Severity | Title | Exploitability |")
        lines.append("| --- | --- | --- | --- | --- |")
        for f in top:
            lines.append(
                f"| {_md_escape(f.id)} | {_md_escape(f.target)} | "
                f"{_md_escape(f.severity)} | {_md_escape(f.title or f.message)} | "
                f"{f.exploitability:.2f} |"
            )
    else:
        lines.append("No findings.")
    return "\n".join(lines) + "\n"