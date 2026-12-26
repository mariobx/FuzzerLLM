"""OSS-Fuzz / ClusterFuzz dry-run crash reproducer bundle exporter (Wave J M560).

Statically generates a self-contained reproducer bundle for a single crash
report. Strictly dry-run: no subprocesses are spawned and no code is executed.
"""

from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fuzzer_llm.export.repro_packager import (
    verify_bundle_checksums,
    write_bundle_checksums,
)
from fuzzer_llm.oracles.exploitability_scorer import score_crash_exploitability

_SAFE_ID_CHARS = re.compile(r"[A-Za-z0-9._-]+")
_EM_DASH = "\u2014"
_EN_DASH = "\u2013"


@dataclass
class CrashBundleSpec:
    """Input specification describing a single crash to export."""

    crash_id: str
    target_name: str
    language: str
    signature: str
    stack_trace: str = ""
    seed_bytes: bytes = b""
    run_command: str = ""
    patch_diff: str = ""
    source_file: str = ""
    line_number: int = 1


@dataclass
class ExportedReproBundle:
    """Description of the artifacts produced by :func:`export_repro_bundle`."""

    bundle_dir: Path
    repro_script: Path
    seed_file: Path
    sarif_file: Path
    advisory_file: Path
    patch_file: Path | None
    checksums_file: Path
    cwe_id: str
    tier: str
    cvss_estimate: float
    _extras: dict[str, Any] = field(default_factory=dict, repr=False)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable description of the bundle."""
        return {
            "bundle_dir": str(self.bundle_dir),
            "repro_script": str(self.repro_script),
            "seed_file": str(self.seed_file),
            "sarif_file": str(self.sarif_file),
            "advisory_file": str(self.advisory_file),
            "patch_file": str(self.patch_file) if self.patch_file else None,
            "checksums_file": str(self.checksums_file),
            "cwe_id": self.cwe_id,
            "tier": self.tier,
            "cvss_estimate": self.cvss_estimate,
        }


def _sanitize_crash_id(crash_id: str) -> str:
    """Return a filesystem-safe crash identifier, rejecting traversal."""
    if not isinstance(crash_id, str) or not crash_id:
        raise ValueError("crash_id must be a non-empty string")
    if ".." in crash_id or "/" in crash_id or "\\" in crash_id:
        raise ValueError(f"crash_id contains path traversal: {crash_id!r}")
    if not _SAFE_ID_CHARS.fullmatch(crash_id):
        raise ValueError(f"crash_id contains invalid characters: {crash_id!r}")
    if crash_id in (".", ".."):
        raise ValueError(f"crash_id must not be a relative path component: {crash_id!r}")
    return crash_id


def _strip_dashes(text: str) -> str:
    """Replace typographic dashes and strip any emojis from advisory text."""
    return (
        text.replace(_EM_DASH, "-")
        .replace(_EN_DASH, "-")
        .encode("ascii", errors="ignore")
        .decode("ascii")
    )


def _build_repro_script(spec: CrashBundleSpec, seed_rel: str) -> str:
    quoted_target = shlex.quote(spec.target_name)
    quoted_seed = shlex.quote(seed_rel)
    quoted_cmd = shlex.quote(spec.run_command) if spec.run_command else ""
    lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        "",
        "# Dry-run reproducer template. This script is NOT executed automatically.",
        f"# Crash id: {spec.crash_id}",
        f"# Target: {quoted_target}",
        f"# Seed: {quoted_seed}",
        "",
        'if [ "${1:-}" != "--execute" ]; then',
        '  echo "Dry-run only. Re-run with --execute to attempt a local repro." >&2',
        "  exit 2",
        "fi",
        "",
    ]
    if quoted_cmd:
        lines.append(f"# Configured run command (quoted for safety): {quoted_cmd}")
        lines.append(f"# Bash would execute: {spec.run_command}")
    else:
        lines.append(f"# No run_command supplied for target {quoted_target}.")
        lines.append(f"# Manual invocation should read seed file {quoted_seed}.")
    lines.append("")
    lines.append("echo 'Dry-run complete; no subprocesses were launched.'")
    return "\n".join(lines) + "\n"


def _build_sarif(spec: CrashBundleSpec, assessment: Any, seed_rel: str) -> dict[str, Any]:
    properties = assessment.to_sarif_properties()
    properties.update(
        {
            "cvss-estimate": assessment.cvss_estimate,
            "exploitability-rationale": assessment.rationale,
            "language": spec.language,
        }
    )
    location: dict[str, Any] = {"artifactLocation": {"uri": seed_rel}}
    if spec.source_file:
        location = {
            "physicalLocation": {
                "artifactLocation": {"uri": spec.source_file},
                "region": {"startLine": max(1, int(spec.line_number or 1))},
            },
            "artifactLocation": {"uri": seed_rel},
        }
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "fuzzer_llm",
                        "informationUri": "https://github.com/",
                        "rules": [
                            {
                                "id": assessment.cwe_id,
                                "name": assessment.cwe_name,
                                "shortDescription": {"text": assessment.category},
                                "properties": properties,
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": assessment.cwe_id,
                        "level": "error" if assessment.is_security_impact else "warning",
                        "message": {"text": _strip_dashes(spec.signature or spec.crash_id)},
                        "locations": [location],
                        "properties": properties,
                    }
                ],
            }
        ],
    }


def _build_advisory(spec: CrashBundleSpec, assessment: Any) -> str:
    lines = [
        f"# Crash Advisory: {spec.crash_id}",
        "",
        f"- Target: `{spec.target_name}`",
        f"- Language: `{spec.language}`",
        f"- Signature: `{_strip_dashes(spec.signature)}`",
        f"- CWE: `{assessment.cwe_id}` ({assessment.cwe_name})",
        f"- Tier: `{assessment.tier}`",
        f"- CVSS estimate: `{assessment.cvss_estimate}`",
    ]
    if spec.source_file:
        lines.append(f"- Location: `{spec.source_file}:{spec.line_number}`")
    lines += [
        "",
        "## Rationale",
        "",
        _strip_dashes(assessment.rationale),
        "",
    ]
    if spec.stack_trace.strip():
        lines += ["## Stack Trace", "", "```", _strip_dashes(spec.stack_trace.strip()), "```", ""]
    lines += [
        "## Reproduction Notes",
        "",
        "This bundle is a dry-run artifact. No code is executed during export.",
        "Review `repro.sh` before running it manually in an isolated sandbox.",
        "",
    ]
    return "\n".join(lines)


def export_repro_bundle(spec: CrashBundleSpec, out_root: Path | str) -> ExportedReproBundle:
    """Export a dry-run crash reproducer bundle under ``out_root/<crash_id>/``."""
    safe_id = _sanitize_crash_id(spec.crash_id)
    root = Path(out_root)
    bundle_dir = (root / safe_id).resolve()
    if not bundle_dir.is_relative_to(root.resolve()):
        raise ValueError(f"bundle_dir escapes out_root: {bundle_dir}")

    bundle_dir.mkdir(parents=True, exist_ok=True)

    assessment = score_crash_exploitability(
        signature=spec.signature,
        stack_trace=spec.stack_trace,
        language=spec.language,
    )

    seed_file = bundle_dir / "minimized_seed.bin"
    seed_file.write_bytes(spec.seed_bytes)

    repro_script = bundle_dir / "repro.sh"
    repro_script.write_text(_build_repro_script(spec, seed_file.name), encoding="utf-8")
    repro_script.chmod(0o644)

    sarif_file = bundle_dir / "finding.sarif.json"
    sarif_payload = _build_sarif(spec, assessment, seed_file.name)
    sarif_file.write_text(json.dumps(sarif_payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    advisory_file = bundle_dir / "ADVISORY.md"
    advisory_file.write_text(_build_advisory(spec, assessment), encoding="utf-8")

    patch_file: Path | None = None
    if spec.patch_diff.strip():
        patch_file = bundle_dir / "fix.patch"
        patch_file.write_text(spec.patch_diff, encoding="utf-8")

    checksums_file = write_bundle_checksums(bundle_dir)
    verify_bundle_checksums(bundle_dir)

    return ExportedReproBundle(
        bundle_dir=bundle_dir,
        repro_script=repro_script,
        seed_file=seed_file,
        sarif_file=sarif_file,
        advisory_file=advisory_file,
        patch_file=patch_file,
        checksums_file=checksums_file,
        cwe_id=assessment.cwe_id,
        tier=assessment.tier,
        cvss_estimate=assessment.cvss_estimate,
    )