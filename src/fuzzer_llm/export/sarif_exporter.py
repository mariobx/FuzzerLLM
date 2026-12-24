"""Module for exporting audit findings to SARIF 2.1.0 format."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def build_sarif_document(
    tool_name: str, tool_version: str, items: list[dict[str, Any]]
) -> dict[str, Any]:
    """Constructs a valid SARIF 2.1.0 dictionary from provided items."""
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for item in items:
        rule_id = str(item["rule_id"])
        level = item.get("level", "warning")
        message = item["message"]
        file_path = item["file_path"]
        line = max(1, int(item.get("line", 1)))

        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": rule_id},
            }

        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": file_path},
                            "region": {"startLine": line},
                        }
                    }
                ],
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs":
            [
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


def write_sarif_report(
    out_path: Path,
    items: list[dict[str, Any]],
    *,
    tool_name: str = "FuzzerLLM",
    tool_version: str = "0.4.0",
) -> Path:
    """Writes the SARIF document to a file with UTF-8 encoding."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    sarif_data = build_sarif_document(tool_name, tool_version, items)
    with out_path.open("w", encoding="utf-8") as f:
        json.dump(sarif_data, f, indent=2)
        f.write("\n")
    return out_path


def collect_audit_sarif_items(run_root_dir: Path) -> list[dict[str, Any]]:
    """Scans directories for audit reports and converts them to item dicts."""
    collected_items: list[dict[str, Any]] = []
    subdirs = sorted(run_root_dir.glob("*/"))

    for subdir in subdirs:
        # Process static_checks.json
        static_path = subdir / "reports" / "static_checks.json"
        if static_path.exists():
            try:
                with static_path.open("r", encoding="utf-8") as f:
                    data = json.load(f)
                    for issue in data.get("issues", []):
                        # Only include errors or warnings
                        if issue.get("severity") in ("error", "warning"):
                            collected_items.append(
                                {
                                    "rule_id": issue.get("rule_id", "static_check"),
                                    "level": issue.get("severity", "warning"),
                                    "message": issue.get("message", ""),
                                    "file_path": issue.get("file_path", ""),
                                    "line": issue.get("line", 1),
                                }
                            )
            except (json.JSONDecodeError, KeyError, TypeError):
                pass

        # Process quality_score.json
        quality_path = subdir / "quality_score.json"
        if quality_path.exists():
            try:
                with quality_path.open("r", encoding="utf-8") as f:
                    data = json.load(f)
                    for finding in data.get("findings", []):
                        if finding.get("type") in ("error", "warning"):
                            collected_items.append(
                                {
                                    "rule_id": finding.get("rule_id", "quality_issue"),
                                    "level": finding.get("type", "warning"),
                                    "message": finding.get("message", ""),
                                    "file_path": finding.get("file_path", ""),
                                    "line": finding.get("line", 1),
                                }
                            )
            except (json.JSONDecodeError, KeyError, TypeError):
                pass

    return collected_items
