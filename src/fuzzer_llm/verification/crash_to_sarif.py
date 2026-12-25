from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any


def build_crash_sarif(
    validations: list[dict[str, Any]],
    *,
    include_false_positives: bool = False,
    tool_name: str = "FuzzerLLM",
) -> dict[str, Any]:
    """Build a SARIF 2.1.0 dict from CrashValidation dicts (skipping likely FPs by default)."""
    results: list[dict[str, Any]] = []

    # Regex to capture file, line, and optional column from "path/to/file.py:line:col" or "path/to/file.py:line"
    location_pattern = re.compile(r"^(?P<file>.+?):(?P<line>\d+)(?::(?P<col>\d+))?$")

    for val in validations:
        is_fp = bool(val.get("is_likely_false_positive", val.get("is_false_positive", False)))
        if is_fp and not include_false_positives:
            continue

        confidence = val.get("confidence", "low")
        # Map confidence to SARIF level
        if confidence == "high":
            level = "error"
        elif confidence == "medium":
            level = "warning"
        else:
            level = "note"

        location_str = val.get("top_frame_location", "")
        match = location_pattern.match(location_str) if isinstance(location_str, str) else None

        locations: list[dict[str, Any]] = []
        if match:
            file_path = match.group("file")
            # Strip leading /src/ for GitHub relative resolution
            if file_path.startswith("/src/"):
                file_path = file_path[5:]

            loc_obj: dict[str, Any] = {
                "physicalLocation": {
                    "artifactLocation": {"uri": file_path},
                    "region": {"startLine": int(match.group("line"))},
                }
            }
            if match.group("col"):
                loc_obj["physicalLocation"]["region"]["startColumn"] = int(match.group("col"))
            locations.append(loc_obj)

        # Construct the result object
        error_kind = val.get("error_kind")
        reasons = val.get("reasons") or []
        spec_message = f"{error_kind or 'crash'}: {'; '.join(reasons)}"

        result: dict[str, Any] = {
            "ruleId": "crash_detection",
            "level": level,
            "message": {
                "text": spec_message,
            },
            "properties": {
                "signature_hash": val.get("signature_hash"),
                "origin": val.get("origin"),
                "minimized_size_bytes": val.get("minimized_size_bytes"),
                "is_likely_false_positive": is_fp,
            },
        }

        if locations:
            result["locations"] = locations
        else:
            # If no location found, we still report it but without location info
            result["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": "."}}}]

        results.append(result)

    return {
        "$schema": "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0-rtm.5.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "informationUri": "https://github.com/fuzzer-llm",
                        "rules": [
                            {
                                "id": "crash_detection",
                                "shortDescription": {"text": "Detected crash via fuzzing"},
                            }
                        ],
                    }
                },
                "results": results,
            }
        ],
    }


def export_run_crashes_sarif(
    run_dir: Path,
    out_path: Path,
    *,
    include_false_positives: bool = False,
) -> int:
    """Load crash_validation.json files under run_dir, write SARIF 2.1.0 to out_path, return result count."""
    validations: list[dict[str, Any]] = []
    target_file = run_dir / "crash_validation.json"

    if target_file.is_file():
        try:
            with target_file.open("r", encoding="utf-8") as f:
                data: dict[str, Any] = json.load(f)
                if isinstance(data, dict):
                    validations.extend(data.get("validations", []))
        except (json.JSONDecodeError, OSError):
            return 0
    else:
        # Iterate ALL sorted(run_dir.glob("*/reports/crash_validation.json"))
        for report_file in sorted(run_dir.glob("*/reports/crash_validation.json")):
            try:
                with report_file.open("r", encoding="utf-8") as f:
                    data: dict[str, Any] = json.load(f)
                    if isinstance(data, dict):
                        if "validations" in data:
                            validations.extend(data["validations"])
                        elif data.get("signature_hash"):
                            validations.append(data)
            except (json.JSONDecodeError, OSError):
                continue

    if not validations:
        return 0

    sarif_dict = build_crash_sarif(
        validations,
        include_false_positives=include_false_positives,
    )

    actual_results_count = len(sarif_dict["runs"][0]["results"])

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as f:
        json.dump(sarif_dict, f, indent=2)

    return actual_results_count
