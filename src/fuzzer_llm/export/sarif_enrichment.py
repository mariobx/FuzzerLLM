"""SARIF 2.1.0 CVSS/CWE/Root-Cause Security Enrichment Engine.

This module upgrades raw SARIF 2.1.0 crash reports with GitHub Advanced Security
Code Scanning metadata by composing the exploitability assessment and root-cause
analysis primitives from :mod:`fuzzer_llm.verification.exploitability_matrix`
and :mod:`fuzzer_llm.remediation.root_cause_analyzer`.

The enrichment pipeline is defensive: malformed or missing ``runs``/``results``
are handled gracefully so that uncaught exceptions never escape the public
:func:`enrich_sarif_report` entry point.
"""

from __future__ import annotations

import copy
import os
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from fuzzer_llm.remediation.root_cause_analyzer import analyze_crash_root_cause
from fuzzer_llm.verification.exploitability_matrix import assess_crash_exploitability

if TYPE_CHECKING:
    pass

__all__ = [
    "SarifEnrichmentSummary",
    "enrich_sarif_report",
]

_EXPLOITABLE_TIERS: tuple[str, ...] = ("EXPLOITABLE", "PROBABLY_EXPLOITABLE")
_DOS_ONLY: str = "DOS_ONLY"
_DEFAULT_LEVEL: str = "note"


@dataclass(frozen=True)
class SarifEnrichmentSummary:
    """Immutable summary of a SARIF enrichment pass."""

    runs_processed: int
    results_enriched: int
    exploitable_count: int
    probably_exploitable_count: int
    highest_cvss: float
    cwe_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of the summary."""

        return {
            "runs_processed": self.runs_processed,
            "results_enriched": self.results_enriched,
            "exploitable_count": self.exploitable_count,
            "probably_exploitable_count": self.probably_exploitable_count,
            "highest_cvss": self.highest_cvss,
            "cwe_ids": list(self.cwe_ids),
        }


def _extract_properties(result: dict[str, Any]) -> dict[str, Any]:
    """Return a normalized ``properties`` mapping for a SARIF result."""

    properties = result.get("properties")
    if not isinstance(properties, dict):
        return {}
    return properties


def _map_level(exploitability: str) -> str:
    """Map an exploitability tier to a SARIF diagnostic level."""

    if exploitability in _EXPLOITABLE_TIERS:
        return "error"
    if exploitability == _DOS_ONLY:
        return "warning"
    return _DEFAULT_LEVEL


def _deduplicate_tags(existing_tags: object) -> list[str]:
    """Return a de-duplicated list of existing string tags."""

    tags: list[str] = []
    if isinstance(existing_tags, list):
        for tag in existing_tags:
            if isinstance(tag, str) and tag not in tags:
                tags.append(tag)
    return tags


def _extract_message_text(result: dict[str, Any]) -> str:
    """Return the concatenated text of a result's message locations."""

    msg = result.get("message")
    if isinstance(msg, dict) and isinstance(msg.get("text"), str):
        return msg["text"]
    if isinstance(msg, str):
        return msg
    return ""


def _extract_artifact_uri(result: dict[str, Any]) -> str:
    """Return the artifact URI from the first location of a result."""

    locations = result.get("locations")
    if not isinstance(locations, list) or not locations:
        return ""

    first_location = locations[0]
    if not isinstance(first_location, dict):
        return ""

    physical_location = first_location.get("physicalLocation")
    if not isinstance(physical_location, dict):
        return ""

    artifact_uri = physical_location.get("artifactLocation", {}).get("uri", "")
    if not isinstance(artifact_uri, str):
        artifact_uri = physical_location.get("artifactUri", "")
    if not isinstance(artifact_uri, str):
        return ""
    return artifact_uri


def _match_source_code(
    result: dict[str, Any],
    raw_stderr: str,
    source_lookup: dict[str, str],
) -> str | None:
    """Return source code matching a result's artifact URI or stderr filename."""

    if not isinstance(source_lookup, dict) or not source_lookup:
        return None

    uri = _extract_artifact_uri(result)
    if uri:
        source_code = source_lookup.get(uri)
        if isinstance(source_code, str) and source_code:
            return source_code

    if raw_stderr:
        for key, value in source_lookup.items():
            if not isinstance(value, str) or not value:
                continue
            if key == uri:
                continue
            if key in raw_stderr:
                return value

    basename = os.path.basename(uri)
    if basename and basename in source_lookup:
        return source_lookup[basename]

    return None


def _enrich_result(
    result: dict[str, Any],
    source_lookup: dict[str, str] | None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Enrich a single SARIF result in place and return enrichment metadata."""

    rule_id = result.get("ruleId")
    if not isinstance(rule_id, str) or not rule_id:
        rule_id = "UNKNOWN_RULE"

    properties = _extract_properties(result)
    msg_text = _extract_message_text(result)
    raw_stderr = "\n".join(
        p
        for p in (
            msg_text,
            properties.get("raw_stderr", ""),
            properties.get("stack_trace", ""),
        )
        if isinstance(p, str) and p.strip()
    )
    error_kind = str(properties.get("error_kind") or rule_id)
    sanitizer = properties.get("sanitizer", "asan")
    if not isinstance(sanitizer, str):
        sanitizer = "asan"

    assessment = assess_crash_exploitability(
        crash_id=rule_id,
        error_kind=error_kind,
        raw_stderr=raw_stderr,
        sanitizer=sanitizer,
    )

    source_code = _match_source_code(result, raw_stderr, source_lookup or {})
    diagnosis = analyze_crash_root_cause(
        raw_stderr,
        source_code=source_code or "",
        language="c",
        error_kind=error_kind,
    )

    cwe_id = assessment.cwe_id or "UNKNOWN"

    enriched_tags = _deduplicate_tags(properties.get("tags"))
    if "security" not in enriched_tags:
        enriched_tags.append("security")
    cwe_tag = f"external/cwe/{cwe_id.lower()}"
    if cwe_tag not in enriched_tags:
        enriched_tags.append(cwe_tag)

    result["properties"] = {
        **properties,
        "raw_stderr": raw_stderr,
        "error_kind": error_kind,
        "security-severity": f"{assessment.cvss_estimate:.1f}",
        "cwe_id": cwe_id,
        "exploitability": assessment.exploitability,
        "cvss_vector": assessment.cvss_vector,
        "root_cause_category": diagnosis.category,
        "suggested_guard": diagnosis.suggested_guard,
        "tags": enriched_tags,
    }

    if assessment.exploitability in (
        "EXPLOITABLE",
        "PROBABLY_EXPLOITABLE",
        "DOS_ONLY",
    ):
        result["level"] = _map_level(assessment.exploitability)

    return result, {
        "exploitability": assessment.exploitability,
        "cwe_id": cwe_id,
        "cvss_estimate": assessment.cvss_estimate,
    }


def enrich_sarif_report(
    sarif: dict[str, Any],
    *,
    source_lookup: dict[str, str] | None = None,
) -> tuple[dict[str, Any], SarifEnrichmentSummary]:
    """Enrich a SARIF 2.1.0 report with security metadata.

    The input ``sarif`` dict is deep-copied and never mutated. Malformed or
    missing ``runs``/``results`` structures are handled gracefully.
    """

    if not isinstance(sarif, dict):
        raise TypeError("sarif must be a dict")

    enriched_sarif = copy.deepcopy(sarif)

    runs_processed = 0
    results_enriched = 0
    exploitable_count = 0
    probably_exploitable_count = 0
    highest_cvss = 0.0
    cwe_ids: list[str] = []

    runs = enriched_sarif.get("runs")
    if isinstance(runs, list):
        for run in runs:
            if not isinstance(run, dict):
                continue
            runs_processed += 1

            results = run.get("results")
            if not isinstance(results, list):
                continue

            for result in results:
                if not isinstance(result, dict):
                    continue
                if not result:
                    continue

                try:
                    _enrich_result(result, source_lookup)
                except Exception:
                    continue

                results_enriched += 1

                metadata = _extract_metadata(result)
                exploitability = metadata["exploitability"]
                if exploitability == "EXPLOITABLE":
                    exploitable_count += 1
                elif exploitability == "PROBABLY_EXPLOITABLE":
                    probably_exploitable_count += 1

                cvss = metadata["cvss_estimate"]
                if cvss > highest_cvss:
                    highest_cvss = cvss

                cwe_id = metadata["cwe_id"]
                if cwe_id and cwe_id not in cwe_ids:
                    cwe_ids.append(cwe_id)

    summary = SarifEnrichmentSummary(
        runs_processed=runs_processed,
        results_enriched=results_enriched,
        exploitable_count=exploitable_count,
        probably_exploitable_count=probably_exploitable_count,
        highest_cvss=highest_cvss,
        cwe_ids=cwe_ids,
    )

    return enriched_sarif, summary


def _extract_metadata(result: dict[str, Any]) -> dict[str, Any]:
    """Recover enrichment metadata from an enriched result."""

    properties = result.get("properties")
    if not isinstance(properties, dict):
        return {
            "exploitability": "UNKNOWN",
            "cwe_id": "UNKNOWN",
            "cvss_estimate": 0.0,
        }

    exploitability = properties.get("exploitability", "UNKNOWN")
    if not isinstance(exploitability, str):
        exploitability = "UNKNOWN"

    cwe_id = properties.get("cwe_id", "UNKNOWN")
    if not isinstance(cwe_id, str):
        cwe_id = "UNKNOWN"

    cvss_raw = properties.get("security-severity", "0.0")
    try:
        cvss_estimate = float(cvss_raw)
    except (TypeError, ValueError):
        cvss_estimate = 0.0

    return {
        "exploitability": exploitability,
        "cwe_id": cwe_id,
        "cvss_estimate": cvss_estimate,
    }
