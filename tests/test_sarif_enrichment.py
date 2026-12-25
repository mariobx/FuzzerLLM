import json

from fuzzer_llm.export.sarif_enrichment import (
    SarifEnrichmentSummary,
    enrich_sarif_report,
)


def _build_raw_sarif() -> dict:
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "asan",
                        "informationUri": "https://example.com",
                        "version": "1.0",
                        "rules": [
                            {
                                "id": "heap-buffer-overflow",
                                "shortDescription": {"text": "heap-buffer-overflow"},
                            },
                            {
                                "id": "null-dereference",
                                "shortDescription": {"text": "null-dereference"},
                            },
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "heap-buffer-overflow",
                        "level": "error",
                        "message": {
                            "text": "heap-buffer-overflow WRITE on address ...",
                            "properties": {
                                "memory_access": "WRITE",
                                "address_kind": "heap",
                            },
                        },
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "parser.c"},
                                    "region": {
                                        "startLine": 4,
                                        "startColumn": 1,
                                        "snippet": {"text": "memcpy(dst, src, n);\n"},
                                        "sourceLanguage": "c",
                                    },
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "null-dereference",
                        "level": "error",
                        "message": {
                            "text": "null-dereference SEGV on address 0x0",
                            "properties": {
                                "memory_access": "READ",
                                "address_kind": "null",
                            },
                        },
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "parser.c"},
                                    "region": {
                                        "startLine": 3,
                                        "startColumn": 1,
                                        "snippet": {"text": "int b;\n"},
                                        "sourceLanguage": "c",
                                    },
                                }
                            }
                        ],
                    },
                ],
            }
        ],
    }


def test_enrich_sarif_adds_github_security_severity_cwe_and_root_cause() -> None:
    source_lookup = {
        "parser.c": "void f() {\nint a;\nint b;\nmemcpy(dst, src, n);\n}\n"
    }
    raw_sarif = _build_raw_sarif()
    raw_sarif_json = json.dumps(raw_sarif)

    enriched, summary = enrich_sarif_report(
        raw_sarif, source_lookup=source_lookup
    )

    assert json.dumps(raw_sarif) == raw_sarif_json

    assert isinstance(summary, SarifEnrichmentSummary)
    assert summary.runs_processed == 1
    assert summary.results_enriched == 2
    assert summary.exploitable_count == 1
    assert summary.highest_cvss >= 8.0
    assert "CWE-787" in summary.cwe_ids

    results = enriched["runs"][0]["results"]
    assert len(results) == 2

    result0 = results[0]
    properties = result0["properties"]
    assert float(properties["security-severity"]) >= 8.0
    assert "external/cwe/cwe-787" in properties["tags"]
    assert properties["root_cause_category"] == "buffer_overflow"

    json.dumps(enriched)
    json.dumps(summary.to_dict())


def test_malformed_and_empty_sarif_safe() -> None:
    enriched0, summary0 = enrich_sarif_report({})
    assert summary0.results_enriched == 0

    enriched1, summary1 = enrich_sarif_report(
        {"runs": [{"results": [None, "bad", {}]}]}
    )
    assert summary1.results_enriched == 0

    json.dumps(enriched0)
    json.dumps(summary0.to_dict())
    json.dumps(enriched1)
    json.dumps(summary1.to_dict())
