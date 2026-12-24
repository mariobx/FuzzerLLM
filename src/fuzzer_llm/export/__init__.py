"""Canonical exporters for fuzzer_llm.

This package is the canonical export layer for new code. It aggregates the
package's primary exporters:

    - ``export_bundle``: emit a complete multi-language fuzzing harness bundle.
    - OSS-Fuzz pack: package artifacts for OSS-Fuzz ingestion.
    - CI templates: generate CI template files.
    - crash reports: render crash reports.
    - SARIF: emit SARIF security-analysis reports.
    - HTML: render HTML reports / visualizations.
    - directed / grammar exports: directed-testing and grammar-fuzzing
      payloads.

Public surface:
    - export_bundle: emit a complete multi-language fuzzing harness bundle.
"""
from fuzzer_llm.export.bundle_exporter import export_bundle

__all__ = ["export_bundle"]
