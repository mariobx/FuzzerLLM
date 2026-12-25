"""
Remediation module for analyzing and verifying security patches.
"""

from fuzzer_llm.remediation.patch_verifier import (
    CweClassification,
    PatchVerificationResult,
    PoVRunResult,
    apply_unified_diff_safely,
    classify_crash_cwe,
    export_remediation_report,
    run_pov_in_bwrap,
    verify_c_patch_against_pov,
)

__all__ = [
    "CweClassification",
    "PatchVerificationResult",
    "PoVRunResult",
    "apply_unified_diff_safely",
    "classify_crash_cwe",
    "export_remediation_report",
    "run_pov_in_bwrap",
    "verify_c_patch_against_pov",
]
