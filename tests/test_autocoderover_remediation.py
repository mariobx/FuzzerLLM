"""Tests for fuzzer_llm.remediation.autocoderover and related modules."""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path

from fuzzer_llm.remediation.autocoderover import (
    run_autocoderover_patch_loop,
    verify_polyglot_patch_against_pov,
)
from fuzzer_llm.remediation.patch_verifier import (
    PatchVerificationResult,
    classify_crash_cwe,
)
from fuzzer_llm.remediation.regression_synth import (
    CrashRegressionSpec,
    synthesize_regression_test,
)


def test_autocoderover_loop_never_mutates_target_repo_by_default(
    tmp_path: Path,
) -> None:
    """
    When apply_patch=False the autocoderover loop must NOT mutate the target repo.
    It should still produce a patch bundle and regression test on disk.
    """
    # ── Setup: create a minimal repo with app.py ──────────────────────────────
    repo = tmp_path / "repo"
    repo.mkdir()

    app_content = "def parse(b):\n    return 1 / len(b)\n"
    app_py = repo / "app.py"
    app_py.write_text(app_content)

    original_sha256 = hashlib.sha256(app_content.encode()).hexdigest()

    # ── POV file ──────────────────────────────────────────────────────────────
    pov = tmp_path / "pov.bin"
    pov.write_bytes(b"\x00")

    out_dir = tmp_path / "out"
    out_dir.mkdir()

    # ── Deterministic patch generator (accepts stderr, iteration, language) ───
    def patch_generator_fn(
        crash_stderr: str, iteration: int, language: str
    ) -> str:
        return "--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,3 @@\n def parse(b):\n-    return 1 / len(b)\n+    if not b:\n+        raise ValueError(\"empty\")\n+    return 1 / len(b)\n"

    # ── Deterministic verifier returning a verified result ────────────────────
    cwe = classify_crash_cwe("ZeroDivisionError")
    verified_result = PatchVerificationResult(
        verified=True,
        classification=cwe,
        before=None,
        after=None,
        compile_before_ok=True,
        compile_after_ok=True,
        patch_applied=True,
        regression_passed=True,
        regression_total=0,
        regression_failures=0,
        patch_diff="",
    )

    def verifier_fn(diff: str) -> PatchVerificationResult:
        return verified_result

    # ── Run the loop with apply_patch=False (default safe mode) ───────────────
    res = run_autocoderover_patch_loop(
        repo,
        "app.py",
        pov,
        "ZeroDivisionError",
        patch_generator_fn,
        language="python",
        out_dir=out_dir,
        crash_id="c1",
        apply_patch=False,
        verifier_fn=verifier_fn,
    )

    # ── Assertions ────────────────────────────────────────────────────────────
    assert res.verified is True
    assert res.applied_to_repo is False

    # Repo file must be UNCHANGED
    current_sha256 = hashlib.sha256((repo / "app.py").read_bytes()).hexdigest()
    assert current_sha256 == original_sha256, (
        f"Repo was mutated! Expected {original_sha256}, got {current_sha256}"
    )

    # Patch bundle and regression test must exist on disk
    assert res.patch_bundle_path is not None
    assert res.patch_bundle_path.exists(), (
        f"Patch bundle missing: {res.patch_bundle_path}"
    )
    assert res.regression_test_path is not None
    assert res.regression_test_path.exists(), (
        f"Regression test missing: {res.regression_test_path}"
    )


def test_polyglot_verifier_refuses_without_danger_flag(tmp_path: Path) -> None:
    """
    verify_polyglot_patch_against_pov must return verified=False when
    dangerously_execute_created_code is not set to True.
    """
    source_dir = tmp_path / "src"
    source_dir.mkdir()
    (source_dir / "harness.c").write_text("int main(){return 0;}\n")

    pov = tmp_path / "pov.bin"
    pov.write_bytes(b"\x41")

    result = verify_polyglot_patch_against_pov(
        source_dir,
        "harness.c",
        pov,
        "--- a/harness.c\n+++ b/harness.c\n@@ -1 +1 @@\n-int main(){return 0;}\n+int main(){return 1;}\n",
        language="c",
        dangerously_execute_created_code=False,
    )

    assert result.verified is False


def test_regression_synth_emits_valid_tests_for_all_languages() -> None:
    """
    synthesize_regression_test must produce valid non-empty code for
    python (parseable by ast.parse), c, rust, go, and javascript.
    """
    languages = ["python", "c", "rust", "go", "javascript"]

    for lang in languages:
        spec = CrashRegressionSpec(
            crash_id=f"crash_{lang}",
            error_kind="ZeroDivisionError",
            target_func="fuzz_target",
            language=lang,  # type: ignore[arg-type]
            pov_bytes=b"\x41\x42\x43\x44",
        )

        artifact = synthesize_regression_test(spec)

        assert artifact.code is not None, f"No code generated for {lang}"
        assert len(artifact.code.strip()) > 0, f"Empty code for {lang}"

        if lang == "python":
            # Must be parseable by the Python AST parser
            ast.parse(artifact.code)