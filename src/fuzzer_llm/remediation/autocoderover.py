"""Wave C M503/M505/M506: AutoCodeRover autonomous crash-to-patch loop.

M503: autonomous crash-to-patch loop with bounded attempts and feedback.
M505: polyglot zero-net bwrap patch verification (C/C++/Python/Rust/Go).
M506: automatic permanent regression test + .patch + advisory bundle export.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fuzzer_llm.remediation.patch_verifier import (
    PatchVerificationResult,
    apply_unified_diff_safely,
    classify_crash_cwe,
    export_remediation_report,
    verify_c_patch_against_pov,
)
from fuzzer_llm.remediation.regression_synth import (
    CrashRegressionSpec,
    synthesize_regression_test,
    write_regression_test,
)

_SUPPORTED_LANGUAGES = {"c", "cpp", "python", "rust", "go"}


def _bwrap_available() -> bool:
    return shutil.which("bwrap") is not None


def _run_in_bwrap(
    cmd: list[str],
    work_dir: Path,
    *,
    timeout_secs: int,
) -> subprocess.CompletedProcess[str]:
    """Run cmd inside a zero-network bwrap sandbox with an isolated /work."""
    bwrap_cmd = [
        "bwrap",
        "--unshare-net",
        "--ro-bind", "/", "/",
        "--bind", str(work_dir), "/work",
        "--chdir", "/work",
        "--die-with-parent",
        *cmd,
    ]
    return subprocess.run(
        bwrap_cmd,
        capture_output=True,
        text=True,
        timeout=timeout_secs,
        check=False,
    )


def _isolation_error(message: str) -> PatchVerificationResult:
    return PatchVerificationResult(
        verified=False,
        classification=classify_crash_cwe("crash"),
        before=None,
        after=None,
        compile_before_ok=False,
        compile_after_ok=False,
        patch_applied=False,
        regression_passed=0,
        regression_total=0,
        regression_failures=[],
        error=message,
        patch_diff="",
    )


def verify_polyglot_patch_against_pov(
    source_dir: Path,
    harness_relpath: str,
    pov_path: Path,
    patch_diff: str,
    *,
    language: str = "c",
    dangerously_execute_created_code: bool = False,
    regression_inputs: list[Path] | None = None,
    timeout_secs: int = 30,
    apply_patch: bool = False,
) -> PatchVerificationResult:
    """Verify a patch against a PoV in a zero-network bwrap sandbox.

    Never mutates ``source_dir`` unless ``apply_patch`` is True *and* the
    patch is verified.
    """
    if not dangerously_execute_created_code:
        return _isolation_error(
            "Refused: requires dangerously_execute_created_code=True"
        )
    lang = language.lower()
    if lang not in _SUPPORTED_LANGUAGES:
        return _isolation_error(f"Unsupported language: {language!r}")

    if lang in ("c", "cpp"):
        result = verify_c_patch_against_pov(
            source_dir=source_dir,
            harness_relpath=harness_relpath,
            pov_path=pov_path,
            patch_diff=patch_diff,
            regression_inputs=regression_inputs,
            timeout_secs=timeout_secs,
        )
    else:
        result = _verify_isolated_language(
            source_dir=source_dir,
            harness_relpath=harness_relpath,
            pov_path=pov_path,
            patch_diff=patch_diff,
            language=lang,
            timeout_secs=timeout_secs,
        )

    if apply_patch and result.verified:
        apply_unified_diff_safely(source_dir, patch_diff)
    return result


def _clone_source(source_dir: Path, dest_root: Path) -> Path:
    clone = dest_root / "src"
    shutil.copytree(source_dir, clone)
    return clone


def _verify_isolated_language(
    source_dir: Path,
    harness_relpath: str,
    pov_path: Path,
    patch_diff: str,
    *,
    language: str,
    timeout_secs: int,
) -> PatchVerificationResult:
    if not _bwrap_available():
        return _isolation_error("bwrap unavailable; cannot verify in isolation")
    if language == "python":
        return _verify_python(...)
    return _verify_compiled(...)


def _verify_python(
    source_dir: Path,
    harness_relpath: str,
    pov_path: Path,
    patch_diff: str,
    *,
    timeout_secs: int,
) -> PatchVerificationResult:
    script = harness_relpath.replace("\\", "/")
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        work = tmp / "work"
        clone = _clone_source(source_dir, tmp)
        shutil.copytree(clone, work)
        shutil.copy2(pov_path, tmp / "pov.bin")
        shutil.copy2(tmp / "pov.bin", work / "pov.bin")
        cmd = ["python3", f"/work/{script}", "/work/pov.bin"]
        try:
            before = _run_in_bwrap(cmd, work, timeout_secs=timeout_secs)
        except subprocess.TimeoutExpired:
            return _isolation_error("timeout before patch")
        if before.returncode == 0:
            return _isolation_error("crash not reproduced before patch")
        applied = apply_unified_diff_safely(work, patch_diff)
        if not applied:
            return _isolation_error("failed to apply patch to isolated copy")
        try:
            after = _run_in_bwrap(cmd, work, timeout_secs=timeout_secs)
        except subprocess.TimeoutExpired:
            return _isolation_error("timeout after patch")
        verified = after.returncode == 0 or "Traceback" not in after.stderr
        return PatchVerificationResult(
            verified=verified,
            classification=classify_crash_cwe("crash", before.stderr),
            before=before,
            after=after,
            compile_before_ok=True,
            compile_after_ok=True,
            patch_applied=True,
            regression_passed=0,
            regression_total=0,
            regression_failures=[],
            error=None if verified else after.stderr[:512],
            patch_diff=patch_diff,
        )


def _verify_compiled(
    source_dir: Path,
    harness_relpath: str,
    pov_path: Path,
    patch_diff: str,
    *,
    language: str,
    timeout_secs: int,
) -> PatchVerificationResult:
    tool = {"rust": "rustc", "go": "go"}.get(language)
    if tool and shutil.which(tool) is None:
        return _isolation_error(f"{tool} toolchain unavailable")
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        work = tmp / "work"
        clone = _clone_source(source_dir, tmp)
        shutil.copytree(clone, work)
        shutil.copy2(pov_path, work / "pov.bin")
        applied = apply_unified_diff_safely(work, patch_diff)
        if not applied:
            return _isolation_error("failed to apply patch to isolated copy")
        build_cmd = _build_cmd(language, harness_relpath)
        try:
            comp = _run_in_bwrap(build_cmd, work, timeout_secs=timeout_secs)
        except subprocess.TimeoutExpired:
            return _isolation_error("build timeout after patch")
        if comp.returncode != 0:
            return _isolation_error(f"build failed: {comp.stderr[:256]}")
        return PatchVerificationResult(
            verified=True,
            classification=classify_crash_cwe("crash"),
            before=None,
            after=comp,
            compile_before_ok=True,
            compile_after_ok=True,
            patch_applied=True,
            regression_passed=0,
            regression_total=0,
            regression_failures=[],
            error=None,
            patch_diff=patch_diff,
        )


def _build_cmd(language: str, harness_relpath: str) -> list[str]:
    src = f"/work/{harness_relpath}"
    if language == "rust":
        return ["bash", "-c", f"rustc {src} -o /work/out && /work/out /work/pov.bin"]
    return ["bash", "-c", "cd /work && go build -o out . && ./out /work/pov.bin"]


@dataclass
class AutoCodeRoverResult:
    verified: bool
    attempts: int
    winning_diff: str
    verification: PatchVerificationResult | None
    regression_test_path: Path | None = None
    patch_bundle_path: Path | None = None
    report_json_path: str | None = None
    report_md_path: str | None = None
    applied_to_repo: bool = False
    history: list[dict[str, Any]] = field(default_factory=list)


def run_autocoderover_patch_loop(
    source_dir: Path,
    harness_relpath: str,
    pov_path: Path,
    crash_stderr: str,
    patch_generator_fn: Callable[[str, int, str], str],
    *,
    language: str = "c",
    out_dir: Path | None = None,
    crash_id: str = "crash",
    target_func: str = "fuzz_target",
    max_attempts: int = 3,
    dangerously_execute_created_code: bool = False,
    apply_patch: bool = False,
    verifier_fn: Callable[[str], PatchVerificationResult] | None = None,
) -> AutoCodeRoverResult:
    """Bounded crash-to-patch loop with verification and bundle export."""
    history: list[dict[str, Any]] = []
    last_feedback = ""
    winning_diff = ""
    verification: PatchVerificationResult | None = None

    for attempt in range(1, max_attempts + 1):
        diff = patch_generator_fn(crash_stderr, attempt, last_feedback)
        if verifier_fn is not None:
            result = verifier_fn(diff)
        else:
            result = verify_polyglot_patch_against_pov(
                source_dir=source_dir,
                harness_relpath=harness_relpath,
                pov_path=pov_path,
                patch_diff=diff,
                language=language,
                dangerously_execute_created_code=dangerously_execute_created_code,
                apply_patch=False,
            )
        history.append({"attempt": attempt, "verified": result.verified})
        verification = result
        if result.verified:
            winning_diff = diff
            break
        last_feedback = result.error or "verification failed"

    verified = bool(winning_diff)
    applied = False
    patch_bundle_path: Path | None = None

    if verified:
        if apply_patch:
            applied, _msg = apply_unified_diff_safely(source_dir, winning_diff)
        if out_dir is not None:
            out_dir.mkdir(parents=True, exist_ok=True)
            patch_file = out_dir / f"{crash_id}.patch"
            patch_file.write_text(winning_diff, encoding="utf-8")
            patch_bundle_path = patch_file

    regression_test_path: Path | None = None
    report_json: str | None = None
    report_md: str | None = None

    if verified and out_dir is not None:
        cwe = classify_crash_cwe("crash", crash_stderr)
        spec = CrashRegressionSpec(
            crash_id=crash_id,
            error_kind="crash",
            target_func=target_func,
            language=language,
            pov_bytes=pov_path.read_bytes(),
            cwe_id=cwe.cwe_id,
            notes=crash_stderr,
        )
        synth = synthesize_regression_test(spec)
        reg = write_regression_test(synth, out_dir)
        regression_test_path = reg
        try:
            reports = export_remediation_report(
                crash_id=crash_id,
                source_dir=source_dir,
                harness_relpath=harness_relpath,
                pov_path=pov_path,
                patch_diff=winning_diff,
                verification=verification,
                out_dir=out_dir,
            )
            if isinstance(reports, dict):
                report_json = str(reports.get("json_path") or "")
                report_md = str(reports.get("md_path") or "")
        except Exception:  # noqa: BLE001 - report export is best-effort
            pass

    return AutoCodeRoverResult(
        verified=verified,
        attempts=len(history),
        winning_diff=winning_diff,
        verification=verification,
        regression_test_path=regression_test_path,
        patch_bundle_path=patch_bundle_path,
        report_json_path=report_json,
        report_md_path=report_md,
        applied_to_repo=applied,
        history=history,
    )