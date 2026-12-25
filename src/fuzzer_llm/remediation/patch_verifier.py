"""ICSE-SEIP 2026 PoV Patch Verification Engine.

Deterministic CWE classification, sandboxed PoV execution via bwrap,
safe unified-diff application, and remediation report export.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

__all__ = [
    "CweClassification",
    "PoVRunResult",
    "PatchVerificationResult",
    "classify_crash_cwe",
    "apply_unified_diff_safely",
    "run_pov_in_bwrap",
    "verify_c_patch_against_pov",
    "export_remediation_report",
]


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass
class CweClassification:
    """CWE classification for a crash."""

    cwe_id: str
    cwe_name: str
    severity: str  # "critical" | "high" | "medium" | "low"
    cvss_estimate: float
    root_cause_hint: str
    remediation_pattern: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "cwe_id": self.cwe_id,
            "cwe_name": self.cwe_name,
            "severity": self.severity,
            "cvss_estimate": self.cvss_estimate,
            "root_cause_hint": self.root_cause_hint,
            "remediation_pattern": self.remediation_pattern,
        }


@dataclass
class PoVRunResult:
    """Result of a single PoV execution inside bwrap."""

    crashed: bool
    returncode: int
    error_kind: str
    stderr_tail: str
    duration_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "crashed": self.crashed,
            "returncode": self.returncode,
            "error_kind": self.error_kind,
            "stderr_tail": self.stderr_tail,
            "duration_ms": self.duration_ms,
        }


@dataclass
class PatchVerificationResult:
    """Full verification outcome for a patch against a PoV."""

    verified: bool
    classification: CweClassification
    before: PoVRunResult | None
    after: PoVRunResult | None
    compile_before_ok: bool
    compile_after_ok: bool
    patch_applied: bool
    regression_passed: bool
    regression_total: int
    regression_failures: int
    error: str | None = None
    patch_diff: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "verified": self.verified,
            "classification": self.classification.to_dict(),
            "before": self.before.to_dict() if self.before else None,
            "after": self.after.to_dict() if self.after else None,
            "compile_before_ok": self.compile_before_ok,
            "compile_after_ok": self.compile_after_ok,
            "patch_applied": self.patch_applied,
            "regression_passed": self.regression_passed,
            "regression_total": self.regression_total,
            "regression_failures": self.regression_failures,
            "error": self.error,
            "patch_diff": self.patch_diff,
        }

    def to_markdown(self) -> str:
        """Render a crisp, scannable Markdown remediation report."""
        lines: list[str] = []
        lines.append("# PoV Patch Verification Report")
        lines.append("")
        lines.append("## CWE / CVSS Badge")
        lines.append("")
        lines.append(
            f"**{self.classification.cwe_id}** — {self.classification.cwe_name}  "
            f"`{self.classification.severity}`  CVSS {self.classification.cvss_estimate}"
        )
        lines.append("")
        lines.append("## Root Cause")
        lines.append("")
        lines.append(self.classification.root_cause_hint)
        lines.append("")
        lines.append("## Remediation Pattern")
        lines.append("")
        lines.append(self.classification.remediation_pattern)
        lines.append("")
        lines.append("## Before PoV Evidence")
        lines.append("")
        if self.before:
            lines.append(
                f"- Crashed: `{self.before.crashed}`  "
                f"Return code: `{self.before.returncode}`  "
                f"Error kind: `{self.before.error_kind}`  "
                f"Duration: `{self.before.duration_ms:.1f} ms`"
            )
            lines.append("")
            lines.append("```")
            lines.append(self.before.stderr_tail.rstrip("\n"))
            lines.append("```")
        else:
            lines.append("_No before run recorded._")
        lines.append("")
        lines.append("## After PoV Evidence")
        lines.append("")
        if self.after:
            lines.append(
                f"- Crashed: `{self.after.crashed}`  "
                f"Return code: `{self.after.returncode}`  "
                f"Error kind: `{self.after.error_kind}`  "
                f"Duration: `{self.after.duration_ms:.1f} ms`"
            )
            lines.append("")
            lines.append("```")
            lines.append(self.after.stderr_tail.rstrip("\n"))
            lines.append("```")
        else:
            lines.append("_No after run recorded._")
        lines.append("")
        lines.append("## Regression Summary")
        lines.append("")
        lines.append(
            f"- Total regression inputs: `{self.regression_total}`  "
            f"Failures: `{self.regression_failures}`  "
            f"Passed: `{self.regression_passed}`"
        )
        lines.append("")
        lines.append("## Verification Verdict")
        lines.append("")
        lines.append(f"**Verified:** `{self.verified}`")
        lines.append("")
        lines.append("## Unified Diff")
        lines.append("")
        lines.append("```diff")
        lines.append(self.patch_diff.rstrip("\n"))
        lines.append("```")
        lines.append("")
        return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# CWE classification
# ---------------------------------------------------------------------------


def classify_crash_cwe(error_kind: str, stack_trace: str = "") -> CweClassification:
    """Deterministic, high-precision CWE mapping for sanitizer/runtime errors."""
    combined = f"{error_kind}\n{stack_trace}".lower()

    # Buffer overflow family
    if "heap-buffer-overflow" in combined or "stack-buffer-overflow" in combined or "global-buffer-overflow" in combined:
        if "read of size" in combined:
            return CweClassification(
                cwe_id="CWE-125",
                cwe_name="Out-of-bounds Read",
                severity="high",
                cvss_estimate=8.1,
                root_cause_hint="Out-of-bounds read past allocated buffer boundary.",
                remediation_pattern="Add bounds checks before every indexed access; use safe string/array APIs.",
            )
        return CweClassification(
            cwe_id="CWE-787",
            cwe_name="Out-of-bounds Write",
            severity="critical",
            cvss_estimate=9.8,
            root_cause_hint="Out-of-bounds write past allocated buffer boundary.",
            remediation_pattern="Validate indices and lengths before writes; use length-bounded copy functions.",
        )

    # Use-after-free family
    if "heap-use-after-free" in combined or "stack-use-after-return" in combined or "stack-use-after-scope" in combined:
        return CweClassification(
            cwe_id="CWE-416",
            cwe_name="Use After Free",
            severity="critical",
            cvss_estimate=9.8,
            root_cause_hint="Dereference of memory after it has been freed or its scope has ended.",
            remediation_pattern="Nullify pointers after free; use smart pointers; audit lifetime of all heap objects.",
        )

    # Double free
    if "double-free" in combined or "attempting double-free" in combined:
        return CweClassification(
            cwe_id="CWE-415",
            cwe_name="Double Free",
            severity="critical",
            cvss_estimate=9.1,
            root_cause_hint="Same heap block freed twice, corrupting allocator metadata.",
            remediation_pattern="Set pointer to NULL immediately after free; centralize ownership in RAII/smart pointers.",
        )

    # NULL dereference
    if "segv" in combined or "null-dereference" in combined or "address 0x0000" in combined:
        return CweClassification(
            cwe_id="CWE-476",
            cwe_name="NULL Pointer Dereference",
            severity="high",
            cvss_estimate=7.5,
            root_cause_hint="Dereference of a NULL pointer, typically from an unchecked allocation or lookup failure.",
            remediation_pattern="Check every pointer for NULL before use; use optional/nullable types where appropriate.",
        )

    # Integer overflow
    if "signed-integer-overflow" in combined or "integer-overflow" in combined or "shift-exponent" in combined:
        return CweClassification(
            cwe_id="CWE-190",
            cwe_name="Integer Overflow or Wraparound",
            severity="high",
            cvss_estimate=7.8,
            root_cause_hint="Arithmetic operation overflows the integer type, wrapping to an unexpected value.",
            remediation_pattern="Use checked arithmetic or wider types; validate inputs before multiplication/shift.",
        )

    # Division by zero
    if "division by zero" in combined or "zerodivisionerror" in combined:
        return CweClassification(
            cwe_id="CWE-369",
            cwe_name="Divide By Zero",
            severity="medium",
            cvss_estimate=5.5,
            root_cause_hint="Division or modulo by a zero-valued divisor.",
            remediation_pattern="Guard every division with a zero-check; use safe division helpers.",
        )

    # Uncontrolled recursion
    if "stack-overflow" in combined or "recursionerror" in combined:
        return CweClassification(
            cwe_id="CWE-674",
            cwe_name="Uncontrolled Recursion",
            severity="medium",
            cvss_estimate=5.9,
            root_cause_hint="Unbounded recursion depth exhausting the call stack.",
            remediation_pattern="Add depth limits or convert recursion to iteration; validate input size before recursing.",
        )

    # Allocation without limits
    if "out-of-memory" in combined or "allocation-size-too-big" in combined:
        return CweClassification(
            cwe_id="CWE-770",
            cwe_name="Allocation of Resources Without Limits",
            severity="medium",
            cvss_estimate=5.3,
            root_cause_hint="Unbounded allocation size derived from untrusted input.",
            remediation_pattern="Cap allocation sizes; validate length fields before malloc/new.",
        )

    # Injection
    if "sqlinjection" in combined or "commandinjection" in combined or "os command" in combined:
        if "sql" in combined:
            return CweClassification(
                cwe_id="CWE-89",
                cwe_name="SQL Injection",
                severity="critical",
                cvss_estimate=9.8,
                root_cause_hint="Unsanitized input concatenated into a SQL query.",
                remediation_pattern="Use parameterized queries / prepared statements; never interpolate user input.",
            )
        return CweClassification(
            cwe_id="CWE-78",
            cwe_name="OS Command Injection",
            severity="critical",
            cvss_estimate=9.8,
            root_cause_hint="Unsanitized input passed to a shell or command interpreter.",
            remediation_pattern="Use argument-vector APIs (execvp); whitelist allowed commands; escape or reject metacharacters.",
        )

    # Index out of bounds
    if "indexerror" in combined or "index out of bounds" in combined or "slice bounds out of range" in combined:
        return CweClassification(
            cwe_id="CWE-125",
            cwe_name="Out-of-bounds Read",
            severity="high",
            cvss_estimate=7.5,
            root_cause_hint="Index or slice access beyond the valid range of a sequence.",
            remediation_pattern="Validate indices against container length before access; use safe indexing helpers.",
        )

    # Fallback
    return CweClassification(
        cwe_id="CWE-703",
        cwe_name="Improper Check or Handling of Exceptional Conditions",
        severity="medium",
        cvss_estimate=5.0,
        root_cause_hint="Unhandled exceptional condition leading to undefined behaviour.",
        remediation_pattern="Add explicit error handling for all exceptional paths; fail closed on unexpected states.",
    )


# ---------------------------------------------------------------------------
# Safe unified-diff application
# ---------------------------------------------------------------------------


def _validate_patch_paths(patch_diff: str) -> str | None:
    """Return an error string if the patch contains unsafe paths, else None."""
    for line in patch_diff.splitlines():
        if line.startswith("---") or line.startswith("+++"):
            # Extract the path portion after the marker
            parts = line.split(None, 1)
            if len(parts) < 2:
                continue
            path_part = parts[1].strip()
            # Strip leading "a/" or "b/" prefixes
            if path_part.startswith("a/") or path_part.startswith("b/"):
                path_part = path_part[2:]
            # Strip trailing tab + timestamp (e.g. "foo.c\t2024-01-01 00:00:00")
            if "\t" in path_part:
                path_part = path_part.split("\t", 1)[0].strip()
            # Reject null bytes
            if "\x00" in path_part:
                return f"Null byte detected in patch path: {path_part!r}"
            # Reject absolute paths
            if path_part.startswith("/"):
                return f"Absolute path in patch header: {path_part!r}"
            # Reject path traversal
            if ".." in path_part.split("/"):
                return f"Path traversal detected in patch header: {path_part!r}"
        elif line.startswith("new file mode 120000"):
            return "Symlink creation (new file mode 120000) is not allowed"
        elif line.startswith("rename to ") or line.startswith("rename from "):
            target = line.split(None, 1)[1].strip() if len(line.split(None, 1)) > 1 else ""
            if target.startswith("/") or ".." in target.split("/"):
                return f"Unsafe rename target in patch header: {target!r}"
    return None


def _apply_diff_pure_python(work_dir: Path, patch_diff: str) -> tuple[bool, str]:
    """Pure-Python unified diff applier for single/multi-hunk diffs."""
    lines = patch_diff.splitlines(keepends=True)
    i = 0
    current_file: str | None = None
    while i < len(lines):
        line = lines[i]
        if line.startswith("---"):
            i += 1
            continue
        if line.startswith("+++"):
            parts = line.split(None, 1)
            if len(parts) >= 2:
                current_file = parts[1].strip()
                if current_file.startswith("a/") or current_file.startswith("b/"):
                    current_file = current_file[2:]
            i += 1
            continue
        if line.startswith("@@"):
            m = re.match(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", line)
            if not m:
                return False, f"Malformed hunk header: {line!r}"
            old_start = int(m.group(1))

            # Collect hunk body
            hunk_lines: list[str] = []
            i += 1
            while i < len(lines):
                h = lines[i]
                if h.startswith("---") or h.startswith("+++") or h.startswith("@@"):
                    break
                hunk_lines.append(h)
                i += 1

            if current_file is None:
                return False, "Hunk found before any file header"

            file_path = work_dir / current_file
            if not file_path.exists():
                return False, f"File not found: {current_file}"

            with open(file_path, encoding="utf-8") as f:
                file_lines = f.readlines()

            # Build the old content from hunk lines starting with ' ' or '-'
            old_lines: list[str] = []
            new_lines: list[str] = []
            for hl in hunk_lines:
                if hl.startswith(" "):
                    old_lines.append(hl[1:])
                    new_lines.append(hl[1:])
                elif hl.startswith("-"):
                    old_lines.append(hl[1:])
                elif hl.startswith("+"):
                    new_lines.append(hl[1:])
                elif hl.startswith("\\"):
                    # "\ No newline at end of file"
                    pass

            # Find old_start (1-indexed) in file_lines
            idx = old_start - 1
            if idx < 0 or idx + len(old_lines) > len(file_lines):
                return False, f"Hunk at line {old_start} out of range for {current_file}"

            # Verify old content matches
            for j, ol in enumerate(old_lines):
                if idx + j >= len(file_lines):
                    return False, f"Hunk content mismatch at line {old_start + j} in {current_file}"
                if file_lines[idx + j] != ol:
                    return False, f"Hunk content mismatch at line {old_start + j} in {current_file}"

            # Replace
            file_lines[idx : idx + len(old_lines)] = new_lines

            with open(file_path, "w", encoding="utf-8") as f:
                f.writelines(file_lines)
            continue
        i += 1

    return True, ""


def apply_unified_diff_safely(work_dir: Path, patch_diff: str) -> tuple[bool, str]:
    """Apply a unified diff to work_dir with security checks.

    Returns (success, error_message).
    """
    err = _validate_patch_paths(patch_diff)
    if err:
        return False, err

    # Try patch -p1
    if shutil.which("patch"):
        try:
            proc = subprocess.run(
                ["patch", "-p1", "--batch", "--forward"],
                input=patch_diff,
                capture_output=True,
                text=True,
                cwd=work_dir,
                timeout=30,
            )
            if proc.returncode == 0:
                return True, ""
            return False, f"patch failed: {proc.stderr.strip()}"
        except (subprocess.TimeoutExpired, OSError) as exc:
            return False, f"patch execution error: {exc}"

    # Try git apply
    if shutil.which("git"):
        try:
            proc = subprocess.run(
                ["git", "apply"],
                input=patch_diff,
                capture_output=True,
                text=True,
                cwd=work_dir,
                timeout=30,
            )
            if proc.returncode == 0:
                return True, ""
            return False, f"git apply failed: {proc.stderr.strip()}"
        except (subprocess.TimeoutExpired, OSError) as exc:
            return False, f"git apply execution error: {exc}"

    # Pure-Python fallback
    return _apply_diff_pure_python(work_dir, patch_diff)


# ---------------------------------------------------------------------------
# Sandboxed PoV execution
# ---------------------------------------------------------------------------


def run_pov_in_bwrap(
    binary_path: Path,
    pov_path: Path,
    source_root: Path,
    *,
    dangerously_execute_created_code: bool,
    timeout_secs: int = 10,
) -> PoVRunResult:
    """Run a PoV binary inside a zero-network bwrap sandbox."""
    if not dangerously_execute_created_code:
        raise PermissionError("PoV execution requires --dangerously-execute-created-code")

    if not shutil.which("bwrap"):
        raise RuntimeError("bwrap is required for sandboxed PoV verification")

    cmd = [
        "bwrap",
        "--unshare-all",
        "--unshare-net",
        "--die-with-parent",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--setenv",
        "PATH",
        "/usr/bin:/bin",
        "--setenv",
        "ASAN_OPTIONS",
        "detect_leaks=0:abort_on_error=1:symbolize=1",
        "--setenv",
        "LSAN_OPTIONS",
        "detect_leaks=0",
        "--ro-bind",
        "/usr",
        "/usr",
        "--ro-bind",
        "/lib",
        "/lib",
    ]
    if Path("/lib64").exists():
        cmd += ["--ro-bind", "/lib64", "/lib64"]
    if Path("/bin").exists():
        cmd += ["--ro-bind", "/bin", "/bin"]
    if Path("/etc/alternatives").exists():
        cmd += ["--ro-bind", "/etc/alternatives", "/etc/alternatives"]
    cmd += [
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--ro-bind",
        str(binary_path.resolve()),
        "/work/target_bin",
        "--ro-bind",
        str(pov_path.resolve()),
        "/work/pov_input",
        "--chdir",
        "/tmp",
        "/work/target_bin",
        "/work/pov_input",
    ]

    start = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_secs,
        )
    except subprocess.TimeoutExpired:
        duration_ms = (time.monotonic() - start) * 1000.0
        return PoVRunResult(
            crashed=True,
            returncode=-1,
            error_kind="timeout",
            stderr_tail="PoV execution timed out",
            duration_ms=duration_ms,
        )
    duration_ms = (time.monotonic() - start) * 1000.0

    stderr = proc.stderr or ""
    crashed = proc.returncode != 0

    # Extract error_kind from stderr
    error_kind = f"exit-{proc.returncode}"
    if "AddressSanitizer:" in stderr:
        # Parse specific ASan error token from SUMMARY/ERROR lines
        asan_token = None
        for line in stderr.splitlines():
            if "SUMMARY: AddressSanitizer:" in line or "ERROR: AddressSanitizer:" in line:
                # e.g. "SUMMARY: AddressSanitizer: stack-buffer-overflow in ..."
                after_colon = line.split("AddressSanitizer:", 1)[1].strip()
                # The token is the first word after the colon
                token = after_colon.split()[0] if after_colon.split() else ""
                if token:
                    asan_token = token
                    break
        error_kind = asan_token if asan_token else "asan"
    elif "UndefinedBehaviorSanitizer:" in stderr:
        # Parse specific UBSan error token from "runtime error:" lines
        ubsan_token = None
        for line in stderr.splitlines():
            if "runtime error:" in line:
                # e.g. "runtime error: signed integer overflow: ..."
                after_colon = line.split("runtime error:", 1)[1].strip()
                # The token is the first few words describing the error type
                # e.g. "signed integer overflow" -> "signed-integer-overflow"
                # or "shift exponent" -> "shift-exponent"
                # or "division by zero" -> "division-by-zero"
                # Take the first few words to form the token
                words = after_colon.split()
                if words:
                    # Common UBSan error patterns
                    if words[0] == "signed" and len(words) > 1 and words[1] == "integer":
                        ubsan_token = "signed-integer-overflow"
                    elif words[0] == "unsigned" and len(words) > 1 and words[1] == "integer":
                        ubsan_token = "unsigned-integer-overflow"
                    elif words[0] == "shift" and len(words) > 1 and words[1] == "exponent":
                        ubsan_token = "shift-exponent"
                    elif words[0] == "division" and len(words) > 1 and words[1] == "by":
                        ubsan_token = "division-by-zero"
                    elif words[0] == "member" and len(words) > 1 and words[1] == "access":
                        ubsan_token = "member-access"
                    else:
                        # Fallback: join first 3 words with hyphens
                        ubsan_token = "-".join(words[:3])
                break
        error_kind = ubsan_token if ubsan_token else "ubsan"
    elif "SEGV" in stderr:
        error_kind = "segv"
    elif "panic:" in stderr:
        error_kind = "panic"
    elif "Traceback" in stderr:
        error_kind = "traceback"

    return PoVRunResult(
        crashed=crashed,
        returncode=proc.returncode,
        error_kind=error_kind,
        stderr_tail=stderr[-2000:],
        duration_ms=duration_ms,
    )


# ---------------------------------------------------------------------------
# Full verification pipeline
# ---------------------------------------------------------------------------


def verify_c_patch_against_pov(
    source_dir: Path,
    harness_relpath: str,
    pov_path: Path,
    patch_diff: str,
    *,
    dangerously_execute_created_code: bool,
    regression_inputs: list[Path] | None = None,
    extra_c_files: list[str] | None = None,
    compiler: str = "clang",
    timeout_secs: int = 15,
) -> PatchVerificationResult:
    """Verify a C patch against a PoV with full before/after/regression checks."""
    if not dangerously_execute_created_code:
        raise PermissionError("PoV execution requires --dangerously-execute-created-code")

    with tempfile.TemporaryDirectory(prefix="pov_verify_") as tmp_str:
        tmp_dir = Path(tmp_str)

        # Copy source_dir into temp dir
        work_dir = tmp_dir / "work"
        shutil.copytree(source_dir, work_dir, symlinks=True)

        harness_path = work_dir / harness_relpath
        if not harness_path.exists():
            return PatchVerificationResult(
                verified=False,
                classification=classify_crash_cwe("unknown"),
                before=None,
                after=None,
                compile_before_ok=False,
                compile_after_ok=False,
                patch_applied=False,
                regression_passed=False,
                regression_total=0,
                regression_failures=0,
                error=f"Harness not found: {harness_relpath}",
                patch_diff=patch_diff,
            )

        # Reject harness paths that escape the work directory or are symlinks
        if not harness_path.resolve().is_relative_to(work_dir.resolve()):
            return PatchVerificationResult(
                verified=False,
                classification=classify_crash_cwe("unknown"),
                before=None,
                after=None,
                compile_before_ok=False,
                compile_after_ok=False,
                patch_applied=False,
                regression_passed=False,
                regression_total=0,
                regression_failures=0,
                error=f"Harness path escapes work directory: {harness_relpath}",
                patch_diff=patch_diff,
            )
        if harness_path.is_symlink():
            return PatchVerificationResult(
                verified=False,
                classification=classify_crash_cwe("unknown"),
                before=None,
                after=None,
                compile_before_ok=False,
                compile_after_ok=False,
                patch_applied=False,
                regression_passed=False,
                regression_total=0,
                regression_failures=0,
                error=f"Harness path is a symlink: {harness_relpath}",
                patch_diff=patch_diff,
            )

        # Compile BEFORE binary
        c_files = [str(harness_path)]
        if extra_c_files:
            for cf in extra_c_files:
                extra_c_path = work_dir / cf
                if not extra_c_path.resolve().is_relative_to(work_dir.resolve()):
                    return PatchVerificationResult(
                        verified=False,
                        classification=classify_crash_cwe("unknown"),
                        before=None,
                        after=None,
                        compile_before_ok=False,
                        compile_after_ok=False,
                        patch_applied=False,
                        regression_passed=False,
                        regression_total=0,
                        regression_failures=0,
                        error=f"Extra C file escapes work directory: {cf}",
                        patch_diff=patch_diff,
                    )
                if extra_c_path.is_symlink():
                    return PatchVerificationResult(
                        verified=False,
                        classification=classify_crash_cwe("unknown"),
                        before=None,
                        after=None,
                        compile_before_ok=False,
                        compile_after_ok=False,
                        patch_applied=False,
                        regression_passed=False,
                        regression_total=0,
                        regression_failures=0,
                        error=f"Extra C file is a symlink: {cf}",
                        patch_diff=patch_diff,
                    )
                c_files.append(str(extra_c_path))

        before_bin = work_dir / "target_before"
        compile_before_ok = False
        try:
            proc = subprocess.run(
                [compiler, "-fsanitize=fuzzer,address", "-g", "-O1", "-o", str(before_bin)] + c_files,
                capture_output=True,
                text=True,
                cwd=work_dir,
                timeout=timeout_secs,
            )
            compile_before_ok = proc.returncode == 0
        except (subprocess.TimeoutExpired, OSError):
            compile_before_ok = False

        if not compile_before_ok:
            return PatchVerificationResult(
                verified=False,
                classification=classify_crash_cwe("unknown"),
                before=None,
                after=None,
                compile_before_ok=False,
                compile_after_ok=False,
                patch_applied=False,
                regression_passed=False,
                regression_total=0,
                regression_failures=0,
                error="Before compilation failed",
                patch_diff=patch_diff,
            )

        # Run BEFORE PoV
        before = run_pov_in_bwrap(
            before_bin,
            pov_path,
            work_dir,
            dangerously_execute_created_code=dangerously_execute_created_code,
            timeout_secs=timeout_secs,
        )
        classification = classify_crash_cwe(before.error_kind, before.stderr_tail)

        # Apply patch to a fresh copy
        patched_dir = tmp_dir / "patched"
        shutil.copytree(source_dir, patched_dir, symlinks=True)
        patch_applied, patch_err = apply_unified_diff_safely(patched_dir, patch_diff)
        if not patch_applied:
            return PatchVerificationResult(
                verified=False,
                classification=classification,
                before=before,
                after=None,
                compile_before_ok=True,
                compile_after_ok=False,
                patch_applied=False,
                regression_passed=False,
                regression_total=0,
                regression_failures=0,
                error=f"Patch application failed: {patch_err}",
                patch_diff=patch_diff,
            )

        # Compile AFTER binary
        after_c_files = [str(patched_dir / harness_relpath)]
        if extra_c_files:
            for cf in extra_c_files:
                after_c_files.append(str(patched_dir / cf))

        after_bin = patched_dir / "target_after"
        compile_after_ok = False
        try:
            proc = subprocess.run(
                [compiler, "-fsanitize=fuzzer,address", "-g", "-O1", "-o", str(after_bin)] + after_c_files,
                capture_output=True,
                text=True,
                cwd=patched_dir,
                timeout=timeout_secs,
            )
            compile_after_ok = proc.returncode == 0
        except (subprocess.TimeoutExpired, OSError):
            compile_after_ok = False

        if not compile_after_ok:
            return PatchVerificationResult(
                verified=False,
                classification=classification,
                before=before,
                after=None,
                compile_before_ok=True,
                compile_after_ok=False,
                patch_applied=True,
                regression_passed=False,
                regression_total=0,
                regression_failures=0,
                error="After compilation failed",
                patch_diff=patch_diff,
            )

        # Run AFTER PoV
        after = run_pov_in_bwrap(
            after_bin,
            pov_path,
            patched_dir,
            dangerously_execute_created_code=dangerously_execute_created_code,
            timeout_secs=timeout_secs,
        )

        # Run regression inputs
        regression_total = 0
        regression_failures = 0
        if regression_inputs:
            for reg_input in regression_inputs:
                regression_total += 1
                reg_result = run_pov_in_bwrap(
                    after_bin,
                    reg_input,
                    patched_dir,
                    dangerously_execute_created_code=dangerously_execute_created_code,
                    timeout_secs=timeout_secs,
                )
                if reg_result.crashed:
                    regression_failures += 1

        regression_passed = regression_failures == 0
        verified = bool(
            compile_before_ok
            and before.crashed
            and patch_applied
            and compile_after_ok
            and (not after.crashed)
            and regression_passed
        )

        return PatchVerificationResult(
            verified=verified,
            classification=classification,
            before=before,
            after=after,
            compile_before_ok=compile_before_ok,
            compile_after_ok=compile_after_ok,
            patch_applied=patch_applied,
            regression_passed=regression_passed,
            regression_total=regression_total,
            regression_failures=regression_failures,
            patch_diff=patch_diff,
        )


# ---------------------------------------------------------------------------
# Report export
# ---------------------------------------------------------------------------


def export_remediation_report(
    result: PatchVerificationResult,
    out_dir: Path,
    crash_id: str = "crash",
) -> tuple[Path, Path]:
    """Write JSON and Markdown remediation reports into out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)

    json_path = out_dir / f"{crash_id}_remediation.json"
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(result.to_dict(), f, indent=2, ensure_ascii=False)

    md_path = out_dir / f"{crash_id}_remediation.md"
    with open(md_path, "w", encoding="utf-8") as f:
        f.write(result.to_markdown())

    return json_path, md_path
