"""OSS-Fuzz-Gen FalseCrashReducer-inspired crash classifier, deduper & bwrap minimizer."""

from __future__ import annotations

import contextlib
import hashlib
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from fuzzer_llm.verification.sandbox import SandboxPolicy, build_bwrap_cmd, build_scrubbed_env
from fuzzer_llm.verification.smoke_runner import SmokeResult

ConfidenceLevel = Literal["high", "medium", "low"]

_TARGET_DIR = "/src/"
_HARNESS_DIR = "/work/"
_PY_FRAME_RE = re.compile(r'File "([^"]+)", line (\d+)')
_C_FRAME_RE = re.compile(r"#\d+\s+0x[0-9a-fA-F]+\s+in\s+.+?\s+(\S+:\d+(?::\d+)?)")
_SANITIZER_KINDS = frozenset({"AddressSanitizer", "LeakSanitizer", "UBSan", "deadly_signal"})
_HIGH_PY_EXCEPTIONS = frozenset(
    {"IndexError", "KeyError", "ZeroDivisionError", "RecursionError", "OverflowError"}
)
_CONF_RANK: dict[str, int] = {"low": 0, "medium": 1, "high": 2}

# Multi-language crash / false-positive classification rules (M181, M187, M189, M190)
_RUST_PANIC_RE = re.compile(r"panicked at")
_RUST_UNWRAP_EXPECT_RE = re.compile(r"called Result::unwrap\(\)|\.expect\(")
_RUST_PANIC_FRAME_RE = re.compile(r"at\s+(/src/[^:\s]+:\d+:\d+)")
_GO_PANIC_RE = re.compile(r"panic:")
_GO_INDEX_OUT_OF_RANGE_RE = re.compile(r"index out of range")
_GO_NIL_POINTER_RE = re.compile(r"nil pointer dereference")
_GO_SLICE_BOUNDS_RE = re.compile(r"slice bounds out of range")
_GO_FRAME_RE = re.compile(r"(/src/[^:\s]+\.go:\d+)")
_JS_PROTOTYPE_POLLUTION_RE = re.compile(r"prototype pollution")
_JS_MAX_CALL_STACK_RE = re.compile(r"Maximum call stack size exceeded")
_JS_FRAME_RE = re.compile(r"(/src/[^:\s]+\.(?:js|ts):\d+(?::\d+)?)")
_JVM_EXPECTED_EXCEPTION_RE = re.compile(
    r"(IllegalArgumentException|NumberFormatException)"
)
_JVM_HIGH_EXCEPTION_RE = re.compile(
    r"(NullPointerException|IndexOutOfBoundsException|ArrayIndexOutOfBoundsException|StackOverflowError)"
)
_SWIFT_FORCE_UNWRAP_RE = re.compile(r"force_unwrap")
_SWIFT_FATAL_ERROR_RE = re.compile(r"fatal_error")
_SWIFT_BOUNDS_TRAP_RE = re.compile(r"bounds_trap")
_SWIFT_INTEGER_OVERFLOW_RE = re.compile(r"integer_overflow")
_SWIFT_FRAME_RE = re.compile(r"(/src/[^:\s]+\.(?:swift|m):\d+(?::\d+)?)")
_SANDBOX_PATH_FRAME_RE = re.compile(r"(?:at\s+)?(/(?:src|work)/[^\s:()]+:\d+(?::\d+)?)")

_SWIFT_HARNESS_FRAME_NAME_RE = re.compile(r"(/work/[^:\s]+\.(?:swift|m))")


@dataclass(frozen=True)
class CrashValidation:
    bundle_dir: str
    signature_hash: str
    error_kind: str
    top_frame_location: str
    origin: Literal["target", "harness", "unknown"]
    confidence: ConfidenceLevel
    is_likely_false_positive: bool
    reasons: list[str] = field(default_factory=list)
    minimized_artifact: str = ""
    minimized_size_bytes: int = 0


def parse_top_frame(stdout_tail: str, stderr_tail: str) -> tuple[str, str]:
    """Return (top_frame_location, origin) preferring /src/ frames over /work/ harness frames."""
    combined = f"{stdout_tail}\n{stderr_tail}"
    frames: list[tuple[str, str]] = []
    for line in combined.splitlines():
        py_m = _PY_FRAME_RE.search(line)
        if py_m:
            loc = f"{py_m.group(1)}:{py_m.group(2)}"
            frames.append((loc, _classify_frame_origin(loc)))
            continue
        c_m = _C_FRAME_RE.search(line)
        if c_m:
            loc = c_m.group(1)
            frames.append((loc, _classify_frame_origin(loc)))
            continue
        rust_m = _RUST_PANIC_FRAME_RE.search(line)
        if rust_m:
            loc = rust_m.group(1)
            frames.append((loc, _classify_frame_origin(loc)))
            continue
        go_m = _GO_FRAME_RE.search(line)
        if go_m:
            loc = go_m.group(1)
            frames.append((loc, _classify_frame_origin(loc)))
            continue
        js_m = _JS_FRAME_RE.search(line)
        if js_m:
            loc = js_m.group(1)
            frames.append((loc, _classify_frame_origin(loc)))
            continue
        swift_m = _SWIFT_FRAME_RE.search(line)
        if swift_m:
            loc = swift_m.group(1)
            frames.append((loc, _classify_frame_origin(loc)))
            continue
        sandbox_m = _SANDBOX_PATH_FRAME_RE.search(line)
        if sandbox_m:
            loc = sandbox_m.group(1)
            frames.append((loc, _classify_frame_origin(loc)))
            continue
    for loc, origin in frames:
        if origin == "target":
            return loc, origin
    for loc, origin in frames:
        if origin == "harness":
            return loc, origin
    if frames:
        return frames[0]
    return "", "unknown"


def _classify_frame_origin(location: str) -> str:
    if location.startswith(_TARGET_DIR):
        return "target"
    if location.startswith(_HARNESS_DIR):
        return "harness"
    return "unknown"


def compute_crash_signature(error_kind: str, top_frame: str) -> str:
    """Return stable 12-char SHA-256 hex signature for crash deduplication."""
    payload = f"{error_kind}\n{top_frame}".encode("utf-8", errors="replace")
    return hashlib.sha256(payload).hexdigest()[:12]


def _extract_error_kind(result: SmokeResult) -> str:
    kind = (result.error_kind or "").strip()
    if kind:
        return kind
    for tail in (result.stdout_tail, result.stderr_tail):
        for line in tail.splitlines():
            s = line.strip()
            if "ERROR: AddressSanitizer:" in s:
                return "AddressSanitizer"
            if "ERROR: LeakSanitizer:" in s:
                return "LeakSanitizer"
            if "UndefinedBehaviorSanitizer:" in s or s.startswith("runtime error:"):
                return "UBSan"
            if "ERROR: libFuzzer: deadly signal" in s:
                return "deadly_signal"
            m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*Error)\b", s)
            if m:
                return m.group(1)
    return ""


def _classify_rust_panic(
    combined_tail: str,
    top_frame_location: str,
    origin: str,
) -> tuple[ConfidenceLevel, bool, str] | None:
    if not _RUST_PANIC_RE.search(combined_tail):
        return None
    if origin == "harness" and _RUST_UNWRAP_EXPECT_RE.search(combined_tail):
        return "low", True, "harness unwrap/expect panic"
    if origin == "target":
        return "high", False, "rust panic in target code"
    if origin == "unknown":
        return "medium", False, "rust panic in unknown origin"
    return "high", False, "rust panic in target code"


def _classify_go_panic(
    combined_tail: str,
    top_frame_location: str,
    origin: str,
) -> tuple[ConfidenceLevel, bool, str] | None:
    if not _GO_PANIC_RE.search(combined_tail):
        return None
    if not (
        _GO_INDEX_OUT_OF_RANGE_RE.search(combined_tail)
        or _GO_NIL_POINTER_RE.search(combined_tail)
        or _GO_SLICE_BOUNDS_RE.search(combined_tail)
    ):
        return None
    if origin == "harness":
        return "low", True, "harness panic (likely oracle bug)"
    if origin == "unknown":
        return "medium", False, "go panic in unknown origin"
    return "high", False, "go panic in target code"


def _classify_js_panic(
    combined_tail: str,
    top_frame_location: str,
    origin: str,
) -> tuple[ConfidenceLevel, bool, str] | None:
    if not (_JS_PROTOTYPE_POLLUTION_RE.search(combined_tail) or _JS_MAX_CALL_STACK_RE.search(combined_tail)):
        return None
    if origin == "harness":
        return "low", True, "harness JS/TS panic (likely oracle bug)"
    if origin == "unknown":
        return "medium", False, "js/ts panic in unknown origin"
    return "high", False, "js/ts panic in target code"


def _classify_swift_panic(
    combined_tail: str,
    top_frame_location: str,
    origin: str,
) -> tuple[ConfidenceLevel, bool, str] | None:
    harness_frame = bool(_SWIFT_HARNESS_FRAME_NAME_RE.search(top_frame_location))
    if _SWIFT_FORCE_UNWRAP_RE.search(combined_tail) and harness_frame:
        return "low", True, "harness force_unwrap panic"
    if _SWIFT_FATAL_ERROR_RE.search(combined_tail) and harness_frame:
        return "low", True, "harness fatal_error panic"
    if (
        _SWIFT_BOUNDS_TRAP_RE.search(combined_tail)
        or _SWIFT_INTEGER_OVERFLOW_RE.search(combined_tail)
        or (_SWIFT_FATAL_ERROR_RE.search(combined_tail) and origin == "target")
    ):
        return "high", False, "swift bounds/integer trap in target code"
    return None


def _classify_multilang_panic(
    combined_tail: str,
    top_frame_location: str,
    origin: str,
) -> tuple[ConfidenceLevel, bool, str] | None:
    """Try Rust/Go/JS/Swift panic classifiers, returning the first match."""
    for clf in (_classify_rust_panic, _classify_go_panic, _classify_js_panic, _classify_swift_panic):
        if (hit := clf(combined_tail, top_frame_location, origin)) is not None:
            return hit
    return None


def validate_crash_result(
    result: SmokeResult,
    *,
    has_public_callers: bool = False,
) -> CrashValidation:
    """Score real-bug confidence and flag harness/false-positive crashes."""
    top_frame, origin = parse_top_frame(result.stdout_tail, result.stderr_tail)
    error_kind = _extract_error_kind(result)
    top_frame_location = top_frame or "unknown"
    reasons: list[str] = []

    combined_tail = f"{result.stdout_tail}\n{result.stderr_tail}"
    harness_c_assert = (
        "__assert_fail" in combined_tail
        or ("Assertion `" in combined_tail and "failed." in combined_tail)
    ) and origin == "harness"

    if harness_c_assert:
        confidence: ConfidenceLevel = "low"
        is_likely_fp = True
        reasons.append("harness C assertion failed (likely oracle bug)")
    elif error_kind in _SANITIZER_KINDS:
        if origin == "target":
            confidence = "high"
            is_likely_fp = False
            reasons.append(f"{error_kind} in target code ({top_frame_location})")
        else:
            confidence = "medium"
            is_likely_fp = False
            reasons.append(f"{error_kind} outside /src/ ({origin})")
    elif (lang_hit := _classify_multilang_panic(combined_tail, top_frame_location, origin)) is not None:
        confidence = lang_hit[0]
        is_likely_fp = lang_hit[1]
        reasons.append(lang_hit[2])
    elif error_kind in _HIGH_PY_EXCEPTIONS:
        if origin == "target":
            if not has_public_callers and result.execs <= 2:
                confidence = "medium"
                is_likely_fp = False
                reasons.append(f"{error_kind} in target with no public callers and <=2 execs")
            else:
                confidence = "high"
                is_likely_fp = False
                reasons.append(f"{error_kind} in target code ({top_frame_location})")
        else:
            confidence = "low"
            is_likely_fp = True
            reasons.append(f"{error_kind} originated in {origin}")
    elif error_kind == "AssertionError" and (
        origin == "harness" or "atheris_harness.py" in top_frame_location or "fuzz_target.c" in top_frame_location
    ):
        confidence = "low"
        is_likely_fp = True
        reasons.append("harness assertion")
    elif error_kind in ("IllegalArgumentException", "NumberFormatException"):
        if result.execs <= 5:
            confidence = "low"
            is_likely_fp = True
            reasons.append(f"{error_kind} likely expected JVM parse exception (execs={result.execs})")
        else:
            confidence = "high"
            is_likely_fp = False
            reasons.append(f"{error_kind} in target code ({top_frame_location})")
    elif error_kind in (
        "NullPointerException",
        "IndexOutOfBoundsException",
        "ArrayIndexOutOfBoundsException",
        "StackOverflowError",
    ):
        if result.execs <= 5:
            confidence = "low"
            is_likely_fp = True
            reasons.append(f"{error_kind} likely expected JVM exception (execs={result.execs})")
        else:
            confidence = "high"
            is_likely_fp = False
            reasons.append(f"{error_kind} in target code ({top_frame_location})")
    elif error_kind.endswith("Error") and result.execs <= 5:
        confidence = "low"
        is_likely_fp = True
        reasons.append(f"likely missed domain exception ({error_kind} at execs={result.execs})")
    elif origin == "target":
        confidence = "medium"
        is_likely_fp = False
        reasons.append(f"error in target code ({error_kind or 'unknown'})")
    else:
        confidence = "low"
        is_likely_fp = True
        reasons.append(f"error outside target code ({origin})")

    return CrashValidation(
        bundle_dir=result.bundle_dir,
        signature_hash=compute_crash_signature(error_kind, top_frame_location),
        error_kind=error_kind,
        top_frame_location=top_frame_location,
        origin=origin,  # type: ignore[arg-type]
        confidence=confidence,
        is_likely_false_positive=is_likely_fp,
        reasons=reasons,
    )


def deduplicate_validations(items: list[CrashValidation]) -> list[CrashValidation]:
    """Keep the highest-confidence CrashValidation per signature_hash."""
    best: dict[str, CrashValidation] = {}
    for item in items:
        current = best.get(item.signature_hash)
        if current is None or _CONF_RANK.get(item.confidence, 0) > _CONF_RANK.get(current.confidence, 0):
            best[item.signature_hash] = item
    return list(best.values())


def _python_ro_binds(python_bin: str) -> list[tuple[Path, str]]:
    sys_dirs = (Path("/usr"), Path("/lib"), Path("/lib64"), Path("/bin"))
    binds: list[tuple[Path, str]] = []
    seen: set[Path] = set()

    def _add(p: Path) -> None:
        if not p.is_dir() or p in seen:
            return
        if any(p == s or p.is_relative_to(s) for s in sys_dirs):
            return
        seen.add(p)
        binds.append((p, str(p)))

    py_path = Path(python_bin)
    for parent in py_path.parents:
        if (parent / "pyvenv.cfg").is_file():
            _add(parent)
            break
    with contextlib.suppress(OSError):
        _add(py_path.resolve().parent.parent)
    return binds


def minimize_crash_in_bwrap(
    bundle_dir: Path,
    crash_bytes: bytes,
    *,
    language: str,
    src_dir: Path,
    python_bin: str | None = None,
    max_total_time: int = 10,
    policy: SandboxPolicy | None = None,
) -> tuple[bytes | None, Path | None]:
    """Shrink crash_bytes via libFuzzer/Atheris -minimize_crash=1 strictly inside bwrap."""
    if shutil.which("bwrap") is None or not crash_bytes:
        return None, None
    bundle_dir = Path(bundle_dir)
    src_dir = Path(src_dir)
    if not src_dir.is_dir():
        return None, None

    active_policy = policy or SandboxPolicy(timeout_seconds=float(max_total_time + 15))
    env = build_scrubbed_env()

    with tempfile.TemporaryDirectory(prefix="fuzzerllm-min-") as tmp_str:
        work_dir = Path(tmp_str)
        crash_in = work_dir / "crash_input"
        crash_in.write_bytes(crash_bytes)
        min_out = work_dir / "minimized_crash"
        ro_binds: list[tuple[Path, str]] = [(src_dir.resolve(), "/src")]

        if language == "python":
            harness_src = bundle_dir / "atheris_harness.py"
            if not harness_src.is_file():
                return None, None
            shutil.copy2(harness_src, work_dir / "atheris_harness.py")
            chosen_py = python_bin or sys.executable
            ro_binds.extend(_python_ro_binds(chosen_py))
            env["PYTHONPATH"] = "/src"
            argv = [
                chosen_py,
                "-s",
                "/work/atheris_harness.py",
                "-minimize_crash=1",
                f"-max_total_time={max_total_time}",
                "-exact_artifact_path=/work/minimized_crash",
                "/work/crash_input",
            ]
        elif language in ("c", "cpp"):
            harness_name = "fuzz_target.cc" if language == "cpp" else "fuzz_target.c"
            harness_src = bundle_dir / harness_name
            compiler = "clang++" if language == "cpp" else "clang"
            if not harness_src.is_file() or shutil.which(compiler) is None:
                return None, None
            shutil.copy2(harness_src, work_dir / harness_name)
            from fuzzer_llm.verification.c_compile_helper import (
                build_c_compile_argv,
                suggest_retry_flags,
            )

            compile_argv = build_c_compile_argv(
                compiler=compiler,
                harness_arg=f"/work/{harness_name}",
                out_bin_arg="/work/fuzz_bin",
                src_dir=src_dir,
                language=language,
                in_sandbox=True,
            )
            compile_cmd = build_bwrap_cmd(
                compile_argv,
                work_dir=work_dir,
                read_only_binds=ro_binds,
                env=env,
                policy=active_policy,
            )
            try:
                cproc = subprocess.run(
                    compile_cmd,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=60,
                    check=False,
                )
            except (subprocess.TimeoutExpired, OSError):
                return None, None
            if cproc.returncode != 0:
                retry_flags = suggest_retry_flags(cproc.stderr or "", [])
                if retry_flags:
                    retry_argv = build_c_compile_argv(
                        compiler=compiler,
                        harness_arg=f"/work/{harness_name}",
                        out_bin_arg="/work/fuzz_bin",
                        src_dir=src_dir,
                        language=language,
                        in_sandbox=True,
                        extra_link_flags=retry_flags,
                    )
                    cproc = subprocess.run(
                        build_bwrap_cmd(
                            retry_argv,
                            work_dir=work_dir,
                            read_only_binds=ro_binds,
                            env=env,
                            policy=active_policy,
                        ),
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                        timeout=60,
                        check=False,
                    )
            if cproc.returncode != 0 or not (work_dir / "fuzz_bin").is_file():
                return None, None
            argv = [
                "/work/fuzz_bin",
                "-minimize_crash=1",
                f"-max_total_time={max_total_time}",
                "-exact_artifact_path=/work/minimized_crash",
                "/work/crash_input",
            ]
        else:
            return None, None

        cmd = build_bwrap_cmd(argv, work_dir=work_dir, read_only_binds=ro_binds, env=env, policy=active_policy)
        try:
            subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=max_total_time + 15,
                check=False,
            )
        except (subprocess.TimeoutExpired, OSError):
            return None, None

        if not min_out.is_file():
            return None, None
        minimized = min_out.read_bytes()
        if not minimized or len(minimized) > len(crash_bytes):
            return None, None
        saved_dir = bundle_dir / "crashes"
        saved_dir.mkdir(parents=True, exist_ok=True)
        saved_path = saved_dir / f"minimized_{hashlib.sha256(minimized).hexdigest()[:10]}"
        saved_path.write_bytes(minimized)
        return minimized, saved_path
