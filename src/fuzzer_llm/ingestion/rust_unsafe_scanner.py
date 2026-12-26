"""M250 deepSURF-inspired Rust ``unsafe`` & FFI surface scanner.

Scans Rust crates for ``unsafe`` blocks, ``unsafe fn``, ``extern "C"`` FFI
boundaries, and high-risk primitives (``transmute``, ``from_raw_parts``,
``get_unchecked``, ``*const``/``*mut`` deref, ``set_len``, ``offset``,
``as_ptr``), maps public safe functions that call or contain those unsafe
primitives, ranks targets by memory-safety risk density, and synthesizes
ready-to-compile ``libfuzzer_sys::fuzz_target!`` + ``arbitrary::Arbitrary``
harnesses.

Also flags UTF-8 string-slicing panic hazards (``byte index N is not a
char boundary``) via ``scan_rust_utf8_panic_sites``.  Those findings are
tracked separately (``utf8_panic_findings``) and do NOT count toward
``total_unsafe_sites``, which continues to count only genuine ``unsafe``
sites.

Zero execution of target code.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

UnsafePrimitive = Literal[
    "unsafe_block",
    "unsafe_fn",
    "extern_c",
    "raw_pointer",
    "transmute",
    "from_raw_parts",
    "get_unchecked",
    "set_len",
    "ptr_offset",
    "utf8_slice_panic",
]

_SKIP_DIRS = {"target", ".git", "tests", "benches", "examples"}

_PRIMITIVE_WEIGHTS: dict[UnsafePrimitive, float] = {
    "transmute": 3.5,
    "from_raw_parts": 3.0,
    "extern_c": 2.5,
    "raw_pointer": 2.0,
    "get_unchecked": 2.0,
    "set_len": 2.0,
    "ptr_offset": 2.0,
    "unsafe_fn": 2.0,
    "unsafe_block": 1.5,
    "utf8_slice_panic": 2.4,
}

_FN_RE = re.compile(
    r"^\s*(?P<vis>pub(?:\s*\([^)]*\))?\s+)?"
    r"(?:const\s+)?(?:async\s+)?"
    r"(?P<unsafe_kw>unsafe\s+)?"
    r"(?P<extern_kw>extern\s+(?:\"[^\"]*\"\s+)?)?"
    r"fn\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)"
)
_EXTERN_C_RE = re.compile(r'extern\s+"C"')
_UNSAFE_BLOCK_RE = re.compile(r"\bunsafe\s*\{")
_TRANSMUTE_RE = re.compile(r"\btransmute\s*\(")
_FROM_RAW_RE = re.compile(r"\bfrom_raw_parts\s*\(")
_GET_UNCHECKED_RE = re.compile(r"\bget_unchecked\s*\(")
_SET_LEN_RE = re.compile(r"\bset_len\s*\(")
_PTR_OFFSET_RE = re.compile(r"\.(?:offset|add)\s*\(")
_RAW_PTR_RE = re.compile(r"\*(?:const|mut)\s+[a-zA-Z_][a-zA-Z0-9_]*")
_AS_PTR_RE = re.compile(r"\bas_ptr\s*\(")
_SPLIT_AT_RE = re.compile(r"\.\s*(?:split_at_mut|split_at)\s*\(")
_UTF8_SLICE_INDEX_RE = re.compile(r"&\s*[A-Za-z_][A-Za-z0-9_]*\s*\[[^\]]*\.\.")


@dataclass
class UnsafeFinding:
    """A single detected unsafe/FFI site in a Rust source file."""

    file_path: str
    line_number: int
    enclosing_fn: str
    is_public_fn: bool
    primitives: list[UnsafePrimitive]
    risk_score: float
    snippet: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_path": self.file_path,
            "line_number": self.line_number,
            "enclosing_fn": self.enclosing_fn,
            "is_public_fn": self.is_public_fn,
            "primitives": list(self.primitives),
            "risk_score": self.risk_score,
            "snippet": self.snippet,
        }


@dataclass
class RustUnsafeSurface:
    """Aggregated unsafe/FFI surface of a Rust crate."""

    crate_name: str
    root_dir: str
    files_scanned: int
    total_unsafe_sites: int
    findings: list[UnsafeFinding] = field(default_factory=list)
    recommended_entrypoints: list[str] = field(default_factory=list)
    utf8_panic_findings: list[UnsafeFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "crate_name": self.crate_name,
            "root_dir": self.root_dir,
            "files_scanned": self.files_scanned,
            "total_unsafe_sites": self.total_unsafe_sites,
            "findings": [f.to_dict() for f in self.findings],
            "recommended_entrypoints": list(self.recommended_entrypoints),
            "utf8_panic_findings": [f.to_dict() for f in self.utf8_panic_findings],
        }


@dataclass
class RustFuzzHarness:
    """A synthesized cargo-fuzz harness for a specific unsafe finding."""

    crate_name: str
    target_fn: str
    filename: str
    code: str
    risk_score: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "crate_name": self.crate_name,
            "target_fn": self.target_fn,
            "filename": self.filename,
            "code": self.code,
            "risk_score": self.risk_score,
        }


def _parse_crate_name(root_dir: Path) -> str:
    """Extract crate name from Cargo.toml, falling back to directory name."""
    cargo_toml = root_dir / "Cargo.toml"
    if cargo_toml.is_file():
        try:
            content = cargo_toml.read_text(encoding="utf-8", errors="replace")
            m = re.search(r'^\s*name\s*=\s*["\']([^"\']+)["\']', content, re.MULTILINE)
            if m:
                return m.group(1)
        except OSError:
            pass
    return root_dir.name


def _is_skipped_dir(path: Path) -> bool:
    """Return True if any component of the path is in the skip set."""
    return any(part in _SKIP_DIRS for part in path.parts)


def _strip_line_comment(line: str) -> str:
    """Remove a trailing ``//`` comment from a source line."""
    in_string = False
    in_char = False
    i = 0
    while i < len(line) - 1:
        ch = line[i]
        if ch == '"' and not in_char:
            in_string = not in_string
        elif ch == "'" and not in_string:
            in_char = not in_char
        elif ch == "/" and line[i + 1] == "/" and not in_string and not in_char:
            return line[:i]
        i += 1
    return line


_SAFE_FILE_SET_LEN_RE = re.compile(
    r"(?:File::set_len|File::create|File::open|OpenOptions|tempfile"
    r"|\b(?:file|f|tmp_file)\s*\.\s*set_len\s*\(|fs::File::set_len)",
    re.IGNORECASE,
)


def has_unsafe_set_len(code: str) -> bool:
    """Return True when set_len appears outside safe std::fs::File usage."""
    matches = list(_SET_LEN_RE.finditer(code))
    if not matches:
        return False
    has_unsafe_kw = "unsafe" in code
    for match in matches:
        window = code[max(0, match.start() - 80) : match.end()]
        if has_unsafe_kw or not _SAFE_FILE_SET_LEN_RE.search(window):
            return True
    return False


def _detect_primitives(code: str) -> list[UnsafePrimitive]:
    """Detect which unsafe primitives appear in a code snippet."""
    found: list[UnsafePrimitive] = []
    if _UNSAFE_BLOCK_RE.search(code):
        found.append("unsafe_block")
    if _TRANSMUTE_RE.search(code):
        found.append("transmute")
    if _FROM_RAW_RE.search(code):
        found.append("from_raw_parts")
    if _GET_UNCHECKED_RE.search(code):
        found.append("get_unchecked")
    if has_unsafe_set_len(code):
        found.append("set_len")
    if _PTR_OFFSET_RE.search(code) or _AS_PTR_RE.search(code):
        found.append("ptr_offset")
    if _RAW_PTR_RE.search(code):
        found.append("raw_pointer")
    return found


def _compute_risk_score(primitives: list[UnsafePrimitive], is_public_fn: bool) -> float:
    """Compute a deterministic risk score in [0.0, 10.0]."""
    score = 0.0
    for p in primitives:
        score += _PRIMITIVE_WEIGHTS.get(p, 0.0)
    if is_public_fn:
        score += 1.0
    return min(score, 10.0)


def _scan_file(file_path: Path, rel_path: str) -> list[UnsafeFinding]:
    """Scan a single Rust source file and return findings."""
    try:
        text = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []

    lines = text.splitlines()
    findings: list[UnsafeFinding] = []
    current_fn: str | None = None
    current_is_public: bool = False
    fn_start_line: int = 0
    fn_snippet_lines: list[str] = []
    fn_is_unsafe: bool = False
    fn_is_extern: bool = False
    brace_depth: int = 0

    def _flush_fn() -> None:
        nonlocal current_fn, current_is_public, fn_start_line, fn_snippet_lines
        nonlocal fn_is_unsafe, fn_is_extern, brace_depth
        if current_fn is None:
            return
        snippet = "\n".join(fn_snippet_lines)
        primitives = _detect_primitives(snippet)
        if fn_is_unsafe:
            primitives.append("unsafe_fn")
        if fn_is_extern:
            primitives.append("extern_c")
        if not primitives:
            current_fn = None
            current_is_public = False
            fn_start_line = 0
            fn_snippet_lines = []
            fn_is_unsafe = False
            fn_is_extern = False
            brace_depth = 0
            return
        score = _compute_risk_score(primitives, current_is_public)
        findings.append(
            UnsafeFinding(
                file_path=rel_path,
                line_number=fn_start_line,
                enclosing_fn=current_fn,
                is_public_fn=current_is_public,
                primitives=primitives,
                risk_score=score,
                snippet=snippet[:500],
            )
        )
        current_fn = None
        current_is_public = False
        fn_start_line = 0
        fn_snippet_lines = []
        fn_is_unsafe = False
        fn_is_extern = False
        brace_depth = 0

    for idx, raw_line in enumerate(lines, start=1):
        line = _strip_line_comment(raw_line)
        stripped = line.strip()

        if not stripped:
            continue

        # Detect function boundaries using named groups
        m = _FN_RE.match(line)
        if m:
            _flush_fn()
            current_fn = m.group("name")
            current_is_public = bool(m.group("vis"))
            fn_start_line = idx
            fn_snippet_lines = [line]
            fn_is_unsafe = bool(m.group("unsafe_kw"))
            fn_is_extern = bool(m.group("extern_kw"))
            brace_depth = 0
            # Count braces on the function header line
            for ch in line:
                if ch == "{":
                    brace_depth += 1
                elif ch == "}":
                    brace_depth -= 1
            if brace_depth <= 0:
                _flush_fn()
            continue

        # Detect extern "C" blocks
        if _EXTERN_C_RE.search(line):
            _flush_fn()
            current_fn = f"extern_c_{idx}"
            current_is_public = False
            fn_start_line = idx
            fn_snippet_lines = [line]
            fn_is_unsafe = False
            fn_is_extern = True
            brace_depth = 0
            for ch in line:
                if ch == "{":
                    brace_depth += 1
                elif ch == "}":
                    brace_depth -= 1
            if brace_depth <= 0:
                _flush_fn()
            continue

        # Accumulate lines into current function snippet
        if current_fn is not None:
            fn_snippet_lines.append(line)
            for ch in line:
                if ch == "{":
                    brace_depth += 1
                elif ch == "}":
                    brace_depth -= 1
            if brace_depth <= 0:
                _flush_fn()

    # Flush any remaining function
    _flush_fn()

    return findings


def _scan_utf8_file(file_path: Path, rel_path: str) -> list[UnsafeFinding]:
    """Scan one Rust file for UTF-8 string-slicing panic hazards.

    Flags ``.split_at(``, ``.split_at_mut(``, and ``&ident[..n]`` /
    ``&ident[a..b]`` slices occurring inside functions whose signature
    accepts ``&str`` or ``String`` — classic ``byte index N is not a
    char boundary`` panic sources.
    """
    try:
        text = file_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []

    lines = text.splitlines()
    findings: list[UnsafeFinding] = []
    current_fn: str | None = None
    current_is_public: bool = False
    fn_start_line: int = 0
    fn_buf: list[tuple[int, str]] = []
    brace_depth: int = 0

    def _flush_fn() -> None:
        nonlocal current_fn, current_is_public, fn_start_line, fn_buf, brace_depth
        if current_fn is None:
            return
        # Determine whether the function takes &str / String from its
        # signature (header lines up to and including the opening brace).
        signature_parts: list[str] = []
        for _lineno, buf_line in fn_buf:
            signature_parts.append(buf_line)
            if "{" in buf_line:
                break
        signature = "\n".join(signature_parts)
        if "&str" in signature or "String" in signature:
            for lineno, body_line in fn_buf:
                if not (
                    _SPLIT_AT_RE.search(body_line)
                    or _UTF8_SLICE_INDEX_RE.search(body_line)
                ):
                    continue
                snippet = body_line.strip()[:200]
                score = _compute_risk_score(["utf8_slice_panic"], current_is_public)
                findings.append(
                    UnsafeFinding(
                        file_path=rel_path,
                        line_number=lineno,
                        enclosing_fn=current_fn,
                        is_public_fn=current_is_public,
                        primitives=["utf8_slice_panic"],
                        risk_score=score,
                        snippet=snippet,
                    )
                )
        current_fn = None
        current_is_public = False
        fn_start_line = 0
        fn_buf = []
        brace_depth = 0

    for idx, raw_line in enumerate(lines, start=1):
        line = _strip_line_comment(raw_line)
        stripped = line.strip()
        if not stripped:
            continue

        m = _FN_RE.match(line)
        if m:
            _flush_fn()
            current_fn = m.group("name")
            current_is_public = bool(m.group("vis"))
            fn_start_line = idx
            fn_buf = [(idx, line)]
            brace_depth = 0
            for ch in line:
                if ch == "{":
                    brace_depth += 1
                elif ch == "}":
                    brace_depth -= 1
            if brace_depth <= 0:
                _flush_fn()
            continue

        if current_fn is not None:
            fn_buf.append((idx, line))
            for ch in line:
                if ch == "{":
                    brace_depth += 1
                elif ch == "}":
                    brace_depth -= 1
            if brace_depth <= 0:
                _flush_fn()

    _flush_fn()
    return findings


def scan_rust_utf8_panic_sites(
    root_dir: Path, *, max_files: int = 300
) -> list[UnsafeFinding]:
    """Scan a Rust crate for UTF-8 byte-slicing panic hazards.

    Walks ``.rs`` files under ``root_dir`` (skipping the same directories
    as the unsafe scanner) and returns ``UnsafeFinding`` entries tagged
    with the ``utf8_slice_panic`` primitive for each ``&str``/``String``-
    accepting function that performs ``.split_at(``, ``.split_at_mut(``,
    or ``&ident[..n]`` / ``&ident[a..b]`` slicing.  These findings are
    informational and never contribute to ``total_unsafe_sites``.
    """
    findings: list[UnsafeFinding] = []
    files_scanned = 0

    for rs_file in sorted(root_dir.rglob("*.rs")):
        if files_scanned >= max_files:
            break
        rel = rs_file.relative_to(root_dir)
        if _is_skipped_dir(rel):
            continue
        files_scanned += 1
        findings.extend(_scan_utf8_file(rs_file, str(rel)))

    findings.sort(key=lambda f: (-f.risk_score, f.file_path, f.line_number))
    return findings


def scan_rust_unsafe_surface(root_dir: Path, *, max_files: int = 300) -> RustUnsafeSurface:
    """Scan a Rust crate for unsafe/FFI sites and rank them by risk.

    Walks ``.rs`` files under ``root_dir``, skipping ``target/``, ``.git/``,
    ``tests/``, ``benches/``, and ``examples/``.  Tracks the enclosing
    function name and detects all specified unsafe primitives.  Scores each
    site deterministically and returns a ``RustUnsafeSurface`` with findings
    sorted by descending risk.  UTF-8 slicing panic hazards are scanned
    separately into ``utf8_panic_findings`` without inflating
    ``total_unsafe_sites``.
    """
    crate_name = _parse_crate_name(root_dir)
    all_findings: list[UnsafeFinding] = []
    files_scanned = 0

    for rs_file in sorted(root_dir.rglob("*.rs")):
        if files_scanned >= max_files:
            break
        rel = rs_file.relative_to(root_dir)
        if _is_skipped_dir(rel):
            continue
        files_scanned += 1
        findings = _scan_file(rs_file, str(rel))
        all_findings.extend(findings)

    # Sort: highest risk first, then by file path, then line number
    all_findings.sort(key=lambda f: (-f.risk_score, f.file_path, f.line_number))

    # Build recommended entrypoints: deduplicated public functions ranked by risk
    seen: set[str] = set()
    entrypoints: list[str] = []
    for f in all_findings:
        if f.is_public_fn and f.enclosing_fn not in seen:
            seen.add(f.enclosing_fn)
            entrypoints.append(f.enclosing_fn)

    # UTF-8 string-slicing panic hazards: tracked separately, never counted
    # toward total_unsafe_sites (which must remain genuine `unsafe` only).
    utf8_panic_findings = scan_rust_utf8_panic_sites(root_dir, max_files=max_files)

    return RustUnsafeSurface(
        crate_name=crate_name,
        root_dir=str(root_dir),
        files_scanned=files_scanned,
        total_unsafe_sites=len(all_findings),
        findings=all_findings,
        recommended_entrypoints=entrypoints,
        utf8_panic_findings=utf8_panic_findings,
    )


def synthesize_rust_unsafe_harness(
    surface: RustUnsafeSurface, finding: UnsafeFinding
) -> RustFuzzHarness:
    """Synthesize a cargo-fuzz harness for a specific unsafe finding.

    Emits a ``#![no_main]`` harness using ``libfuzzer_sys::fuzz_target!``
    with ``arbitrary::Unstructured`` byte-slice input, calling the safe
    public entrypoint or a bounded unsafe wrapper.  Includes size guards and
    comments referencing the exact source location and primitives.
    """
    crate_ident = surface.crate_name.replace("-", "_")
    target_fn = finding.enclosing_fn
    filename = f"fuzz_{target_fn}.rs"

    primitives_str = ", ".join(finding.primitives)
    code = f"""//! Fuzz harness for `{target_fn}` in `{finding.file_path}:{finding.line_number}`
//! Primitives: {primitives_str}
//! Risk score: {finding.risk_score:.1f}
#![no_main]
use libfuzzer_sys::fuzz_target;
use arbitrary::{{Arbitrary, Unstructured}};

fuzz_target!(|data: &[u8]| {{
    // Size guard: keep inputs bounded and deterministic.
    if data.len() < 4 || data.len() > 4096 {{
        return;
    }}
    let mut u = Unstructured::new(data);
    if let Ok(input) = <Vec<u8> as Arbitrary>::arbitrary(&mut u) {{
        // SAFETY: inputs are size-bounded and never mutate global state.
        // Target: {crate_ident}::{target_fn}
        let _ = {crate_ident}::{target_fn}(&input);
    }}
}});
"""
    return RustFuzzHarness(
        crate_name=surface.crate_name,
        target_fn=target_fn,
        filename=filename,
        code=code,
        risk_score=finding.risk_score,
    )


def generate_rust_audit_report(surface: RustUnsafeSurface) -> str:
    """Render a Markdown audit report for a scanned Rust crate surface."""
    lines: list[str] = []
    lines.append(f"# Rust Unsafe Surface Audit: `{surface.crate_name}`")
    lines.append("")
    lines.append(f"- Root directory: `{surface.root_dir}`")
    lines.append(f"- Files scanned: {surface.files_scanned}")
    lines.append(f"- Total unsafe sites: {surface.total_unsafe_sites}")
    lines.append(f"- UTF-8 slicing panic hazards: {len(surface.utf8_panic_findings)}")
    lines.append("")
    lines.append("## Recommended Entrypoints")
    lines.append("")
    if surface.recommended_entrypoints:
        for ep in surface.recommended_entrypoints:
            lines.append(f"- `{ep}`")
    else:
        lines.append("- _(none)_")
    lines.append("")
    lines.append("## Findings (by descending risk)")
    lines.append("")
    if surface.findings:
        lines.append("| File | Line | Function | Public | Primitives | Risk |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for f in surface.findings:
            prims = ", ".join(f.primitives)
            pub = "yes" if f.is_public_fn else "no"
            lines.append(
                f"| {f.file_path} | {f.line_number} | `{f.enclosing_fn}` "
                f"| {pub} | {prims} | {f.risk_score:.1f} |"
            )
    else:
        lines.append("_No unsafe/FFI sites detected._")
    lines.append("")
    lines.append("## UTF-8 Slicing Panic Hazards")
    lines.append("")
    if surface.utf8_panic_findings:
        lines.append("| File | Line | Function | Public | Risk |")
        lines.append("| --- | --- | --- | --- | --- |")
        for f in surface.utf8_panic_findings:
            pub = "yes" if f.is_public_fn else "no"
            lines.append(
                f"| {f.file_path} | {f.line_number} | `{f.enclosing_fn}` "
                f"| {pub} | {f.risk_score:.1f} |"
            )
    else:
        lines.append("_No UTF-8 string-slicing panic hazards detected._")
    lines.append("")
    return "\n".join(lines)