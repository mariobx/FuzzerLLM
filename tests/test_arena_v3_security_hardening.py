"""Security & contract hardening tests for Arena v3.

Enforces Arena v3 security, optics, anti-slop, and global-scope invariants
statically across the codebase.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _relative(path: Path) -> str:
    return path.relative_to(REPO_ROOT).as_posix()


def _strip_rust_comments(source: str) -> str:
    """Strip ``//`` line comments and ``/*...*/`` block comments."""
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            j = source.find("\n", i)
            i = n if j == -1 else j
        elif ch == "/" and i + 1 < n and source[i + 1] == "*":
            j = source.find("*/", i + 2)
            i = n if j == -1 else j + 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _assert_file_exists(path: Path) -> Path:
    if not path.is_file():
        pytest.fail(f"Expected file not found: {_relative(path)}")
    return path


# ---------------------------------------------------------------------------
# Test 1: No solid OLED / OLED White in SPA, dark glass tokens present
# ---------------------------------------------------------------------------
def test_no_solid_oled_or_oled_white_in_spa() -> None:
    """Solid OLED and OLED White must not appear in UI controls.

    Migration comments (``// ... Solid OLED ...``) are stripped before the
    check so they do not false-positive, but the UI source files are still
    scanned.
    """
    tokens = _assert_file_exists(REPO_ROOT / "arena/web/src/styles/tokens.css")
    top_header = _assert_file_exists(REPO_ROOT / "arena/web/src/components/TopHeader.tsx")
    main = _assert_file_exists(REPO_ROOT / "arena/web/src/main.tsx")
    workspace_context = _assert_file_exists(REPO_ROOT / "arena/web/src/lib/workspaceContext.tsx")

    for label, path in [
        ("tokens.css", tokens),
        ("TopHeader.tsx", top_header),
        ("main.tsx", main),
        ("workspaceContext.tsx", workspace_context),
    ]:
        contents = _strip_rust_comments(_read(path))
        assert "Solid OLED" not in contents, f"'Solid OLED' found in {label}"
        assert "OLED White" not in contents, f"'OLED White' found in {label}"

    contents = _read(tokens)
    has_blur = "--glass-blur" in contents
    has_specular = "--glass-specular" in contents
    has_outer_edge = "--glass-outer-edge" in contents
    has_backdrop = "backdrop-filter" in contents
    assert (has_blur or has_specular or has_outer_edge or has_backdrop), (
        "tokens.css must define obsidian dark glass tokens "
        "(--glass-blur, --glass-specular, --glass-outer-edge, or backdrop-filter)"
    )


# ---------------------------------------------------------------------------
# Test 2: Single global target scope, no duplicate dropdowns
# ---------------------------------------------------------------------------
def test_single_global_target_scope_no_duplicate_dropdowns() -> None:
    """All three views consume useWorkspace() and avoid redundant dropdowns.

    The views live directly under ``arena/web/src/components/`` (not under
    ``components/views/``).
    """
    coverage_view = _assert_file_exists(
        REPO_ROOT / "arena/web/src/components/CoverageView.tsx"
    )
    corpus_view = _assert_file_exists(
        REPO_ROOT / "arena/web/src/components/CorpusView.tsx"
    )
    seed_synthesis_view = _assert_file_exists(
        REPO_ROOT / "arena/web/src/components/SeedSynthesisView.tsx"
    )

    for label, path in [
        ("CoverageView.tsx", coverage_view),
        ("CorpusView.tsx", corpus_view),
        ("SeedSynthesisView.tsx", seed_synthesis_view),
    ]:
        contents = _read(path)
        assert "useWorkspace()" in contents, f"{label} must consume useWorkspace()"
        assert "selectedTargetId" in contents, f"{label} must reference selectedTargetId"
        assert 'placeholder="Select target"' not in contents, (
            f"{label} must not contain a redundant Select.Trigger target dropdown"
        )


# ---------------------------------------------------------------------------
# Test 3: Rust forbid unsafe across all v3 files
# ---------------------------------------------------------------------------
def test_rust_forbid_unsafe_across_all_v3_files() -> None:
    """Every v3 Rust crate file must forbid unsafe code.

    ``atheris.rs`` lives under ``arena-runner/src/engines/``; the remaining
    files live under ``arena-core/src/`` and ``arena-server/src/``.
    """
    core_files = [
        "diagnostics.rs",
        "metrics.rs",
    ]
    for name in core_files:
        path = _assert_file_exists(REPO_ROOT / "arena/crates/arena-core/src" / name)
        contents = _read(path)
        assert "#![forbid(unsafe_code)]" in contents, (
            f"{name} must contain #![forbid(unsafe_code)]"
        )

    runner_files = [
        "engines/atheris.rs",
        "war_room.rs",
        "coverage.rs",
    ]
    for name in runner_files:
        path = _assert_file_exists(REPO_ROOT / "arena/crates/arena-runner/src" / name)
        contents = _read(path)
        assert "#![forbid(unsafe_code)]" in contents, (
            f"{name} must contain #![forbid(unsafe_code)]"
        )

    server_files = [
        "diagnostics_routes.rs",
        "providers_routes.rs",
        "routes.rs",
        "main.rs",
    ]
    for name in server_files:
        path = _assert_file_exists(REPO_ROOT / "arena/crates/arena-server/src" / name)
        contents = _read(path)
        assert "#![forbid(unsafe_code)]" in contents, (
            f"{name} must contain #![forbid(unsafe_code)]"
        )


# ---------------------------------------------------------------------------
# Test 4: No dangerouslySetInnerHTML / eval / hex literals in .tsx
# ---------------------------------------------------------------------------
def test_no_dangerously_set_inner_html_or_raw_hex_in_v3_tsx() -> None:
    """No XSS vectors or hardcoded hex colors in TSX components.

    ``AnsiLine.tsx`` is skipped because it holds the standard ANSI color table
    (see ``EXCLUDED_COMPONENT_FILES`` in ``test_arena_v2_antislop_gate.py``).
    """
    src_dir = REPO_ROOT / "arena/web/src"
    files = list(src_dir.rglob("*.tsx")) if src_dir.is_dir() else []
    assert files, f"No .tsx files found under {src_dir}"

    hex_literal_re = re.compile(r"#(?:[0-9a-fA-F]{6}|[0-9a-fA-F]{3})\b")
    cdn_re = re.compile(r"https://cdn", re.IGNORECASE)

    violations: list[str] = []
    for path in files:
        if path.suffix not in {".py", ".ts", ".js", ".tsx", ".jsx"}:
            continue
        if path.name == "AnsiLine.tsx":
            continue
        contents = _read(path)
        if "dangerouslySetInnerHTML" in contents:
            violations.append(f"{_relative(path)}: dangerouslySetInnerHTML")
        if "eval(" in contents:
            violations.append(f"{_relative(path)}: eval(")
        if "new Function(" in contents:
            violations.append(f"{_relative(path)}: new Function(")
        if cdn_re.search(contents):
            violations.append(f"{_relative(path)}: external cdn link")
        if hex_literal_re.search(contents):
            violations.append(f"{_relative(path)}: hardcoded #RRGGBB hex literal")

    assert not violations, "TSX violations:\n" + "\n".join(violations)


# ---------------------------------------------------------------------------
# Test 5: Visualizer directory contract
# ---------------------------------------------------------------------------
def test_visualizer_directory_unmodified_contract() -> None:
    """The visualizer dir must be independent of arena/.

    Only source text files (``*.py``, ``*.js``, ``*.css``, ``*.html``) are
    scanned; ``__pycache__`` and ``.pyc`` binary files are skipped.
    """
    viz_dir = REPO_ROOT / "src/fuzzer_llm/visualizer"
    files = list(viz_dir.rglob("*")) if viz_dir.is_dir() else []
    files = [f for f in files if f.is_file()]
    assert files, f"No files found under {viz_dir}"

    for path in files:
        rel = _relative(path)
        if path.name == "__pycache__" or path.suffix == ".pyc":
            continue
        if path.suffix not in {".py", ".js", ".css", ".html"}:
            continue
        contents = _read(path)
        assert "arena" not in contents, f"{rel} must not import arena"


# ---------------------------------------------------------------------------
# Test 6: No host dict path leak in atheris
# ---------------------------------------------------------------------------
def test_no_host_dict_path_leak_in_atheris() -> None:
    """Atheris must use the sandbox -dict path, not the host dict_path.

    ``atheris.rs`` lives under ``arena-runner/src/engines/``. It must contain
    ``-dict=/work/fuzz.dict`` and must NOT interpolate the host ``dict_path``
    via ``format!("-dict={}", dict_path``. Referencing
    ``target.dict_path.is_some()`` to decide whether to mount ``/work/fuzz.dict``
    is REQUIRED and safe.
    """
    path = _assert_file_exists(
        REPO_ROOT / "arena/crates/arena-runner/src/engines/atheris.rs"
    )
    contents = _read(path)
    assert "-dict=/work/fuzz.dict" in contents, (
        "atheris.rs must pass -dict=/work/fuzz.dict inside the sandbox"
    )
    assert 'format!("-dict={}", dict_path' not in contents, (
        "atheris.rs must not interpolate the host dict_path into inner_argv"
    )


# ---------------------------------------------------------------------------
# Test 7: BYOK key permissions and redaction contract
# ---------------------------------------------------------------------------
def test_byok_key_permissions_and_redaction_contract() -> None:
    """Diagnostics redact secrets; providers_routes never logs/returns raw keys.

    ``diagnostics.rs`` (under ``arena-core/src/``) must handle redaction of
    the common secret markers. ``providers_routes.rs`` (under
    ``arena-server/src/``) must never return the literal ``"api_key"`` inside
    a ``json!({ ... })`` response macro, and must never log ``api_key`` via
    ``tracing::`` or ``println!``. Having ``api_key: Option<String>`` on the
    incoming ``UpsertProviderBody`` request struct is REQUIRED.
    """
    diagnostics = _assert_file_exists(
        REPO_ROOT / "arena/crates/arena-core/src/diagnostics.rs"
    )
    providers_routes = _assert_file_exists(
        REPO_ROOT / "arena/crates/arena-server/src/providers_routes.rs"
    )

    redaction_markers = ["Bearer", "Authorization", "sk-ant-", "sk-proj-", "hf_", "api_key=", "token="]
    diagnostics_contents = _read(diagnostics)
    for marker in redaction_markers:
        assert marker in diagnostics_contents, (
            f"diagnostics.rs must handle/redact {marker!r}"
        )

    providers_contents = _read(providers_routes)

    assert "api_key: Option<String>" in providers_contents, (
        "providers_routes.rs must declare api_key: Option<String> on UpsertProviderBody"
    )

    assert '"api_key"' not in providers_contents, (
        'providers_routes.rs must never return the literal "api_key" inside a json!({ ... }) response macro'
    )

    assert "tracing::" not in providers_contents or "api_key" not in providers_contents.replace(
        "api_key: Option<String>", ""
    ), "providers_routes.rs must never log api_key via tracing::"

    assert "println!" not in providers_contents or "api_key" not in providers_contents, (
        "providers_routes.rs must never log api_key via println!"
    )