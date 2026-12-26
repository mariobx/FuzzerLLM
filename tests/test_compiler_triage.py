from fuzzer_llm.verification.compiler_triage import (
    CompilerErrorTriage,
    enrich_with_lsp_context,
    triage_compiler_stderr,
)

# ---------------------------------------------------------------------------
# Helpers / fakes
# ---------------------------------------------------------------------------


class FakeLSPClient:
    """Minimal LSP client stub that records hover queries."""

    def __init__(self, hover_result: str = ""):
        self.hover_result = hover_result
        self.calls = []

    def hover(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        return self.hover_result


class RaisingLSPClient:
    """LSP client stub that always raises on hover."""

    def __init__(self):
        self.calls = []

    def hover(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        raise RuntimeError("LSP server unavailable")


# ---------------------------------------------------------------------------
# 1. C/C++ clang diagnostics
# ---------------------------------------------------------------------------


def test_clang_missing_header():
    stderr = (
        "src/main.c:3:10: fatal error: 'foo.h' file not found\n"
        "#include \"foo.h\"\n"
        "         ^~~~~~~\n"
        "1 error generated.\n"
    )
    triage = triage_compiler_stderr(stderr)
    assert isinstance(triage, CompilerErrorTriage)
    assert triage.category == "missing_header"
    assert "foo.h" in triage.header_hint


def test_clang_undeclared_identifier():
    stderr = (
        "src/main.c:12:5: error: use of undeclared identifier 'parse_hdr'\n"
        "    parse_hdr(buf, n);\n"
        "    ^\n"
        "1 error generated.\n"
    )
    triage = triage_compiler_stderr(stderr)
    assert triage.category == "missing_symbol"
    assert triage.symbol == "parse_hdr"


def test_clang_undefined_reference():
    stderr = (
        "/usr/bin/ld: src/ctx.o: in function `main':\n"
        "src/ctx.c:20: undefined reference to `init_ctx'\n"
        "collect2: error: ld returned 1 exit status\n"
    )
    triage = triage_compiler_stderr(stderr)
    assert triage.category == "undefined_reference"
    assert triage.symbol == "init_ctx"


def test_clang_noisy_cascade_excerpt_is_bounded():
    lines = []
    for i in range(80):
        lines.append(
            f"src/main.c:{i + 1}:5: error: use of undeclared identifier 'sym_{i}'"
        )
        lines.append(f"    sym_{i}(x);")
        lines.append("    ^")
    stderr = "\n".join(lines) + "\n80 errors generated.\n"
    triage = triage_compiler_stderr(stderr)
    assert len(triage.root_cause_excerpt) <= 1200


# ---------------------------------------------------------------------------
# 2. Rust rustc diagnostics
# ---------------------------------------------------------------------------


def test_rust_cannot_find_function():
    stderr = (
        "error[E0425]: cannot find function `decode` in this scope\n"
        " --> src/main.rs:7:5\n"
        "  |\n"
        "7 |     decode(buf);\n"
        "  |     ^^^^^^ not found in this scope\n"
    )
    triage = triage_compiler_stderr(stderr)
    assert triage.category == "missing_symbol"


def test_rust_borrow_checker():
    stderr = (
        "error[E0502]: cannot borrow `data` as mutable because it is also "
        "borrowed as immutable\n"
        " --> src/main.rs:10:5\n"
        "  |\n"
        "10 |     data.push(1);\n"
        "   |     ^^^^^^^^^^^ mutable borrow occurs here\n"
    )
    triage = triage_compiler_stderr(stderr)
    assert triage.category == "borrow_or_lifetime"


# ---------------------------------------------------------------------------
# 3. Other languages
# ---------------------------------------------------------------------------


def test_go_undefined_identifier():
    stderr = (
        "./main.go:15:10: undefined: ParseFrame\n"
    )
    triage = triage_compiler_stderr(stderr)
    assert triage.category == "missing_symbol"


def test_typescript_cannot_find_name():
    stderr = (
        "src/index.ts(12,9): error TS2304: Cannot find name 'Packet'.\n"
    )
    triage = triage_compiler_stderr(stderr)
    assert triage.category == "missing_symbol"


def test_python_name_error():
    stderr = (
        "Traceback (most recent call last):\n"
        "  File \"main.py\", line 5, in <module>\n"
        "    bar()\n"
        "NameError: name 'bar' is not defined\n"
    )
    triage = triage_compiler_stderr(stderr)
    assert triage.category == "missing_symbol"


def test_kotlin_unresolved_reference():
    stderr = (
        "src/Main.kt:10:5: error: unresolved reference: parse\n"
        "    parse(buf)\n"
        "    ^\n"
    )
    triage = triage_compiler_stderr(stderr)
    assert triage.category == "missing_symbol"


def test_swift_cannot_find_in_scope():
    stderr = (
        "src/main.swift:8:5: error: cannot find 'decode' in scope\n"
        "    decode(buf)\n"
        "    ^~~~~~\n"
    )
    triage = triage_compiler_stderr(stderr)
    assert triage.category == "missing_symbol"


# ---------------------------------------------------------------------------
# 4. LSP enrichment
# ---------------------------------------------------------------------------


def test_enrich_with_lsp_context_appends_hover():
    stderr = (
        "src/main.c:12:5: error: use of undeclared identifier 'parse_hdr'\n"
        "    parse_hdr(buf, n);\n"
        "    ^\n"
        "1 error generated.\n"
    )
    triage = triage_compiler_stderr(stderr)
    assert triage.category == "missing_symbol"

    fake = FakeLSPClient(
        hover_result="int parse_hdr(const uint8_t *buf, size_t n)"
    )
    enriched = enrich_with_lsp_context(triage, fake)  # type: ignore[arg-type]

    assert isinstance(enriched, str)
    assert fake.calls
    assert "int parse_hdr(const uint8_t *buf, size_t n)" in enriched
    assert triage.category in enriched


def test_enrich_with_lsp_context_none_is_graceful():
    stderr = (
        "src/main.c:12:5: error: use of undeclared identifier 'parse_hdr'\n"
        "    parse_hdr(buf, n);\n"
        "    ^\n"
        "1 error generated.\n"
    )
    triage = triage_compiler_stderr(stderr)

    enriched_none = enrich_with_lsp_context(triage, None)  # type: ignore[arg-type]
    assert isinstance(enriched_none, str)
    assert triage.category in enriched_none


def test_enrich_with_lsp_context_raising_client_is_graceful():
    stderr = (
        "src/main.c:12:5: error: use of undeclared identifier 'parse_hdr'\n"
        "    parse_hdr(buf, n);\n"
        "    ^\n"
        "1 error generated.\n"
    )
    triage = triage_compiler_stderr(stderr)

    raising = RaisingLSPClient()
    enriched = enrich_with_lsp_context(triage, raising)  # type: ignore[arg-type]
    assert isinstance(enriched, str)
    assert triage.category in enriched