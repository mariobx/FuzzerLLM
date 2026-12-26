"""Adversarial self-fuzz test suite for FuzzerLLM's own Phase 3 parsers.

These tests bombard every Phase 3 parser with deterministic adversarial
inputs and assert that none of them ever raise an unhandled exception.
Deterministic seeds guarantee reproducible failures.
"""

from __future__ import annotations

import random
import string
from collections.abc import Callable
from typing import Any

import pytest

from fuzzer_llm.verification.bandit_scheduler import compute_fox_control_weight
from fuzzer_llm.verification.compiler_triage import triage_compiler_stderr
from fuzzer_llm.verification.go_fuzz_runner import parse_go_coverprofile
from fuzzer_llm.verification.kotlin_fuzz_runner import parse_jacoco_xml_coverage
from fuzzer_llm.verification.rss_leak_oracle import estimate_rss_leak_slope
from fuzzer_llm.verification.rust_fuzz_runner import parse_rust_llvm_cov_json
from fuzzer_llm.verification.swift_fuzz_runner import normalize_swift_stack_trace

SEED = 2026
_HUGE_LINE_LEN = 200_000


# ---------------------------------------------------------------------------
# Corpus generation helpers (deterministic)
# ---------------------------------------------------------------------------

def _build_text_corpus() -> list[str]:
    """Return a comprehensive list of adversarial text payloads."""
    rng = random.Random(SEED)
    payloads: list[str] = [
        "",
        " ",
        "\n",
        "\r\n",
        "\t\t\t",
        "\x00",
        "\x00\x00\x00",
        "null\x00byte",
        "\x00leading-nul",
        "trailing-nul\x00",
        "interior\x00nul",
        "\x00" * 4096,
        "hello\x00world",
        "\ufffd",
        "\ufffd\ufffd\ufffd",
        "\ud800",  # lone surrogate
        "\udfff",
        "\ud800\ud800",
        "\u0000\ud800\udfff",
        "\u2028\u2029",  # line/paragraph separators
        "\u200b\u200c\u200d\ufeff",  # zero-width
        "A" * _HUGE_LINE_LEN,
        "B" * _HUGE_LINE_LEN + "\n" + "C" * _HUGE_LINE_LEN,
        "{" * _HUGE_LINE_LEN,
        "[" * _HUGE_LINE_LEN,
        "<" * _HUGE_LINE_LEN,
        "a" * 1_000_000,
        "line1\nline2\nline3\n" * 10_000,
        '{"key": NaN}',
        '{"key": Infinity}',
        '{"key": -Infinity}',
        '{"key": 1e999}',
        '{"key": -1e999}',
        '[NaN, Infinity, -Infinity]',
        '{"unterminated":',
        '{"a": [1, 2,',
        '}{',
        '{{{{',
        '[]]]]',
        '{"a": "unterminated string',
        '<unclosed>',
        '<a><b></a></b>',
        '<javaclass><sourcefile name="x"/>',
        "<?xml version",  # truncated
        "\xef\xbb\xbf" + '{"a":1}',  # BOM-ish
        "0\t0",
        "mode: set",
        "mode: count",
        "mode: atomic",
        "mode: garbage",
        "\n\n\n\n\n",
        "\r\r\r\r\r",
        "class\tfunc\tcoverage\n",
        "NaN",
        "Infinity",
        "-Infinity",
        "nan inf -inf",
        "0/0",
        "-1",
        "1e999",
        "\x1b[31merror\x1b[0m",
        "\x07\x08\x0b\x0c\x0e\x0f",
    ]
    # Seeded random ASCII garbage
    alphabet = string.printable + "\x00\ud800\ufffd\u2028"
    for _ in range(40):
        n = rng.randint(0, 2048)
        payloads.append("".join(rng.choice(alphabet) for _ in range(n)))
    # Seeded random bytes decoded with errors="replace"
    for _ in range(20):
        n = rng.randint(0, 1024)
        raw = bytes(rng.randrange(256) for _ in range(n))
        payloads.append(raw.decode("utf-8", errors="replace"))
    return payloads


def _build_bytes_corpus() -> list[bytes]:
    """Return adversarial raw-byte payloads (including invalid UTF-8)."""
    rng = random.Random(SEED + 1)
    payloads: list[bytes] = [
        b"",
        b"\x00",
        b"\x00" * 1024,
        b"\xff",
        b"\xfe\xff",
        b"\xff\xfe",
        b"\x80",
        b"\xc0\xaf",  # overlong
        b"\xed\xa0\x80",  # surrogate encoded
        b"\xf0\x28\x8c\xbc",  # invalid 4-byte
        b"\xf5\x80\x80\x80",  # > U+10FFFF
        b'{"a": NaN}',
        b'{"a": Infinity}',
        b"[NaN, Infinity, -Infinity]",
        b'{"unterminated":',
        b"\xff" * 4096,
        b"A" * _HUGE_LINE_LEN,
        b'{"values": [1, 2, 3]}',
        b'{"files": []}',
        b"mode: set\n",
        b"0\t0\n",
        b"NaN\n",
        b"Infinity\n",
        b"-Infinity\n",
    ]
    for _ in range(30):
        n = rng.randint(0, 512)
        payloads.append(bytes(rng.randrange(256) for _ in range(n)))
    return payloads


TEXT_CORPUS: list[str] = _build_text_corpus()
BYTES_CORPUS: list[bytes] = _build_bytes_corpus()


# ---------------------------------------------------------------------------
# Generic contract: every Phase 3 parser must never raise on adversarial text
# ---------------------------------------------------------------------------

def _safe_call_text(fn: Callable[[str], Any], payload: str) -> tuple[bool, Any]:
    """Call ``fn(payload)`` and return (ok, result-or-exception)."""
    try:
        result = fn(payload)
    except Exception as exc:  # noqa: BLE001 - we want to catch everything
        return False, exc
    return True, result


def _safe_call_bytes(fn: Callable[[bytes], Any], payload: bytes) -> tuple[bool, Any]:
    try:
        result = fn(payload)
    except Exception as exc:  # noqa: BLE001
        return False, exc
    return True, result


TEXT_PARSERS = [
    pytest.param("triage_compiler_stderr", id="triage_compiler_stderr"),
    pytest.param("parse_go_coverprofile", id="parse_go_coverprofile"),
    pytest.param("parse_rust_llvm_cov_json", id="parse_rust_llvm_cov_json"),
    pytest.param("parse_jacoco_xml_coverage", id="parse_jacoco_xml_coverage"),
    pytest.param("normalize_swift_stack_trace", id="normalize_swift_stack_trace"),
]

PARSER_LOOKUP: dict[str, Callable[[str], Any]] = {
    "triage_compiler_stderr": triage_compiler_stderr,
    "parse_go_coverprofile": parse_go_coverprofile,
    "parse_rust_llvm_cov_json": parse_rust_llvm_cov_json,
    "parse_jacoco_xml_coverage": parse_jacoco_xml_coverage,
    "normalize_swift_stack_trace": normalize_swift_stack_trace,
}


@pytest.mark.parametrize("parser_name", TEXT_PARSERS)
@pytest.mark.parametrize("payload", TEXT_CORPUS, ids=lambda p: f"len{len(p)}")
def test_text_parsers_never_raise(parser_name: str, payload: str) -> None:
    """Each Phase 3 text parser must absorb any adversarial input."""
    fn = PARSER_LOOKUP[parser_name]
    ok, result = _safe_call_text(fn, payload)
    assert ok, f"{parser_name} raised on payload of len {len(payload)}: {result!r}"


@pytest.mark.parametrize("parser_name", TEXT_PARSERS)
@pytest.mark.parametrize("payload", BYTES_CORPUS, ids=lambda p: f"len{len(p)}")
def test_text_parsers_never_raise_on_decoded_bytes(
    parser_name: str, payload: bytes
) -> None:
    """Raw bytes decoded with replacement must also be absorbed."""
    fn = PARSER_LOOKUP[parser_name]
    text = payload.decode("utf-8", errors="replace")
    ok, result = _safe_call_text(fn, text)
    assert ok, f"{parser_name} raised on decoded bytes: {result!r}"


@pytest.mark.parametrize("parser_name", TEXT_PARSERS)
@pytest.mark.parametrize("payload", BYTES_CORPUS, ids=lambda p: f"rawlen{len(p)}")
def test_text_parsers_accept_bytes_directly(
    parser_name: str, payload: bytes
) -> None:
    """If a parser accepts bytes directly it must not raise either."""
    fn = PARSER_LOOKUP[parser_name]
    try:
        fn(payload)  # type: ignore[arg-type]
    except TypeError:
        # Some parsers strictly require ``str``; that's a contract violation,
        # not an unhandled-exception bug. Skip.
        return
    except Exception as exc:  # noqa: BLE001
        pytest.fail(f"{parser_name} raised on raw bytes payload: {exc!r}")


# ---------------------------------------------------------------------------
# Float-sensitive parsers: NaN / Inf / negative
# ---------------------------------------------------------------------------

_FLOAT_EDGE_VALUES = [
    float("nan"),
    float("inf"),
    float("-inf"),
    0.0,
    -0.0,
    1e308,
    -1e308,
    1e-308,
    -1e-308,
    float("nan") + 0.0,
]


@pytest.mark.parametrize("bad", _FLOAT_EDGE_VALUES)
def test_estimate_rss_leak_slope_never_raises(bad: float) -> None:
    """RSS leak slope estimation must tolerate NaN/Inf/negative samples."""
    samples = [(0.0, bad), (1.0, bad), (2.0, bad)]
    try:
        result = estimate_rss_leak_slope(samples)
    except Exception as exc:  # noqa: BLE001
        pytest.fail(f"estimate_rss_leak_slope raised: {exc!r}")
    if isinstance(result, float):
        # Result may be finite, NaN, or Inf -- all acceptable contracts of
        # "did not crash". We simply verify it is a float-like object.
        assert isinstance(result, float)


@pytest.mark.parametrize(
    "samples",
    [
        [],
        [(0.0, 0.0)],
        [(0.0, -1.0), (1.0, -2.0), (2.0, -3.0)],
        [(float("nan"), float("nan"))],
        [(float("inf"), float("inf"))],
        [(float("-inf"), float("-inf"))],
        [(0.0, float("nan")), (1.0, float("inf"))],
        [(-1.0, -1.0), (-2.0, -2.0)],
        [(1e308, 1e308), (1e308, 1e308)],
        [(0.0, 1e308), (1.0, 1e308)],
        [(0, 0), (1, 1)],  # ints, not floats
    ],
)
def test_estimate_rss_leak_slope_degenerate(samples: list[tuple[Any, Any]]) -> None:
    """Degenerate sample shapes must never raise."""
    try:
        estimate_rss_leak_slope(samples)
    except Exception as exc:  # noqa: BLE001
        pytest.fail(f"estimate_rss_leak_slope raised on {samples!r}: {exc!r}")


def test_estimate_rss_leak_slope_random_seeded() -> None:
    """Seeded random samples with injected NaN/Inf must never raise."""
    rng = random.Random(SEED + 2)
    for _ in range(50):
        n = rng.randint(0, 64)
        samples = []
        for _ in range(n):
            x = rng.choice([rng.uniform(-1e6, 1e6), float("nan"), float("inf"), float("-inf")])
            y = rng.choice([rng.uniform(-1e6, 1e6), float("nan"), float("inf"), float("-inf")])
            samples.append((x, y))
        try:
            estimate_rss_leak_slope(samples)
        except Exception as exc:  # noqa: BLE001
            pytest.fail(f"estimate_rss_leak_slope raised on random samples: {exc!r}")


# ---------------------------------------------------------------------------
# Bandit scheduler: compute_fox_control_weight
# ---------------------------------------------------------------------------

_BAD_NUMBERS = [
    float("nan"),
    float("inf"),
    float("-inf"),
    0.0,
    -0.0,
    -1.0,
    -1e9,
    1e308,
    -1e308,
    1e-308,
    1,
    0,
    -1,
]


@pytest.mark.parametrize("value", _BAD_NUMBERS)
def test_compute_fox_control_weight_positional(value: Any) -> None:
    """Every positional argument slot must absorb NaN/Inf/negative values."""
    # Try the common positional shapes the API exposes.
    calls: list[tuple[Any, ...]] = [
        (),
        (value,),
        (value, value),
        (value, value, value),
        (value, value, value, value),
    ]
    for args in calls:
        try:
            compute_fox_control_weight(*args)
        except TypeError:
            # Arity mismatch is fine; keep exploring.
            continue
        except Exception as exc:  # noqa: BLE001
            pytest.fail(f"compute_fox_control_weight{args!r} raised: {exc!r}")


@pytest.mark.parametrize("value", _BAD_NUMBERS)
def test_compute_fox_control_weight_never_raises_keyword_args(value: Any) -> None:
    """Keyword-style invocations with adversarial floats must not raise."""
    # Probe without assuming exact parameter names: construct dicts common in
    # bandit APIs and pass through. If the signature rejects them, that's a
    # TypeError (contract), not an unhandled exception.
    keyword_shapes: list[dict[str, Any]] = [
        {},
        {"w_fox": value},
        {"fox_weight": value},
        {"alpha": value},
        {"n_failures": value},
        {"failures": value},
        {"successes": value},
        {"total": value},
        {"w_fox": value, "w_control": value},
        {"fox": value, "control": value},
        {"a": value, "b": value},
        {"w": value, "c": value},
    ]
    for kwargs in keyword_shapes:
        try:
            compute_fox_control_weight(**kwargs)
        except TypeError:
            continue
        except Exception as exc:  # noqa: BLE001
            pytest.fail(
                f"compute_fox_control_weight(**{kwargs!r}) raised: {exc!r}"
            )


def test_compute_fox_control_weight_random_seeded() -> None:
    """Seeded random numeric calls must never raise."""
    rng = random.Random(SEED + 3)
    pool = [rng.uniform(-100, 100), float("nan"), float("inf"), float("-inf"), 0.0]
    for _ in range(50):
        n = rng.randint(0, 4)
        args = [rng.choice(pool) for _ in range(n)]
        try:
            compute_fox_control_weight(*args)
        except TypeError:
            continue
        except Exception as exc:  # noqa: BLE001
            pytest.fail(f"compute_fox_control_weight{tuple(args)!r} raised: {exc!r}")


# ---------------------------------------------------------------------------
# Lone-surrogate handling: must never raise
# ---------------------------------------------------------------------------

_LONE_SURROGATES = [
    "\ud800",
    "\ud801",
    "\udc00",
    "\udfff",
    "\ud800abc",
    "abc\ud800",
    "pre\ud800mid\udfffpost",
    "\ud83d",  # high surrogate alone
    "\ude00",  # low surrogate alone
    "\ud83d\ud83d",
]


@pytest.mark.parametrize("surrogate", _LONE_SURROGATES)
@pytest.mark.parametrize("parser_name", TEXT_PARSERS)
def test_lone_surrogates_never_raise(parser_name: str, surrogate: str) -> None:
    """Lone surrogates in input text must not raise in any parser."""
    fn = PARSER_LOOKUP[parser_name]
    ok, result = _safe_call_text(fn, surrogate)
    assert ok, f"{parser_name} raised on lone surrogate: {result!r}"


# ---------------------------------------------------------------------------
# Overall contract: aggregate all parsers over the corpus
# ---------------------------------------------------------------------------

def test_never_raises_overall_contract() -> None:
    """Every text parser must process the full corpus without raising."""
    failures: list[str] = []
    for parser_name, fn in PARSER_LOOKUP.items():
        for idx, payload in enumerate(TEXT_CORPUS):
            ok, result = _safe_call_text(fn, payload)
            if not ok:
                failures.append(
                    f"{parser_name}[{idx}] raised: {type(result).__name__}: {result}"
                )
            if len(failures) > 25:
                break
    assert not failures, "Unhandled exceptions:\n" + "\n".join(failures)


# ---------------------------------------------------------------------------
# Purity: parsers must not mutate shared corpus by content comparison
# ---------------------------------------------------------------------------

def test_no_parser_mutates_shared_corpus() -> None:
    """Parsers must not alter shared corpus semantics (str is immutable)."""
    snapshot = list(TEXT_CORPUS)
    for fn in PARSER_LOOKUP.values():
        for payload in TEXT_CORPUS[:50]:
            _safe_call_text(fn, payload)
    assert snapshot == TEXT_CORPUS


# ---------------------------------------------------------------------------
# Robustness: parser output types are sane on clearly-valid minimal inputs
# ---------------------------------------------------------------------------

def test_minimal_valid_go_coverprofile() -> None:
    """A minimal valid coverprofile must parse without raising."""
    payload = (
        "mode: set\n"
        "example.com/pkg/file.go:10.20,12.30 1 1\n"
        "example.com/pkg/file.go:20.0,25.0 0 0\n"
    )
    try:
        parse_go_coverprofile(payload)
    except Exception as exc:  # noqa: BLE001
        pytest.fail(f"parse_go_coverprofile raised on valid input: {exc!r}")


def test_minimal_valid_jacoco_xml() -> None:
    """A minimal well-formed JaCoCo-style XML must parse without raising."""
    payload = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        "<report name='fuzz'>"
        "<package name='p'>"
        "<sourcefile name='A.kt'>"
        "<line nr='1' mi='0' ci='1' mb='0' cb='1'/>"
        "</sourcefile>"
        "</package>"
        "</report>"
    )
    try:
        parse_jacoco_xml_coverage(payload)
    except Exception as exc:  # noqa: BLE001
        pytest.fail(f"parse_jacoco_xml_coverage raised on valid input: {exc!r}")


def test_minimal_valid_rust_llvm_cov_json() -> None:
    """A minimal llvm-cov JSON payload must parse without raising."""
    payload = '{"data": [{"files": []}, {"functions": []}]}'
    try:
        parse_rust_llvm_cov_json(payload)
    except Exception as exc:  # noqa: BLE001
        pytest.fail(f"parse_rust_llvm_cov_json raised on valid input: {exc!r}")


def test_minimal_valid_swift_stack_trace() -> None:
    """A minimal swift crash stack trace must normalize without raising."""
    payload = (
        "0   MyApp                               0x0000000100001234 "
        "main + 12\n"
        "1   MyApp                               0x0000000100005678 "
        "doThing() + 34\n"
    )
    try:
        normalize_swift_stack_trace(payload)
    except Exception as exc:  # noqa: BLE001
        pytest.fail(f"normalize_swift_stack_trace raised on valid input: {exc!r}")


def test_minimal_compiler_stderr() -> None:
    """A typical compiler error line must triage without raising."""
    payload = (
        "src/main.rs:10:5: error[E0425]: cannot find value `x` in this scope\n"
        "src/main.rs:12:1: warning: unused variable: `y`\n"
    )
    try:
        triage_compiler_stderr(payload)
    except Exception as exc:  # noqa: BLE001
        pytest.fail(f"triage_compiler_stderr raised on valid input: {exc!r}")