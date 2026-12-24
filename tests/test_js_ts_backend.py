"""Tests for M19 JS/TS Jazzer.js static-only backends (8 rules, node --check, graceful tsc skip)."""

from __future__ import annotations

from pathlib import Path

from fuzzer_llm.backends.js_ts import JS_VALID_FDP_METHODS, JsFuzzBackend, TsFuzzBackend
from fuzzer_llm.ir import HarnessSpec
from fuzzer_llm.verification import verify_spec_statically


def _js_spec(**overrides: object) -> HarnessSpec:
    data: dict[str, object] = {
        "target_id": "js:query.js:parseQuery:1",
        "language": "js",
        "engine": "jazzer-js",
        "target_import_or_header": "./query",
        "target_callable": "parseQuery",
        "harness_body": 'if (data.length > 4096) return;\nconst raw = data.toString("utf-8");\nparseQuery(raw);\n',
    }
    data.update(overrides)
    return HarnessSpec(**data)  # type: ignore[arg-type]


def _ts_spec(**overrides: object) -> HarnessSpec:
    data: dict[str, object] = {
        "target_id": "ts:header.ts:decodeHeader:1",
        "language": "ts",
        "engine": "jazzer-js",
        "target_import_or_header": "./header",
        "target_callable": "decodeHeader",
        "harness_body": 'if (data.length > 4096) return;\nconst raw = data.toString("utf-8");\ndecodeHeader(raw);\n',
    }
    data.update(overrides)
    return HarnessSpec(**data)  # type: ignore[arg-type]


def test_js_and_ts_emission_and_static_checks(tmp_path: Path) -> None:
    assert {"consumeIntegral", "consumeIntegralInRange", "consumeString", "consumeBoolean"} <= JS_VALID_FDP_METHODS
    js_backend = JsFuzzBackend()
    ts_backend = TsFuzzBackend()

    em1, rep1 = verify_spec_statically(js_backend, _js_spec(), None, [], tmp_path)
    em2, _ = verify_spec_statically(js_backend, _js_spec(), None, [], tmp_path)
    assert [e.content for e in em1] == [e.content for e in em2]
    assert rep1.overall_status in ("CLEAN", "WARNING_ONLY")
    assert rep1.error_count == 0
    assert any(e.rel_path == "package.fuzz.json" for e in em1)

    em_ts, rep_ts = verify_spec_statically(ts_backend, _ts_spec(), None, [], tmp_path)
    assert rep_ts.overall_status in ("CLEAN", "WARNING_ONLY")
    assert rep_ts.error_count == 0
    assert any(e.rel_path.endswith(".ts") for e in em_ts)


def test_js_ts_validator_catches_all_rules() -> None:
    js_backend = JsFuzzBackend()
    bad = _js_spec(
        strategy="async_coroutine",
        harness_body=(
            'eval("1");\n'
            "try { fdp.unknownMethod(); } catch (e) {}\n"
            "parseQuery('static');\n"
        ),
    )
    codes = {i.code for s in js_backend.validate_spec(bad).steps for i in s.issues}
    assert "forbidden_construct" in codes
    assert "swallowed_catch" in codes
    assert "invalid_fdp_method" in codes
    assert "async_unawaited" in codes

    no_target = js_backend.validate_spec(_js_spec(harness_body="const x = data.length;\n"))
    assert any(i.code == "target_not_called" for s in no_target.steps for i in s.issues)
    ignored = js_backend.validate_spec(_js_spec(harness_body="parseQuery('x');\n"))
    assert any(i.code == "input_ignored" for s in ignored.steps for i in s.issues)
