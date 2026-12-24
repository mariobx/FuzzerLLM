"""Pytest coverage for corpus deduper, CI templates, LibAFL scaffold, and false-crash guard."""
from __future__ import annotations

import hashlib

import pytest
import yaml

from fuzzer_llm.export.ci_templates import (
    render_github_clusterfuzzlite_yml,
    render_gitlab_ci_fuzz_yml,
    write_ci_pack,
)
from fuzzer_llm.export.libafl_scaffold import (
    render_afl_cmplog_sh,
    render_harness_manifest,
    render_libafl_cargo_toml,
)
from fuzzer_llm.ingestion.corpus_deduper import corpus_stats, dedupe_and_minimize_seeds
from fuzzer_llm.verification.false_crash_guard import (
    FalseCrashRisk,
    check_false_crash_risks,
    is_low_false_crash_risk,
)


def _seed(name: str, text: str) -> dict[str, str]:
    return {"name": name, "content_utf8": text}


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def test_dedupe_exact_sha256():
    seeds = [_seed("a", "hello"), _seed("b", "hello")]
    result = dedupe_and_minimize_seeds(seeds)
    assert len(result) == 1
    assert result[0] == {"name": "a", "content_utf8": "hello"}
    assert "sha256" not in result[0]
    assert "shingles" not in result[0]
    assert "raw" not in result[0]

    # Pre-existing internal keys on input must also be stripped
    dirty = [
        {"name": "d1", "content_utf8": "world", "sha256": _sha256("world"), "shingles": {b"wor"}, "raw": b"world"},
        {"name": "d2", "content_utf8": "world"},
    ]
    cleaned = dedupe_and_minimize_seeds(dirty)
    assert len(cleaned) == 1
    assert "sha256" not in cleaned[0]
    assert "shingles" not in cleaned[0]
    assert "raw" not in cleaned[0]


def test_dedupe_near_duplicate_shingle_filter():
    base = "abcdefghijklmnopx"
    near = "abcdefghijklmnopy"
    seeds = [_seed("base", base), _seed("near", near)]
    result = dedupe_and_minimize_seeds(seeds)
    assert len(result) == 1


def test_dedupe_keeps_distinct_seeds():
    seeds = [_seed("a", "aaaa"), _seed("b", "bbbb"), _seed("c", "cccc")]
    result = dedupe_and_minimize_seeds(seeds)
    assert len(result) == 3


def test_dedupe_max_seeds_cap():
    seeds = [_seed(str(i), f"seed-{i}-xxxxxxxxxx") for i in range(20)]
    result = dedupe_and_minimize_seeds(seeds, max_seeds=5)
    assert len(result) == 5


def test_dedupe_max_bytes_cap():
    seeds = [_seed(str(i), "x" * 4096) for i in range(4)]
    result = dedupe_and_minimize_seeds(seeds, max_bytes=8192)
    total = sum(len(s["content_utf8"]) for s in result)
    assert total <= 8192


def test_corpus_stats():
    seeds = [_seed("a", "ab"), _seed("b", "abcd")]
    stats = corpus_stats(seeds)
    assert stats["count"] == 2
    assert stats["total_bytes"] == 6
    assert stats["max_seed_bytes"] == 4
    assert stats["min_seed_bytes"] == 2


def test_corpus_stats_empty():
    stats = corpus_stats([])
    assert stats == {"count": 0, "total_bytes": 0, "max_seed_bytes": 0, "min_seed_bytes": 0}


def test_render_github_clusterfuzzlite_cpp():
    out = render_github_clusterfuzzlite_yml("cpp")
    data = yaml.safe_load(out)
    assert isinstance(data, dict)
    job = data["jobs"]["clusterfuzzlite"]
    assert job["strategy"]["matrix"]["sanitizer"] == ["address", "undefined"]
    for step in job["steps"]:
        assert step["with"]["language"] == "c++"
        assert step["with"]["sanitizer"] == "${{ matrix.sanitizer }}"
        assert step["with"]["fuzz-seconds"] == 300


def test_render_github_clusterfuzzlite_go_address_only():
    out = render_github_clusterfuzzlite_yml("go")
    data = yaml.safe_load(out)
    assert isinstance(data, dict)
    job = data["jobs"]["clusterfuzzlite"]
    assert job["strategy"]["matrix"]["sanitizer"] == ["address"]
    assert "undefined" not in out
    for step in job["steps"]:
        assert step["with"]["language"] == "go"
        assert step["with"]["sanitizer"] == "${{ matrix.sanitizer }}"


def test_render_gitlab_ci_fuzz_yml():
    out = render_gitlab_ci_fuzz_yml("c", "src/target.c")
    data = yaml.safe_load(out)
    assert isinstance(data, dict)
    image = data["fuzz"]["image"]
    assert "clusterfuzzlite" in image
    assert "@sha256:0000" not in image
    assert "src/target.c" in out


def test_write_ci_pack(tmp_path):
    paths = write_ci_pack(tmp_path, "cpp", "src/target.cpp")
    assert len(paths) == 2
    github, gitlab = paths
    assert github.exists()
    assert github.parent.name == "workflows"
    assert github.parent.parent.name == ".github"
    assert gitlab.exists()
    assert gitlab.name == ".gitlab-ci-fuzz.yml"


def test_render_afl_cmplog_sh():
    out = render_afl_cmplog_sh("src/target.c", "target")
    assert "#!/usr/bin/env bash" in out
    assert "AFL_LLVM_CMPLOG=1" in out
    assert 'TARGET_SRC="src/target.c"' in out
    assert "afl-clang-fast" in out


def test_render_afl_cmplog_sh_cpp():
    out = render_afl_cmplog_sh("src/target.cpp", "target", language="cpp")
    assert "afl-clang-fast++" in out


def test_render_libafl_cargo_toml():
    out = render_libafl_cargo_toml("my_harness", "target")
    assert 'name = "my_harness"' in out
    assert 'libafl = "0.15"' in out
    assert 'path = "src/main.rs"' in out


def test_render_harness_manifest_static_only():
    manifest = render_harness_manifest(
        "t1", "c", "afl", "src/target.c", extra_files=["dict.txt"], oracle_mode="exitcode"
    )
    assert manifest["execution_mode"] == "static_only"
    assert manifest["target_id"] == "t1"
    assert manifest["oracle_mode"] == "exitcode"
    assert manifest["extra_files"] == ["dict.txt"]


def test_render_harness_manifest_default_extra_files():
    manifest = render_harness_manifest("t1", "c", "afl", "src/target.c")
    assert manifest["extra_files"] == []


def test_false_crash_risks_c_unchecked_alloc():
    risks = check_false_crash_risks("c", "int *p = malloc(10);")
    assert any(r.code == "unchecked_alloc" for r in risks)


def test_false_crash_risks_c_uninitialized_struct():
    risks = check_false_crash_risks("c", "struct Foo bar;")
    assert any(r.code == "uninitialized_struct" for r in risks)


def test_false_crash_risks_c_direct_data_index():
    risks = check_false_crash_risks("c", "int x = data[3];")
    assert any(r.code == "direct_data_index" for r in risks)


def test_false_crash_risks_c_raw_const_char_cast():
    risks = check_false_crash_risks("c", "const char *s = (const char *)data;")
    assert any(r.code == "raw_const_char_cast" for r in risks)


def test_false_crash_risks_rust_unwrap_on_input():
    risks = check_false_crash_risks("rust", "let x = input.unwrap();")
    assert any(r.code == "unwrap_on_input" for r in risks)


def test_false_crash_risks_python_broad_except():
    risks = check_false_crash_risks("python", "try:\n    pass\nexcept Exception:\n    pass")
    assert any(r.code == "broad_except" for r in risks)


def test_false_crash_risks_go_ignored_error():
    risks = check_false_crash_risks("go", "_, _ = process(data)")
    assert any(r.code == "ignored_error" for r in risks)


def test_false_crash_risks_js_empty_catch():
    risks = check_false_crash_risks("js", "try {\n} catch (e) {\n}")
    assert any(r.code == "empty_catch" for r in risks)


def test_false_crash_risks_unknown_language():
    assert check_false_crash_risks("cobol", "anything") == []


def test_is_low_false_crash_risk():
    assert is_low_false_crash_risk([]) is True
    assert is_low_false_crash_risk([FalseCrashRisk(code="x", severity="low", message="m")]) is True
    assert is_low_false_crash_risk([FalseCrashRisk(code="x", severity="high", message="m")]) is False


@pytest.mark.parametrize("severity", ["high", "medium", "low"])
def test_false_crash_risk_model_severity(severity: str):
    risk = FalseCrashRisk(code="x", severity=severity, message="m")
    assert risk.severity == severity
