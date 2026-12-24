"""Edge-case and resilience tests for discovery, LLM JSON parsing, and resume.

Covers: broken/non-UTF-8/empty .py files in discover_targets, src/ vs flat
layouts, duplicate names, decorated members, malformed parse_llm_json inputs,
mid-batch halting with CSV + metadata_index.json preservation, and corrupt
manifest / atomic-write resilience.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest

from atheris_llm.cli.resume import (
    _atomic_write_json,
    get_completed_target_ids,
    load_run_manifest,
    save_run_manifest,
)
from atheris_llm.prompt_loader import parse_llm_json
from atheris_llm.target_ingestion.target_discovery import (
    discover_targets,
    infer_source_root_and_module,
)

# ---------------------------------------------------------------------------
# discover_targets: broken files alongside valid ones
# ---------------------------------------------------------------------------


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_syntax_error_file_is_filtered_not_fatal(tmp_path: Path) -> None:
    _write(tmp_path / "broken.py", "def broken(:\n    pass\n")
    _write(tmp_path / "good.py", "def good(x):\n    return x + 1\n")

    candidates, filtered = discover_targets(tmp_path)

    assert [c.name for c in candidates] == ["good"]
    syntax_records = [r for r in filtered if r["reason"].startswith("syntax_error")]
    assert len(syntax_records) == 1
    assert syntax_records[0]["file_path"].endswith("broken.py")
    assert syntax_records[0]["stage"] == "1a"


def test_non_utf8_latin1_file_is_filtered_with_unicode_reason(tmp_path: Path) -> None:
    broken = tmp_path / "latin.py"
    broken.write_bytes(b"def helper():\n    return '\xff\xfe'\n")
    _write(tmp_path / "valid.py", "def ok():\n    return True\n")

    candidates, filtered = discover_targets(tmp_path)

    assert [c.name for c in candidates] == ["ok"]
    decode_records = [r for r in filtered if r["reason"].startswith("unicode_decode_error")]
    assert len(decode_records) == 1
    assert decode_records[0]["file_path"].endswith("latin.py")


def test_empty_python_file_yields_no_targets_and_no_errors(tmp_path: Path) -> None:
    (tmp_path / "empty.py").write_text("", encoding="utf-8")
    _write(tmp_path / "real.py", "def work():\n    return 42\n")

    candidates, filtered = discover_targets(tmp_path)

    assert [c.name for c in candidates] == ["work"]
    assert filtered == []


# ---------------------------------------------------------------------------
# discover_targets: nested src/ layout vs flat layout
# ---------------------------------------------------------------------------


def test_nested_src_layout_uses_src_as_source_root(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    pkg_file = _write(repo / "src" / "pkg" / "mod.py", "def run():\n    return 1\n")

    source_root, module_import = infer_source_root_and_module(pkg_file, repo)

    assert module_import == "pkg.mod"
    assert source_root == str((repo / "src").resolve())


def test_flat_layout_uses_repo_root_as_source_root(tmp_path: Path) -> None:
    repo = tmp_path / "flat"
    pkg_file = _write(repo / "pkg" / "mod.py", "def run():\n    return 1\n")

    source_root, module_import = infer_source_root_and_module(pkg_file, repo)

    assert module_import == "pkg.mod"
    assert source_root == str(repo.resolve())


def test_init_py_under_src_root_resolves_to_package(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    init_file = _write(repo / "src" / "pkg" / "__init__.py", "VALUE = 1\n")

    _source_root, module_import = infer_source_root_and_module(init_file, repo)

    assert module_import == "pkg"


def test_discover_targets_reports_module_import_for_src_layout(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(repo / "src" / "pkg" / "mod.py", "def alpha():\n    return 1\n")

    candidates, _filtered = discover_targets(repo)

    assert len(candidates) == 1
    assert candidates[0].module_import == "pkg.mod"
    assert candidates[0].source_root == str((repo / "src").resolve())


# ---------------------------------------------------------------------------
# discover_targets: duplicate names across modules and decorated members
# ---------------------------------------------------------------------------


def test_duplicate_function_and_method_names_across_three_modules(tmp_path: Path) -> None:
    module_body = (
        "def process(x):\n    return x\n\n\n"
        "class Worker:\n    def process(self):\n        return 2\n"
    )
    for name in ("alpha", "beta", "gamma"):
        _write(tmp_path / f"{name}.py", module_body)

    candidates, filtered = discover_targets(tmp_path)

    target_ids = [c.target_id for c in candidates]
    slugs = [c.slug for c in candidates]
    assert filtered == []
    assert len(target_ids) == 6
    assert len(set(target_ids)) == 6  # zero target_id collisions
    assert len(set(slugs)) == 6  # zero slug collisions
    per_module = {m: sum(1 for c in candidates if c.module_import == m) for m in ("alpha", "beta", "gamma")}
    assert per_module == {"alpha": 2, "beta": 2, "gamma": 2}


def test_staticmethod_classmethod_and_property_are_discovered(tmp_path: Path) -> None:
    _write(
        tmp_path / "decorated.py",
        "class Bag:\n"
        "    @staticmethod\n"
        "    def s_helper(x):\n"
        "        return x\n"
        "\n"
        "    @classmethod\n"
        "    def c_make(cls):\n"
        "        return cls()\n"
        "\n"
        "    @property\n"
        "    def value(self):\n"
        "        return 1\n",
    )

    candidates, _filtered = discover_targets(tmp_path)

    by_name = {c.name: c for c in candidates}
    assert set(by_name) == {"s_helper", "c_make", "value"}
    for candidate in by_name.values():
        assert candidate.entity_type == "method"
        assert candidate.class_name == "Bag"
    assert "@staticmethod" in by_name["s_helper"].signature
    assert "@classmethod" in by_name["c_make"].signature
    assert "@property" in by_name["value"].signature


# ---------------------------------------------------------------------------
# parse_llm_json: malformed LLM outputs
# ---------------------------------------------------------------------------


def test_parse_llm_json_unclosed_think_tag_raises_value_error() -> None:
    tag = "<" + "think>"
    with pytest.raises(ValueError):
        parse_llm_json(tag + " reasoning that trails off with no json at all")


def test_parse_llm_json_deeply_nested_broken_json_raises_value_error_not_recursion() -> None:
    payload = "[" * 50_000 + "]" * 50_000
    with pytest.raises(ValueError):
        parse_llm_json(payload)


def test_parse_llm_json_empty_string_raises_value_error() -> None:
    with pytest.raises(ValueError):
        parse_llm_json("")
    with pytest.raises(ValueError):
        parse_llm_json("   \n\t  ")


def test_parse_llm_json_prose_wrapped_json_extracts_object() -> None:
    raw = "Sure! Here is the result:\n{\"name\": \"x\", \"count\": 3}\nHope that helps."
    result = parse_llm_json(raw)
    assert result == {"name": "x", "count": 3}


def test_parse_llm_json_list_wrapped_single_dict_is_unwrapped() -> None:
    result = parse_llm_json('[{"target_id": "a", "slug": "a_x"}]')
    assert result == {"target_id": "a", "slug": "a_x"}

    multi = parse_llm_json("[1, 2, 3]")
    assert multi == [1, 2, 3]


# ---------------------------------------------------------------------------
# Mid-batch halt: prior CSV rows and metadata_index.json survive
# ---------------------------------------------------------------------------


class CostBudgetExceededError(RuntimeError):
    """Test-local stand-in for the run-budget halt raised mid-batch."""


def _process_batch(repo: Path, halt_after: int) -> None:
    """Simulate a batch loop persisting CSV rows + metadata_index.json."""
    run_dir = repo / "run_1"
    run_dir.mkdir(parents=True, exist_ok=True)
    csv_path = run_dir / "results.csv"
    index_path = run_dir / "metadata_index.json"
    targets = [f"mod:target_{i}" for i in range(5)]
    index: dict[str, dict[str, object]] = {}
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["target_id", "status"])
        writer.writeheader()
        for i, target_id in enumerate(targets):
            if i == halt_after:
                raise CostBudgetExceededError(f"budget exhausted at {target_id}")
            writer.writerow({"target_id": target_id, "status": "completed"})
            handle.flush()
            index[target_id] = {"status": "completed", "slug": f"mod_target_{i}"}
            save_run_manifest(run_dir, {"run": "r", "done": i})
            _atomic_write_json(index_path, index)


def test_mid_batch_halt_preserves_prior_csv_and_metadata_index(tmp_path: Path) -> None:
    repo = tmp_path / "out"
    repo.mkdir()

    with pytest.raises(CostBudgetExceededError):
        _process_batch(repo, halt_after=2)

    run_dir = repo / "run_1"
    csv_path = run_dir / "results.csv"
    index_path = run_dir / "metadata_index.json"

    completed = get_completed_target_ids(csv_path)
    assert completed == {"mod:target_0", "mod:target_1"}

    index = json.loads(index_path.read_text(encoding="utf-8"))
    assert set(index) == {"mod:target_0", "mod:target_1"}

    manifest = load_run_manifest(run_dir)
    assert manifest["done"] == 1

    # Atomic write leaves no stray .tmp files behind.
    assert not (run_dir / "metadata_index.json.tmp").exists()
    assert not (run_dir / "run_manifest.json.tmp").exists()

    # A resumed batch can safely skip the already-completed targets.
    remaining = [t for t in ("mod:target_0", "mod:target_1", "mod:target_2") if t not in completed]
    assert remaining == ["mod:target_2"]


# ---------------------------------------------------------------------------
# Corrupt / partial JSON manifests and atomic write resilience
# ---------------------------------------------------------------------------


def test_load_run_manifest_missing_raises_file_not_found(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_run_manifest(tmp_path)


def test_load_run_manifest_corrupt_json_raises_value_error(tmp_path: Path) -> None:
    (tmp_path / "run_manifest.json").write_text('{"run": "x", BROKEN', encoding="utf-8")
    with pytest.raises(ValueError):
        load_run_manifest(tmp_path)


def test_load_run_manifest_non_object_top_level_raises_value_error(tmp_path: Path) -> None:
    (tmp_path / "run_manifest.json").write_text("[1, 2, 3]", encoding="utf-8")
    with pytest.raises(ValueError):
        load_run_manifest(tmp_path)


def test_partial_manifest_is_replaced_by_atomic_write(tmp_path: Path) -> None:
    manifest_path = tmp_path / "run_manifest.json"
    manifest_path.write_text('{"half": ', encoding="utf-8")  # partial write from a crash

    save_run_manifest(tmp_path, {"run": "fresh", "stage": "1a"})

    reloaded = load_run_manifest(tmp_path)
    assert reloaded == {"run": "fresh", "stage": "1a"}
    assert not manifest_path.with_name("run_manifest.json.tmp").exists()


def test_corrupt_metadata_index_is_atomically_replaced(tmp_path: Path) -> None:
    index_path = tmp_path / "metadata_index.json"
    index_path.write_text("\x00\x01 not-json at all", encoding="utf-8")

    _atomic_write_json(index_path, {"t1": {"status": "completed"}})

    assert json.loads(index_path.read_text(encoding="utf-8")) == {"t1": {"status": "completed"}}
    assert not index_path.with_name("metadata_index.json.tmp").exists()


def test_completed_ids_ignore_failed_and_missing_csv(tmp_path: Path) -> None:
    missing = tmp_path / "absent.csv"
    assert get_completed_target_ids(missing) == set()

    csv_path = tmp_path / "results.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["target_id", "status"])
        writer.writeheader()
        writer.writerow({"target_id": "a:f", "status": "completed"})
        writer.writerow({"target_id": "b:f", "status": "filtered"})
        writer.writerow({"target_id": "c:f", "status": "failed"})
        writer.writerow({"target_id": "", "status": "completed"})

    assert get_completed_target_ids(csv_path) == {"a:f", "b:f"}