"""Offline tests for stage 1a target discovery and the ingestion filters."""

from __future__ import annotations

import ast

from atheris_llm.target_ingestion.smell_filter import compute_maintainability_index
from atheris_llm.target_ingestion.target_discovery import (
    build_context_code,
    discover_targets,
    infer_source_root_and_module,
)
from atheris_llm.target_ingestion.test_filter import is_test_code

TEST_FUNC_SOURCE = "def test_bar():\n    assert 1 == 1\n"


def test_duplicate_function_names_get_distinct_ids_and_slugs(tmp_path):
    (tmp_path / "alpha.py").write_text("def parse():\n    return 1\n", encoding="utf-8")
    (tmp_path / "beta.py").write_text("def parse():\n    return 2\n", encoding="utf-8")

    candidates, _ = discover_targets(tmp_path)

    assert len(candidates) == 2
    ids = {c.target_id for c in candidates}
    slugs = {c.slug for c in candidates}
    assert ids == {"alpha:parse", "beta:parse"}
    assert len(ids) == 2
    assert len(slugs) == 2


def test_infer_source_root_src_layout(tmp_path):
    repo = tmp_path / "repo"
    mod = repo / "src" / "pkg" / "mod.py"
    mod.parent.mkdir(parents=True)
    mod.write_text("X = 1\n", encoding="utf-8")

    source_root, module = infer_source_root_and_module(mod, repo)

    assert source_root == str((repo / "src").resolve())
    assert module == "pkg.mod"


def test_infer_source_root_flat_layout(tmp_path):
    repo = tmp_path / "repo"
    mod = repo / "mod.py"
    mod.parent.mkdir(parents=True)
    mod.write_text("X = 1\n", encoding="utf-8")

    source_root, module = infer_source_root_and_module(mod, repo)

    assert source_root == str(repo.resolve())
    assert module == "mod"


def test_async_function_entity_type(tmp_path):
    (tmp_path / "async_mod.py").write_text(
        "async def fetch(url):\n    return url\n", encoding="utf-8"
    )

    candidates, _ = discover_targets(tmp_path)

    assert len(candidates) == 1
    assert candidates[0].entity_type == "async_function"


def test_class_method_target(tmp_path):
    (tmp_path / "svc.py").write_text(
        "class MyClass:\n    def run(self):\n        return 1\n", encoding="utf-8"
    )

    candidates, _ = discover_targets(tmp_path)

    assert len(candidates) == 1
    cand = candidates[0]
    assert cand.entity_type == "method"
    assert cand.class_name == "MyClass"
    assert "MyClass" in cand.target_id
    assert cand.target_id == "svc:MyClass.run"
    assert "myclass" in cand.slug


def test_build_context_code_includes_imports_constants_and_helpers():
    source = (
        "import os\n"
        "from collections import (\n"
        "    OrderedDict,\n"
        "    defaultdict,\n"
        ")\n"
        "\n"
        "MAX_SIZE = 42\n"
        "\n"
        "\n"
        "def helper(x):\n"
        "    return x + 1\n"
        "\n"
        "\n"
        "def target(data):\n"
        "    return helper(data) + MAX_SIZE\n"
    )
    tree = ast.parse(source)
    node = next(s for s in tree.body if getattr(s, "name", None) == "target")

    context = build_context_code(tree, source, node)

    assert "import os" in context
    assert "from collections import (" in context
    assert "OrderedDict" in context
    assert "MAX_SIZE = 42" in context
    assert "def helper(x):" in context
    assert "def target(data):" in context


def test_test_file_filtered_at_threshold_0_8_kept_at_1_1(tmp_path):
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_foo.py").write_text(TEST_FUNC_SOURCE, encoding="utf-8")

    dropped, _ = discover_targets(tmp_path, test_threshold=0.8)
    assert dropped == []

    kept, _ = discover_targets(tmp_path, test_threshold=1.1)
    assert len(kept) == 1
    assert kept[0].name == "test_bar"

    assert is_test_code(TEST_FUNC_SOURCE, threshold=0.8) is True
    assert is_test_code(TEST_FUNC_SOURCE, threshold=1.1) is False


def test_broken_and_non_utf8_files_recorded_at_stage_1a(tmp_path):
    (tmp_path / "broken.py").write_text("def broken(:\n    pass\n", encoding="utf-8")
    (tmp_path / "latin.py").write_bytes(b"# caf\xe9\nvalue = 1\n")

    candidates, records = discover_targets(tmp_path)

    assert candidates == []
    assert records
    assert all(r["stage"] == "1a" for r in records)
    reasons = [r["reason"] for r in records]
    assert any(r.startswith("syntax_error") for r in reasons)
    assert any(r.startswith("unicode_decode_error") for r in reasons)


def test_branching_function_cyclomatic_complexity(tmp_path):
    source = (
        "def classify(n):\n"
        "    if n > 10:\n"
        "        return 'big'\n"
        "    elif n > 5:\n"
        "        return 'mid'\n"
        "    else:\n"
        "        return 'small'\n"
    )
    (tmp_path / "branchy.py").write_text(source, encoding="utf-8")

    candidates, _ = discover_targets(tmp_path)

    assert len(candidates) == 1
    assert candidates[0].cyclomatic_complexity > 1


def test_is_test_code_out_of_range_thresholds_disabled():
    assert is_test_code(TEST_FUNC_SOURCE, threshold=-0.5) is False
    assert is_test_code(TEST_FUNC_SOURCE, threshold=1.5) is False


def test_compute_maintainability_index_syntax_error_returns_none():
    assert compute_maintainability_index("def f(:\n    pass") is None
    assert compute_maintainability_index("") is None


def test_max_targets_cap(tmp_path):
    for name in ("one", "two", "three"):
        (tmp_path / f"{name}.py").write_text(
            f"def {name}_fn():\n    return 1\n", encoding="utf-8"
        )

    candidates, _ = discover_targets(tmp_path, max_targets=2)

    assert len(candidates) == 2