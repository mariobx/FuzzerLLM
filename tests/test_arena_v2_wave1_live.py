"""Wave 1 live backend fidelity tests for Arena v2.

Exercises ``fuzzer_llm.cli.arena_bridge`` and ``fuzzer_llm.arena.arena_cmd``
directly with zero skips.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import typer

from fuzzer_llm.cli import arena_bridge, arena_cmd

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _flatten_targets(targets: object) -> list[str]:
    """Normalize bridge result payloads into strings."""
    if targets is None:
        return []
    if isinstance(targets, dict):
        out: list[str] = []
        for value in targets.values():
            out.extend(_flatten_targets(value))
        return out
    if isinstance(targets, (str, Path)):
        return [str(targets)]
    if isinstance(targets, (list, tuple, set)):
        out = []
        for item in targets:
            out.extend(_flatten_targets(item))
        return out
    # Fallback: objects with a path-like attribute.
    for attr in ("path", "target_path", "file", "name"):
        value = getattr(targets, attr, None)
        if value is not None:
            return [str(value)]
    return [str(targets)]


def _has_target(joined: str, filename: str) -> bool:
    """Return True if a harness is reported either by full name or by stem."""
    return filename in joined or Path(filename).stem in joined


def _resolve_seed(raw: str, corpus: Path) -> Path | None:
    """Map a bridge-reported seed entry to an existing on-disk file, if any.

    Candidates tried in order: the raw path as given, the raw path relative to
    the current working directory, and the basename inside ``corpus``.
    Returns ``None`` when no candidate exists.
    """
    candidate = Path(raw)
    options = [candidate, Path.cwd() / candidate, corpus / candidate.name]
    for option in options:
        if option.is_file():
            return option
    return None


def _call_discover(root: Path) -> list[str]:
    res = arena_bridge.handle_bridge_request(
        {
            "action": "scan_queue_dir",
            "dir_path": str(root),
            "path": str(root),
            "root_path": str(root),
        }
    )
    assert res.get("ok") is True, f"scan_queue_dir failed: {res!r}"
    return _flatten_targets(res.get("items") or res.get("harnesses") or [])


def _call_synthesize(c_file: Path, corpus: Path) -> tuple[bool, list[Path]]:
    before = {p.name for p in corpus.iterdir() if p.is_file()}

    res = arena_bridge.handle_bridge_request(
        {
            "action": "seed_synthesis",
            "engine": "branch_magic",
            "target_id": "demo",
            "source_files": [str(c_file)],
            "corpus_dir": str(corpus),
            "max_seeds": 8,
        }
    )
    assert res.get("ok") is True, f"seed_synthesis failed: {res!r}"

    raw_seeds = res.get("seeds") or res.get("seeds_written") or []
    reported: list[Path] = []
    if not isinstance(raw_seeds, int):
        for entry in _flatten_targets(raw_seeds):
            resolved = _resolve_seed(entry, corpus)
            if resolved is not None:
                reported.append(resolved)

    # Ground truth is what actually landed on disk: prefer reported paths that
    # resolve to real files, otherwise fall back to files newly created in the
    # corpus directory by this call.
    created = sorted(
        p for p in corpus.iterdir() if p.is_file() and p.name not in before
    )
    seeds = reported or created
    assert seeds, f"no seed files produced on disk; bridge response: {res!r}"

    for seed in seeds:
        assert seed.exists(), f"synthesized seed missing on disk: {seed}"
    return True, seeds


# ---------------------------------------------------------------------------
# 1. arena_bridge scan_queue_dir (harness discovery)
# ---------------------------------------------------------------------------


def test_discover_queue_targets_multilang_and_ignores(tmp_path: Path) -> None:
    # Sample harnesses use the standard entry-point signature for each
    # language so they are recognized as fuzz harnesses by content as well
    # as by filename.
    _write(
        tmp_path / "fuzz_c_harness.c",
        "#include <stddef.h>\n#include <stdint.h>\n"
        "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n"
        "    (void)data;\n    (void)size;\n    return 0;\n}\n",
    )
    _write(
        tmp_path / "fuzz_py_harness.py",
        "import atheris\n\n\ndef TestOneInput(data):\n    pass\n",
    )
    _write(
        tmp_path / "parse_fuzz_test.go",
        'package fuzz\n\nimport "testing"\n\n'
        "func FuzzParse(f *testing.F) {\n"
        "\tf.Fuzz(func(t *testing.T, data []byte) {})\n}\n",
    )
    _write(
        tmp_path / "fuzz_targets" / "fuzz_rust.rs",
        "#![no_main]\nuse libfuzzer_sys::fuzz_target;\n\n"
        "fuzz_target!(|data: &[u8]| {});\n",
    )
    _write(tmp_path / "ignored.txt", "ignore me\n")

    # Directories that must be skipped.
    (tmp_path / ".git").mkdir()
    _write(tmp_path / ".git" / "config", "[core]\n")
    (tmp_path / "__pycache__").mkdir()
    _write(tmp_path / "__pycache__" / "mod.cpython-311.pyc", "junk")
    (tmp_path / "target").mkdir()
    _write(tmp_path / "target" / "debug_bin.c", "int main(void) { return 1; }\n")

    targets = _call_discover(tmp_path)
    joined = "\n".join(targets)

    assert len(targets) >= 4, f"expected >=4 targets, got {targets!r}"
    assert _has_target(joined, "fuzz_c_harness.c")
    assert _has_target(joined, "fuzz_py_harness.py")
    assert _has_target(joined, "parse_fuzz_test.go")
    assert _has_target(joined, "fuzz_rust.rs")

    assert ".git" not in joined
    assert "__pycache__" not in joined
    assert "target/debug_bin" not in joined
    assert "ignored.txt" not in joined


# ---------------------------------------------------------------------------
# 2. arena_bridge seed_synthesis
# ---------------------------------------------------------------------------


def test_synthesize_seeds_writes_real_files(tmp_path: Path) -> None:
    c_file = _write(
        tmp_path / "guard.c",
        '#include <string.h>\n'
        "int check(const char *data) {\n"
        '    return memcmp(data, "MAGIC", 5) == 0;\n'
        "}\n",
    )
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    for i in range(3):
        (corpus / f"seed_{i}.bin").write_bytes(b"0" * 10)

    ok, seeds = _call_synthesize(c_file, corpus)

    assert ok is True
    assert len(seeds) >= 1, f"expected >=1 synthesized seed, got {seeds!r}"

    for seed in seeds:
        assert seed.exists(), f"seed does not exist: {seed}"
        assert seed.stat().st_size > 0, f"seed is empty: {seed}"

    # At least one real non-empty file must exist in the corpus directory.
    corpus_files = [p for p in corpus.iterdir() if p.is_file() and p.stat().st_size > 0]
    assert corpus_files, "no non-empty seed files found in corpus dir"


# ---------------------------------------------------------------------------
# 3. arena_cmd.launch_arena_process
# ---------------------------------------------------------------------------


def test_launch_arena_process_dry_run_includes_watch(tmp_path: Path) -> None:
    cmd = arena_cmd.launch_arena_process(
        target_path=tmp_path,
        dangerously_execute_created_code=True,
        dry_run=True,
        watch_dirs=[tmp_path],
    )

    assert isinstance(cmd, list)
    assert all(isinstance(part, str) for part in cmd)
    assert "--dangerously-execute-created-code" in cmd
    assert "--watch" in cmd

    watch_idx = cmd.index("--watch")
    assert watch_idx + 1 < len(cmd)
    assert str(tmp_path) in cmd[watch_idx + 1]


def test_launch_arena_process_live_requires_dangerous_flag(tmp_path: Path) -> None:
    with pytest.raises((ValueError, typer.BadParameter), match="dangerously-execute-created-code"):
        arena_cmd.launch_arena_process(
            target_path=tmp_path,
            dangerously_execute_created_code=False,
            dry_run=False,
        )


# ---------------------------------------------------------------------------
# 4. arena_cmd.parse_duration_secs (no skips)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("10m", 600),
        ("1h", 3600),
        ("30s", 30),
        ("inf", 0),
    ],
)
def test_parse_duration_secs(raw: str, expected: int) -> None:
    parsed = arena_cmd.parse_duration_secs(raw)
    if raw == "inf":
        # Infinite duration is represented as 0 or a very large sentinel.
        assert parsed == 0 or parsed > 10**9
    else:
        assert parsed == expected
