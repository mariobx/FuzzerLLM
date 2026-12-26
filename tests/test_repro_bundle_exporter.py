import json
import os
import stat
from pathlib import Path

import pytest

from fuzzer_llm.export.repro_bundle_exporter import (
    CrashBundleSpec,
    export_repro_bundle,
    verify_bundle_checksums,
)

PATCH_DIFF = "--- a/x.c\n+++ b/x.c\n@@ -1 +1 @@\n-a\n+b\n"


def _spec(**overrides) -> CrashBundleSpec:
    base = dict(
        crash_id="crash-0001",
        target_name="heap_buf",
        language="c",
        signature="heap-buffer-overflow in copy_func",
        stack_trace="#0 copy_func x.c:10\n#1 main x.c:20",
        seed_bytes=b"ABCD",
        run_command="./heap_buf seed.bin",
        patch_diff=PATCH_DIFF,
        source_file="x.c",
        line_number=10,
    )
    base.update(overrides)
    return CrashBundleSpec(**base)


def test_export_bundle_full_artifacts(tmp_path: Path) -> None:
    bundle = export_repro_bundle(_spec(), tmp_path)
    bdir = bundle.bundle_dir
    assert bdir.is_dir()

    for name in (
        "minimized_seed.bin",
        "repro.sh",
        "finding.sarif.json",
        "ADVISORY.md",
        "fix.patch",
        "checksums.json",
    ):
        assert (bdir / name).is_file(), f"missing artifact: {name}"

    assert (bdir / "minimized_seed.bin").read_bytes() == b"ABCD"

    repro = bdir / "repro.sh"
    assert stat.S_IMODE(os.stat(repro).st_mode) == 0o644
    assert not (os.stat(repro).st_mode & stat.S_IXUSR)

    sarif = json.loads((bdir / "finding.sarif.json").read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert "sarif-2.1.0" in sarif["$schema"]
    rules = sarif["runs"][0]["tool"]["driver"]["rules"]
    assert rules[0]["id"] == "CWE-122"
    result = sarif["runs"][0]["results"][0]
    props = result["properties"]
    assert "CWE-122" in json.dumps(props)
    assert props.get("cwe_id", "CWE-122") == "CWE-122"

    advisory = (bdir / "ADVISORY.md").read_text(encoding="utf-8")
    assert "\u2014" not in advisory
    assert "CWE-122" in advisory
    assert "CRITICAL" in advisory.upper()

    assert (bdir / "fix.patch").read_text(encoding="utf-8") == PATCH_DIFF

    assert bundle.cwe_id == "CWE-122"
    assert bundle.tier == "CRITICAL"

    ok, problems = verify_bundle_checksums(bdir)
    assert ok is True
    assert problems == []


def test_path_traversal_in_crash_id_stays_in_out_root(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        export_repro_bundle(_spec(crash_id="../../escape"), tmp_path)

    escaped = list(tmp_path.parent.glob("escape*"))
    assert not escaped


def test_bundle_without_patch_diff_sets_patch_file_none(tmp_path: Path) -> None:
    bundle = export_repro_bundle(_spec(patch_diff=""), tmp_path)
    assert bundle.patch_file is None
    assert not (bundle.bundle_dir / "fix.patch").exists()

    ok, problems = verify_bundle_checksums(bundle.bundle_dir)
    assert ok is True
    assert problems == []