from __future__ import annotations

from pathlib import Path

from fuzzer_llm.verification.harness_audit import BundleAuditResult, audit_bundle


def test_audit_bundle_clean_and_issues(
    tmp_path: Path,
) -> None:
    bundle_dir = tmp_path / "clean_bundle"
    bundle_dir.mkdir()
    (bundle_dir / "fuzz_target.c").write_text(
        "int parse_x(void);\nint LLVMFuzzerTestOneInput(const char *data, size_t size) { return 0; }\n",
        encoding="utf-8",
    )
    oss_fuzz_dir = bundle_dir / "oss_fuzz"
    oss_fuzz_dir.mkdir()
    (oss_fuzz_dir / "project.yaml").write_text(
        "name: clean\nhomepage: https://example.org\nlanguage: c\nmain_repo: https://github.com/org/repo\nprimary_contact: sec@real.org\n",
        encoding="utf-8",
    )
    (oss_fuzz_dir / "Dockerfile").write_text(
        "FROM gcr.io/oss-fuzz-base/base-builder\n"
        "COPY build.sh $SRC/\n"
        "RUN apt-get update && apt-get install -y curl\n",
        encoding="utf-8",
    )
    (oss_fuzz_dir / "build.sh").write_text(
        "#!/bin/bash\n"
        "$CC $CFLAGS -c fuzz_target.c -o fuzz_target.o\n"
        "$CXX $CXXFLAGS $LIB_FUZZING_ENGINE fuzz_target.o -o $OUT/fuzz_target\n",
        encoding="utf-8",
    )
    seeds_dir = bundle_dir / "seeds"
    seeds_dir.mkdir()
    (seeds_dir / "s1").write_bytes(b"hello")

    result: BundleAuditResult = audit_bundle(
        bundle_dir,
        language="c",
        target_callable="parse_x",
    )

    assert result.fake_def_clean is True
    assert result.lifecycle_clean is True
    assert result.oss_fuzz_ready is True
    assert result.seed_count == 1
    assert result.issues == []


def test_audit_bundle_bad_python(
    tmp_path: Path,
) -> None:
    bundle_dir = tmp_path / "bad_bundle"
    bundle_dir.mkdir()
    (bundle_dir / "atheris_harness.py").write_text(
        "def parse_x():\n    pass\n\nimport atheris\n\nif __name__ == '__main__':\n    atheris.Setup([], parse_x)\n    atheris.Fuzz()\n\nopen('a')\n",
        encoding="utf-8",
    )

    result: BundleAuditResult = audit_bundle(
        bundle_dir,
        language="python",
        target_callable="parse_x",
    )

    assert result.fake_def_clean is False
    assert result.lifecycle_clean is False
    assert result.oss_fuzz_ready is False
    assert result.seed_count == 0
    assert any("[fake-def]" in i for i in result.issues)
    assert any("[lifecycle]" in i for i in result.issues)
    assert any("[oss-fuzz]" in i for i in result.issues)
    assert any("[corpus]" in i for i in result.issues)
