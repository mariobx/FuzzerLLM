import json
import subprocess
from pathlib import Path

import pytest

from fuzzer_llm.export.oss_fuzz_dockerfile_synth import (
    OssFuzzProjectSpec,
    list_oss_fuzz_base_images,
    synthesize_oss_fuzz_pack,
)


def test_all_nine_languages_generate_valid_packs_and_write_executable_build_sh(tmp_path: Path):
    languages = ["python", "c", "cpp", "rust", "go", "js", "ts", "kotlin", "swift"]
    assert len(list_oss_fuzz_base_images()) == 9

    for lang in languages:
        spec = OssFuzzProjectSpec(
            project_name=f"demo-{lang}",
            language=lang,  # type: ignore
            repo_url=f"https://github.com/example/{lang}-demo",
            primary_contact="sec@example.com",
            harness_files=("fuzz_target.c",),
        )
        pack = synthesize_oss_fuzz_pack(spec)

        # Assertions on pack content
        assert pack.base_image.startswith("gcr.io/oss-fuzz-base/base-builder")
        assert "FROM " in pack.dockerfile
        assert pack.build_sh.startswith("#!/bin/bash")
        assert "main_repo:" in pack.project_yaml

        # Write to disk
        out = tmp_path / lang
        files = pack.write(out)

        # Assert files exist
        assert files["Dockerfile"].exists()
        assert files["build.sh"].exists()
        assert files["project.yaml"].exists()

        # Assert build.sh is executable
        assert files["build.sh"].stat().st_mode & 0o111 != 0

        # Syntax check build.sh
        subprocess.run(["bash", "-n", str(files["build.sh"])], check=True)

        # Assert JSON serialization
        assert json.dumps(pack.to_dict())


def test_injection_and_traversal_inputs_rejected():
    # Bad project names
    for bad_name in ["../evil", "bad;rm -rf /"]:
        with pytest.raises(ValueError, match="Invalid project_name"):
            synthesize_oss_fuzz_pack(
                OssFuzzProjectSpec(
                    project_name=bad_name,
                    language="c",
                    repo_url="https://github.com/a",
                )
            )

    # Bad repo URLs
    for bad_url in ["http://insecure.com/a", "https://example.com/a;id"]:
        with pytest.raises(ValueError, match="Invalid repo_url"):
            synthesize_oss_fuzz_pack(
                OssFuzzProjectSpec(
                    project_name="ok",
                    language="c",
                    repo_url=bad_url,
                )
            )

    # Bad primary contact
    with pytest.raises(ValueError, match="Invalid primary_contact"):
        synthesize_oss_fuzz_pack(
            OssFuzzProjectSpec(
                project_name="ok",
                language="c",
                repo_url="https://github.com/a",
                primary_contact="not-an-email",
            )
        )

    # Bad apt packages
    with pytest.raises(ValueError, match="Invalid apt package"):
        synthesize_oss_fuzz_pack(
            OssFuzzProjectSpec(
                project_name="ok",
                language="c",
                repo_url="https://github.com/a",
                extra_apt_packages=("libz-dev;curl evil",),
            )
        )

    # Bad harness files (traversal and absolute paths)
    for bad_harness in [("../etc/passwd",), ("/abs/path.c",)]:
        with pytest.raises(ValueError, match="Invalid harness path"):
            synthesize_oss_fuzz_pack(
                OssFuzzProjectSpec(
                    project_name="ok",
                    language="c",
                    repo_url="https://github.com/a",
                    harness_files=bad_harness,
                )
            )
