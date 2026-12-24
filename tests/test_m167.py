from __future__ import annotations

from pathlib import Path

import pytest

from fuzzer_llm.verification.oss_fuzz_contact import (
    apply_contact_to_run,
    patch_project_yaml_contact,
)


def test_patch_replaces_placeholder_and_auto_ccs(tmp_path: Path) -> None:
    """Tests that patch_project_yaml_contact replaces placeholders and is idempotent."""
    yaml_file = tmp_path / "project.yaml"
    yaml_file.write_text(
        "project_name: test_proj\n"
        "primary_contact: security@example.com\n"
        "auto_ccs: []\n"
    )

    contact = "real@org.io"
    ccs = ["a@org.io", "b@org.io"]

    # First pass: should modify and return True
    result_first = patch_project_yaml_contact(
        yaml_file, primary_contact=contact, auto_ccs=ccs
    )
    assert result_first is True

    content = yaml_file.read_text()
    assert f"primary_contact: {contact}" in content
    # The implementation writes the list directly, which in YAML often results in [a, b]
    # without quotes if no special characters are present, or with quotes if it does.
    # We check for the presence of the elements within the list structure.
    assert "auto_ccs:" in content
    assert "a@org.io" in content
    assert "b@org.io" in content

    # Second pass: should detect no change needed and return False (idempotent)
    result_second = patch_project_yaml_contact(
        yaml_file, primary_contact=contact, auto_ccs=ccs
    )
    assert result_second is False


@pytest.mark.parametrize("invalid_email", ["not-an-email", "bad@org.io\nfoo"])
def test_patch_rejects_invalid_email(tmp_path: Path, invalid_email: str) -> None:
    """Tests that patch_project_yaml_contact raises ValueError for invalid emails."""
    yaml_file = tmp_path / "project.yaml"
    yaml_file.write_text("primary_contact: security@example.com\n")

    with pytest.raises(ValueError):
        patch_project_yaml_contact(yaml_file, primary_contact=invalid_email)


def test_apply_contact_to_run(tmp_path: Path) -> None:
    """Tests that apply_contact_to_run finds and updates multiple bundles."""
    # Create bundle 1
    b1 = tmp_path / "b1" / "oss_fuzz"
    b1.mkdir(parents=True)
    (b1 / "project.yaml").write_text("primary_contact: security@example.com\n")

    # Create bundle 2
    b2 = tmp_path / "b2" / "oss_fuzz"
    b2.mkdir(parents=True)
    (b2 / "project.yaml").write_text("primary_contact: security@example.com\n")

    # Create a non-bundle directory to ensure it's ignored
    other = tmp_path / "other"
    other.mkdir()
    (other / "project.yaml").write_text("primary_contact: security@example.com\n")

    count = apply_contact_to_run(tmp_path, primary_contact="sec@real.org")

    assert count == 2
    assert "primary_contact: sec@real.org" in (b1 / "project.yaml").read_text()
    assert "primary_contact: sec@real.org" in (b2 / "project.yaml").read_text()
    assert "primary_contact: security@example.com" in (other / "project.yaml").read_text()
