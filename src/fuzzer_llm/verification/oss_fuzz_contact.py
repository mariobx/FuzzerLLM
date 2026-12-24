from __future__ import annotations

import re
from pathlib import Path


def _validate_email(email: str) -> None:
    """Validate email format: must contain '@' and no whitespace/newlines."""
    if "@" not in email:
        raise ValueError(f"Invalid email format: '{email}' (missing '@')")
    if any(char.isspace() for char in email):
        raise ValueError(f"Invalid email format: '{email}' (contains whitespace)")


def patch_project_yaml_contact(
    project_yaml: Path,
    *,
    primary_contact: str,
    auto_ccs: list[str] | None = None,
) -> bool:
    """
    Replace placeholder primary_contact (and optional auto_ccs) in project.yaml;
    return True if modified.
    """
    _validate_email(primary_contact)
    if auto_ccs:
        for email in auto_ccs:
            _validate_email(email)

    if not project_yaml.exists():
        return False

    content = project_yaml.read_text()
    original_content = content

    # Regex to find primary_contact key and its value
    # Matches: primary_contact: value (handles single/double quotes or no quotes)
    primary_regex = re.compile(r"^(\s*primary_contact:\s*).*$", re.MULTILINE)
    # Regex to find auto_ccs key and its value (handles list format)
    ccs_regex = re.compile(r"^(\s*auto_ccs:\s*).*$", re.MULTILINE)

    # Update primary_contact
    new_primary_line = f"primary_contact: {primary_contact}"
    if primary_regex.search(content):
        content = primary_regex.sub(r"\1" + primary_contact, content)
    else:
        # If not found, append to the end of the file (assuming valid YAML structure)
        content = content.rstrip() + f"\n{new_primary_line}\n"

    # Update auto_ccs if provided
    if auto_ccs is not None:
        # Format list as YAML: [email1, email2]
        ccs_value = f"[{', '.join(auto_ccs)}]"
        new_ccs_line = f"auto_ccs: {ccs_value}"
        if ccs_regex.search(content):
            content = ccs_regex.sub(r"\1" + ccs_value, content)
        else:
            content = content.rstrip() + f"\n{new_ccs_line}\n"

    if content != original_content:
        project_yaml.write_text(content)
        return True

    return False


def apply_contact_to_run(
    run_dir: Path,
    *,
    primary_contact: str,
    auto_ccs: list[str] | None = None,
) -> int:
    """
    Apply primary_contact across all */oss_fuzz/project.yaml under run_dir;
    return count updated.
    """
    updated_count = 0
    # Search for any directory ending in oss_fuzz containing project.yaml
    # Pattern: run_dir/**/oss_fuzz/project.yaml
    for yaml_path in run_dir.glob("**/oss_fuzz/project.yaml"):
        if patch_project_yaml_contact(
            yaml_path, primary_contact=primary_contact, auto_ccs=auto_ccs
        ):
            updated_count += 1

    return updated_count
