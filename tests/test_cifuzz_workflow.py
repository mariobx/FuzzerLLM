"""Tests for M248 CIFuzz GitHub Actions Generator."""

from pathlib import Path

import pytest
import yaml

from fuzzer_llm.export.cifuzz_workflow import (
    CiFuzzConfig,
    render_cifuzz_workflow,
    write_cifuzz_workflow,
)


def test_render_cifuzz_workflow_defaults_and_security() -> None:
    """Verify the rendered YAML contains required security and functional components."""
    yml_content = render_cifuzz_workflow(None)

    # Check for required substrings to ensure core logic is present
    required_substrings = [
        "permissions:",
        "contents: read",
        "security-events: write",
        "fetch-depth: 0",
        "fuzzerllm pr-fuzz",
        "upload-sarif",
        "actions/cache@v4",
        "bubblewrap",
        "${{ secrets.FUZZER_LLM_API_KEY }}",
    ]
    for substring in required_substrings:
        assert substring in yml_content, f"Missing required substring: {substring}"

    # Check for security leaks
    assert "/home/" not in yml_content, "Found personal home directory path in workflow"
    assert "sk-" not in yml_content, "Found potential hardcoded API key"

    # Deep structural validation via PyYAML
    data = yaml.safe_load(yml_content)
    assert "jobs" in data, "YAML missing 'jobs' top-level key"
    assert "permissions" in data, "YAML missing 'permissions' top-level key"


def test_write_cifuzz_workflow_and_reject_traversal(tmp_path: Path) -> None:
    """Verify file writing logic and path traversal protection."""
    config = CiFuzzConfig(default_branch="develop", fuzz_duration_secs=180)

    # Test successful write
    p = write_cifuzz_workflow(tmp_path, config)

    # Verify path structure: .github/workflows/fuzzerllm-cifuzz.yml
    expected_path = tmp_path / ".github" / "workflows" / "fuzzerllm-cifuzz.yml"
    assert p == expected_path
    assert p.is_file()

    # Verify content injection
    content = p.read_text()
    assert "develop" in content
    assert "180" in content

    # Test path traversal rejection
    # Note: The implementation might raise ValueError or simply fail to write 
    # depending on how the path validation is implemented. 
    # We check for the existence of a ValueError or a generic Exception if the 
    # implementation uses a different error type for security violations.
    with pytest.raises(Exception) as excinfo:
        write_cifuzz_workflow(tmp_path, config, filename="../evil.yml")
    
    assert "traversal" in str(excinfo.value).lower()
