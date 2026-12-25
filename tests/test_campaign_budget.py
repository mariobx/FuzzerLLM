import json

import pytest

from fuzzer_llm.verification.campaign_budget import estimate_campaign_budget


def test_estimate_campaign_budget_multi_language_and_conflict_warning():
    """
    Tests budget estimation with multiple languages and a sanitizer conflict.
    Target 1: C (asan, ubsan), 4 workers, 24h
    Target 2: Python (none), 2 workers, 12h
    Target 3: C++ (asan, msan), 2 workers, 24h -> Conflict: asan and msan cannot coexist.
    """
    targets = [
        {
            "target_name": "c_target",
            "language": "c",
            "sanitizers": ["asan", "ubsan"],
            "workers": 4,
            "duration_hours": 24.0
        },
        {
            "target_name": "python_target",
            "language": "python",
            "sanitizers": [],
            "workers": 2,
            "duration_hours": 12.0
        },
        {
            "target_name": "cpp_target",
            "language": "cpp",
            "sanitizers": ["asan", "msan"],
            "workers": 2,
            "duration_hours": 24.0
        }
    ]

    rep = estimate_campaign_budget("nightly", targets)

    # Assertions for counts and totals
    assert rep.target_count == 3
    assert rep.total_workers == 8
    
    # Expected CPU hours: (4*24) + (2*12) + (2*24) = 96 + 24 + 48 = 168
    expected_cpu_hours = (4 * 24.0) + (2 * 12.0) + (2 * 24.0)
    assert rep.total_cpu_hours == pytest.approx(expected_cpu_hours)
    
    assert rep.total_estimated_execs > 0
    
    # Spot pricing should be lower than on-demand due to spot_discount
    assert rep.estimated_cloud_spot_usd < rep.estimated_cloud_ondemand_usd
    
    # Check for conflict warning (asan + msan)
    assert len(rep.warnings) >= 1
    
    # Check serialization and formatting
    rep_dict = rep.to_dict()
    assert isinstance(json.dumps(rep_dict), str)
    
    markdown_output = rep.to_markdown()
    assert "|" in markdown_output

def test_empty_targets_safe():
    """
    Tests that passing an empty list of targets returns a valid report with zeroed values.
    """
    rep = estimate_campaign_budget("empty", [])

    assert rep.target_count == 0
    assert rep.total_workers == 0
    assert rep.total_cpu_hours == 0.0
    assert rep.total_estimated_execs == 0
    assert rep.total_peak_ram_gb == 0.0
    assert rep.estimated_local_energy_usd == 0.0
    assert rep.estimated_cloud_ondemand_usd == 0.0
    assert rep.estimated_cloud_spot_usd == 0.0
    assert len(rep.lines) == 0
    assert len(rep.warnings) == 0

    # Ensure dict and markdown are still valid
    rep_dict = rep.to_dict()
    assert isinstance(rep_dict, dict)
    assert rep_dict["campaign_name"] == "empty"
    
    markdown_output = rep.to_markdown()
    assert isinstance(markdown_output, str)
