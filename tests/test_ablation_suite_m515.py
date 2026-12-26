import json
from pathlib import Path

import pytest

# Assuming these functions and classes are available in the test environment
from fuzzer_llm.benchmarks.ablation_suite_m515 import plan_sota_ablation_arms, run_offline_ablation_scorecard


def test_plan_sota_ablation_arms_lists_four_axes() -> None:
    """Tests that plan_sota_ablation_arms defines 4 ablation axes."""
    arms = plan_sota_ablation_arms()
    assert len(arms) == 4

def test_run_offline_ablation_scorecard_writes_json_and_md(tmp_path: Path) -> None:
    """Tests that the scorecard runs and produces valid JSON and MD files."""
    # Setup
    out_dir = tmp_path
    
    # Action
    card = run_offline_ablation_scorecard(out_dir=out_dir)
    
    # Assert Scorecard structure
    assert len(card.arms) == 4
    
    json_path = out_dir / "ablation_scorecard.json"
    md_path = out_dir / "ablation_scorecard.md"

    # Assert file existence
    assert json_path.exists()
    assert md_path.exists()

    # Assert JSON parsability
    try:
        json_content = json_path.read_text()
        card_data = json.loads(json_content)
        assert isinstance(card_data, dict)
    except json.JSONDecodeError as e:
        pytest.fail(f"JSON file corrupted or unreadable: {e}")