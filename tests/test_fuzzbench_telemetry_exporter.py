"""Deterministic tests for the FuzzBench telemetry exporter."""

import csv
import io
import json

import pytest

from fuzzer_llm.verification.fuzzbench_telemetry_exporter import (
    TrialDataPoint,
    compare_fuzzer_trials,
    compute_vargha_delaney_a12,
    export_fuzzbench_csv,
    mann_whitney_u_test,
)


def test_mann_whitney_and_a12_detect_large_significant_win() -> None:
    scores_a = [500, 520, 510, 530, 515, 525, 505, 540]
    scores_b = [100, 110, 105, 115, 95, 120, 108, 112]

    comp = compare_fuzzer_trials(
        "tlv_parser", "fuzzerllm", scores_a, "baseline", scores_b
    )

    assert comp.statistically_significant is True
    assert comp.p_value < 0.01
    assert comp.a12_effect_size == 1.0
    assert comp.effect_magnitude == "large"
    assert comp.winner == "fuzzerllm"

    serialized = json.dumps(comp.to_dict())
    assert serialized
    assert "fuzzerllm" in comp.to_markdown()


def test_identical_samples_tie_and_no_division_by_zero() -> None:
    scores = [200.0, 200.0, 200.0, 200.0]

    comp = compare_fuzzer_trials(
        "tlv_parser", "fuzzerllm", scores, "baseline", scores
    )

    assert comp.p_value == 1.0
    assert comp.a12_effect_size == 0.5
    assert comp.effect_magnitude == "negligible"
    assert comp.statistically_significant is False
    assert comp.winner == "tie"


def test_fuzzbench_csv_export_valid_and_parsable() -> None:
    points = [
        TrialDataPoint(
            fuzzer="fuzzerllm",
            benchmark="tlv_parser",
            trial_id=1,
            time_secs=12.5,
            edges_covered=340,
            execs_done=1000,
            unique_crashes=2,
        ),
        TrialDataPoint(
            fuzzer="baseline",
            benchmark="tlv_parser",
            trial_id=2,
            time_secs=8.0,
            edges_covered=210,
            execs_done=800,
            unique_crashes=0,
        ),
        TrialDataPoint(
            fuzzer="fuzzerllm",
            benchmark="tlv_parser",
            trial_id=3,
            time_secs=15.25,
            edges_covered=410,
            execs_done=1200,
            unique_crashes=1,
        ),
    ]

    csv_text = export_fuzzbench_csv(points)
    assert csv_text

    reader = csv.DictReader(io.StringIO(csv_text))
    rows = list(reader)
    assert len(rows) == 3

    expected_columns = [
        "fuzzer",
        "benchmark",
        "trial_id",
        "time",
        "edges_covered",
        "execs_done",
        "unique_crashes",
    ]
    assert list(rows[0].keys()) == expected_columns

    assert rows[0]["fuzzer"] == "fuzzerllm"
    assert rows[0]["benchmark"] == "tlv_parser"
    assert rows[0]["trial_id"] == "1"
    assert rows[0]["time"] == "12.5"
    assert rows[0]["edges_covered"] == "340"
    assert rows[0]["execs_done"] == "1000"
    assert rows[0]["unique_crashes"] == "2"

    assert rows[1]["fuzzer"] == "baseline"
    assert rows[1]["trial_id"] == "2"
    assert rows[1]["time"] == "8.0"
    assert rows[1]["edges_covered"] == "210"
    assert rows[1]["execs_done"] == "800"
    assert rows[1]["unique_crashes"] == "0"

    assert rows[2]["fuzzer"] == "fuzzerllm"
    assert rows[2]["trial_id"] == "3"
    assert rows[2]["time"] == "15.25"
    assert rows[2]["edges_covered"] == "410"
    assert rows[2]["execs_done"] == "1200"
    assert rows[2]["unique_crashes"] == "1"

    with pytest.raises(ValueError):
        mann_whitney_u_test([], [1.0])
    with pytest.raises(ValueError):
        compute_vargha_delaney_a12([], [1.0])
