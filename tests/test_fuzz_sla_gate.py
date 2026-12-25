import json

from fuzzer_llm.verification.fuzz_sla_gate import (
    FuzzSlaMetrics,
    FuzzSlaReport,
    evaluate_fuzz_sla,
)


def test_sla_pass_warn_and_block_release_verdicts() -> None:
    # Clean campaign meeting all thresholds -> PASS.
    clean_metrics = FuzzSlaMetrics(
        campaign_name="clean",
        total_execs=100_000,
        coverage_pct=80.0,
        open_exploitable=0,
        open_probably_exploitable=0,
        regressed_crashes=0,
        false_crash_rate_pct=5.0,
        stability_pct=98.0,
    )
    clean_report = evaluate_fuzz_sla(clean_metrics)
    assert isinstance(clean_report, FuzzSlaReport)
    assert clean_report.verdict == "PASS"
    assert clean_report.recommended_exit_code == 0
    assert clean_report.blocking_reasons == []

    # Low coverage and high false crash rate, but no exploitable bugs -> WARN.
    warn_metrics = FuzzSlaMetrics(
        campaign_name="warn",
        total_execs=100_000,
        coverage_pct=30.0,
        open_exploitable=0,
        open_probably_exploitable=0,
        regressed_crashes=0,
        false_crash_rate_pct=35.0,
        stability_pct=98.0,
    )
    warn_report = evaluate_fuzz_sla(warn_metrics)
    assert warn_report.verdict == "WARN"
    assert warn_report.recommended_exit_code == 0
    assert len(warn_report.warnings) >= 2

    # Exploitable bug present -> BLOCK_RELEASE.
    exploitable_report = evaluate_fuzz_sla(
        FuzzSlaMetrics(
            campaign_name="exploitable",
            total_execs=100_000,
            coverage_pct=80.0,
            open_exploitable=1,
            open_probably_exploitable=0,
            regressed_crashes=0,
            false_crash_rate_pct=5.0,
            stability_pct=98.0,
        )
    )
    assert exploitable_report.verdict == "BLOCK_RELEASE"
    assert exploitable_report.recommended_exit_code == 1
    assert len(exploitable_report.blocking_reasons) >= 1

    # Regressed crash present -> BLOCK_RELEASE.
    regressed_report = evaluate_fuzz_sla(
        FuzzSlaMetrics(
            campaign_name="regressed",
            total_execs=100_000,
            coverage_pct=80.0,
            open_exploitable=0,
            open_probably_exploitable=0,
            regressed_crashes=1,
            false_crash_rate_pct=5.0,
            stability_pct=98.0,
        )
    )
    assert regressed_report.verdict == "BLOCK_RELEASE"
    assert regressed_report.recommended_exit_code == 1
    assert len(regressed_report.blocking_reasons) >= 1

    # Serialization contract holds across reports.
    for report in (clean_report, warn_report, exploitable_report, regressed_report):
        json.dumps(report.to_dict())
        assert "|" in report.to_markdown()
