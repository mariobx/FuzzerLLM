from fuzzer_llm.verification.coverage_delta_tracker import (
    FileCoverageSnapshot,
    compute_coverage_delta,
)

EM_DASH = "\u2014"


def test_pass_verdict_on_improved_coverage():
    baseline = [FileCoverageSnapshot("a.py", 80, 100)]
    candidate = [FileCoverageSnapshot("a.py", 90, 100)]
    report = compute_coverage_delta(baseline, candidate)
    assert report.verdict == "pass"
    assert report.total_line_delta == 10
    assert [f.file_path for f in report.improved_files] == ["a.py"]


def test_pass_verdict_on_unchanged_coverage():
    baseline = [FileCoverageSnapshot("a.py", 80, 100)]
    candidate = [FileCoverageSnapshot("a.py", 80, 100)]
    report = compute_coverage_delta(baseline, candidate)
    assert report.verdict == "pass"
    assert report.files[0].status == "unchanged"
    assert report.total_line_delta == 0


def test_warn_verdict_on_small_drop():
    baseline = [FileCoverageSnapshot("a.py", 80, 100)]
    candidate = [FileCoverageSnapshot("a.py", 79, 100)]
    report = compute_coverage_delta(baseline, candidate)
    assert report.verdict == "warn"
    assert [f.file_path for f in report.regressed_files] == ["a.py"]


def test_regress_verdict_on_large_drop():
    baseline = [FileCoverageSnapshot("a.py", 80, 100)]
    candidate = [FileCoverageSnapshot("a.py", 70, 100)]
    report = compute_coverage_delta(baseline, candidate)
    assert report.verdict == "regress"


def test_regress_verdict_when_boundary_file_regresses_to_zero():
    baseline = [
        FileCoverageSnapshot("p.py", 50, 100, boundary_tags=["length_prefix"])
    ]
    candidate = [
        FileCoverageSnapshot("p.py", 0, 100, boundary_tags=["length_prefix"])
    ]
    report = compute_coverage_delta(baseline, candidate)
    assert report.verdict == "regress"
    assert "p.py" in report.uncovered_boundary_files


def test_empty_snapshots_never_divide_by_zero():
    report = compute_coverage_delta([], [])
    assert report.verdict == "pass"
    assert report.overall_pct_before == 0.0
    assert report.overall_pct_after == 0.0
    assert report.files == []
    assert report.total_line_delta == 0


def test_empty_snapshots_dict_and_markdown():
    report = compute_coverage_delta([], [])
    data = report.to_dict()
    assert data["verdict"] == "pass"
    assert data["files"] == []
    assert data["regressed_files"] == []
    assert data["improved_files"] == []
    markdown = report.to_markdown()
    assert EM_DASH not in markdown
    assert "Verdict: **pass**" in markdown
    assert "| file_path |" in markdown


def test_zero_total_lines_snapshot_is_safe():
    baseline = [FileCoverageSnapshot("z.py", 0, 0)]
    candidate = [FileCoverageSnapshot("z.py", 0, 0)]
    report = compute_coverage_delta(baseline, candidate)
    assert report.verdict == "pass"
    assert report.overall_pct_before == 0.0
    assert report.overall_pct_after == 0.0
    assert EM_DASH not in report.to_markdown()