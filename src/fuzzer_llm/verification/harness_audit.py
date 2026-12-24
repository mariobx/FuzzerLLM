from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from fuzzer_llm.verification.fake_def_guard import check_fake_definitions
from fuzzer_llm.verification.init_sequence_guard import check_lifecycle_hygiene
from fuzzer_llm.verification.oss_fuzz_linter import lint_oss_fuzz_bundle
from fuzzer_llm.verification.seed_quality import evaluate_seed_corpus


@dataclass(frozen=True)
class BundleAuditResult:
    bundle_dir: str
    language: str
    harness_file: str
    fake_def_clean: bool
    lifecycle_clean: bool
    oss_fuzz_ready: bool
    seed_count: int
    avg_seed_entropy: float
    issues: list[str] = field(default_factory=list)


def _locate_harness(bundle_dir: Path) -> Path | None:
    candidates = (
        bundle_dir / "atheris_harness.py",
        bundle_dir / "fuzz_target.c",
        bundle_dir / "fuzz_target.cc",
        bundle_dir / "fuzz_target.js",
        bundle_dir / "fuzz_target.rs",
        bundle_dir / "harness" / "fuzz_target.js",
    )
    for candidate in candidates:
        if candidate.is_file():
            return candidate

    patterns = (
        bundle_dir / "fuzz_*.js",
        bundle_dir / "harness" / "fuzz_*.js",
    )
    for pattern in patterns:
        matches = sorted(pattern.parent.glob(pattern.name))
        if matches:
            return matches[0]
    return None


def audit_bundle(bundle_dir: Path, *, language: str, target_callable: str = "") -> BundleAuditResult:
    """Run combined zero-exec soundness, lifecycle, OSS-Fuzz PR & corpus audit on bundle_dir."""
    bundle_path = bundle_dir.resolve()
    harness_path = _locate_harness(bundle_path)

    harness_name = harness_path.name if harness_path else "unknown"
    code = harness_path.read_text(encoding="utf-8", errors="replace") if harness_path is not None else ""

    fake_rep = check_fake_definitions(language, code, target_callable)
    fake_def_clean = fake_rep.clean
    fake_def_issues = [f"[fake-def] {f.rule}: {f.message}" for f in fake_rep.findings]

    lc_rep = check_lifecycle_hygiene(language, code)
    lifecycle_clean = lc_rep.clean
    lifecycle_issues = [f"[lifecycle] {f.rule}: {f.message}" for f in lc_rep.findings]

    oss_fuzz_ready = lint_oss_fuzz_bundle(bundle_path).ready_for_pr
    oss_fuzz_issues = [
        f"[oss-fuzz] {i.file} ({i.rule}): {i.message}" for i in lint_oss_fuzz_bundle(bundle_path).issues
    ]

    seed_stats = evaluate_seed_corpus(bundle_path)
    seed_count = seed_stats.seed_count
    avg_seed_entropy = seed_stats.avg_entropy
    corpus_issues = ["[corpus] seed corpus is empty"] if seed_count == 0 else []

    issues = fake_def_issues + lifecycle_issues + oss_fuzz_issues + corpus_issues

    return BundleAuditResult(
        bundle_dir=str(bundle_path),
        language=language,
        harness_file=harness_name,
        fake_def_clean=fake_def_clean,
        lifecycle_clean=lifecycle_clean,
        oss_fuzz_ready=oss_fuzz_ready,
        seed_count=seed_count,
        avg_seed_entropy=avg_seed_entropy,
        issues=issues,
    )
