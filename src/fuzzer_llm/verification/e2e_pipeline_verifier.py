"""M671: End-to-End Offline Fuzzing Artifact Pipeline Verifier."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fuzzer_llm.target_ingestion.build_system_detector import detect_all_build_systems
from fuzzer_llm.target_ingestion.smart_seed_synthesizer import write_seed_pack
from fuzzer_llm.target_ingestion.target_rank_fusion import fuse_repo_target_ranks
from fuzzer_llm.verification.corpus_clusterer import cluster_corpus_dir
from fuzzer_llm.verification.regression_test_gen import generate_regression_test, write_regression_test
from fuzzer_llm.verification.sanitizer_log_parser import parse_sanitizer_log

_DEFAULT_ASAN_LOG = (
    "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010 at pc 0x0000004a3b2f\n"
    "READ of size 1 at 0x602000000010 thread T0\n"
    "    #0 0x4a3b2e in process_input /src/parser.c:142:15\n"
    "    #1 0x4a2f10 in run_fuzz_target /src/fuzz_main.c:55:3\n"
    "    #2 0x7f1234 in __lsan_do_leak_check\n"
    "0x602000000010 is located 0 bytes to the right of 16-byte region\n"
    "allocated by thread T0 here:\n"
    "    #0 0x7f0001 in malloc\n"
    "    #1 0x4a3a00 in alloc_buffer /src/parser.c:88:12\n"
    "SUMMARY: AddressSanitizer: heap-buffer-overflow /src/parser.c:142:15 in process_input\n"
)


@dataclass(frozen=True)
class PipelineStageStatus:
    """Outcome of a single pipeline stage."""

    stage: str
    ok: bool
    summary: str
    metrics: dict[str, object] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        return {
            "stage": self.stage,
            "ok": self.ok,
            "summary": self.summary,
            "metrics": dict(self.metrics),
        }


@dataclass(frozen=True)
class PipelineAuditReport:
    """Aggregated audit report across all pipeline stages."""

    repo_dir: str
    all_passed: bool
    stages_passed: int
    stages_total: int
    stages: tuple[PipelineStageStatus, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, object]:
        return {
            "repo_dir": self.repo_dir,
            "all_passed": self.all_passed,
            "stages_passed": self.stages_passed,
            "stages_total": self.stages_total,
            "stages": [s.to_dict() for s in self.stages],
        }


_TOTAL_STAGES = 6


def _run_stage(
    name: str,
    fn: Any,
) -> PipelineStageStatus:
    """Execute *fn* and capture its result or exception into a status."""
    try:
        return fn()
    except Exception as exc:  # noqa: BLE001
        return PipelineStageStatus(
            stage=name,
            ok=False,
            summary=f"exception: {exc}",
            metrics={"exception_type": type(exc).__name__},
        )


def _stage_build_detection(repo_dir: Path) -> PipelineStageStatus:
    def run() -> PipelineStageStatus:
        systems = detect_all_build_systems(repo_dir)
        names = sorted(str(spec.build_system) for spec in systems)
        return PipelineStageStatus(
            stage="build_detection",
            ok=True,
            summary=f"detected {len(names)} build system(s)",
            metrics={"systems": names, "count": len(names)},
        )

    return _run_stage("build_detection", run)


def _stage_target_rank_fusion(repo_dir: Path, max_files: int) -> PipelineStageStatus:
    def run() -> PipelineStageStatus:
        report = fuse_repo_target_ranks(repo_dir, max_files=max_files, top_k=10)
        files_scanned = report.files_scanned
        ranked = list(report.ranked_targets)
        top = ranked[0] if ranked else None
        top_key = str(top.target_key) if top is not None else ""
        top_score = float(top.rrf_score) if top is not None else 0.0
        return PipelineStageStatus(
            stage="target_rank_fusion",
            ok=True,
            summary=f"scanned {files_scanned} files, top candidate: {top_key!r}",
            metrics={
                "files_scanned": files_scanned,
                "top_candidate": top_key,
                "top_score": top_score,
                "candidate_count": len(ranked),
            },
        )

    return _run_stage("target_rank_fusion", run)


def _stage_seed_pack_synthesis(
    protocol: str,
    work_dir: Path,
) -> PipelineStageStatus:
    def run() -> PipelineStageStatus:
        seeds_dir = work_dir / "seeds"
        manifest = write_seed_pack(protocol, seeds_dir)
        seed_count = int(manifest.seed_count)
        entries = list(manifest.entries)
        manifest_ok = (seeds_dir / "manifest.json").is_file()
        ok = seed_count >= 3 and manifest_ok
        return PipelineStageStatus(
            stage="seed_pack_synthesis",
            ok=ok,
            summary=f"synthesized {seed_count} seeds, manifest={'ok' if manifest_ok else 'MISSING'}",
            metrics={
                "seed_count": seed_count,
                "entry_count": len(entries),
                "manifest_ok": manifest_ok,
            },
        )

    return _run_stage("seed_pack_synthesis", run)


def _stage_corpus_cluster(work_dir: Path) -> PipelineStageStatus:
    def run() -> PipelineStageStatus:
        seeds_dir = work_dir / "seeds"
        report = cluster_corpus_dir(seeds_dir)
        cluster_count = int(report.cluster_count)
        bloat_ratio = float(report.bloat_ratio)
        total_seeds = int(report.total_seeds)
        return PipelineStageStatus(
            stage="corpus_simhash_cluster",
            ok=True,
            summary=f"{cluster_count} cluster(s), bloat ratio {bloat_ratio:.4f}",
            metrics={
                "total_seeds": total_seeds,
                "cluster_count": cluster_count,
                "bloat_ratio": bloat_ratio,
            },
        )

    return _run_stage("corpus_simhash_cluster", run)


def _stage_sanitizer_log_parse(sample_crash_log: str | None) -> PipelineStageStatus:
    def run() -> PipelineStageStatus:
        log_text = sample_crash_log if sample_crash_log is not None else _DEFAULT_ASAN_LOG
        parsed = parse_sanitizer_log(log_text)
        sanitizer = parsed.sanitizer or "unknown"
        signature = parsed.canonical_signature or ""
        ok = sanitizer != "unknown" and bool(signature)
        return PipelineStageStatus(
            stage="sanitizer_log_parse",
            ok=ok,
            summary=f"sanitizer={sanitizer}, signature={signature!r}",
            metrics={
                "sanitizer": sanitizer,
                "error_kind": parsed.error_kind,
                "cwe_id": parsed.cwe_id,
                "canonical_signature": signature,
                "frame_count": len(parsed.frames),
            },
        )

    return _run_stage("sanitizer_log_parse", run)


def _stage_regression_test_gen(
    sample_crash_log: str | None,
    work_dir: Path,
) -> PipelineStageStatus:
    def run() -> PipelineStageStatus:
        log_text = sample_crash_log if sample_crash_log is not None else _DEFAULT_ASAN_LOG
        parsed = parse_sanitizer_log(log_text)

        seeds_dir = work_dir / "seeds"
        payload_bytes = b""
        if seeds_dir.is_dir():
            for child in sorted(seeds_dir.iterdir()):
                if child.is_file() and child.name != "manifest.json":
                    payload_bytes = child.read_bytes()
                    break

        top_frame = parsed.frames[0] if parsed.frames else ""
        crash_dict = {
            "id": "e2e-offline-sample",
            "target_id": "e2e-target",
            "error_kind": parsed.error_kind,
            "top_frame": top_frame,
        }

        spec = generate_regression_test(
            crash_dict,
            payload_bytes,
            language="python",
        )

        out_dir = work_dir / "regressions"
        written_path = write_regression_test(spec, out_dir)
        file_exists = written_path.is_file()

        parses_ok = True
        if not file_exists:
            parses_ok = False
        else:
            try:
                ast.parse(spec.test_code)
            except SyntaxError:
                parses_ok = False

        ok = file_exists and parses_ok
        return PipelineStageStatus(
            stage="regression_test_gen",
            ok=ok,
            summary=f"regression test written={file_exists}, parses_ok={parses_ok}",
            metrics={
                "file_exists": file_exists,
                "path": str(written_path),
                "filename": spec.filename,
                "language": spec.language,
                "parses_ok": parses_ok,
            },
        )

    return _run_stage("regression_test_gen", run)


def verify_offline_e2e_pipeline(
    repo_dir: Path,
    work_dir: Path,
    *,
    protocol: str = "tlv",
    sample_crash_log: str | None = None,
    max_files: int = 80,
) -> PipelineAuditReport:
    """Run the full six-stage offline fuzzing artifact pipeline verification."""
    work_dir.mkdir(parents=True, exist_ok=True)

    stages: list[PipelineStageStatus] = []

    stages.append(_stage_build_detection(repo_dir))
    stages.append(_stage_target_rank_fusion(repo_dir, max_files))
    stages.append(_stage_seed_pack_synthesis(protocol, work_dir))
    stages.append(_stage_corpus_cluster(work_dir))
    stages.append(_stage_sanitizer_log_parse(sample_crash_log))
    stages.append(_stage_regression_test_gen(sample_crash_log, work_dir))

    stages_passed = sum(1 for s in stages if s.ok)
    return PipelineAuditReport(
        repo_dir=str(repo_dir),
        all_passed=(stages_passed == _TOTAL_STAGES),
        stages_passed=stages_passed,
        stages_total=_TOTAL_STAGES,
        stages=tuple(stages),
    )