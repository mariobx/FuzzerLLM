"""M282 Unified Super-Seed Corpus & Dictionary Pipeline.

Composes the FuzzerLLM seed & constraint generators into a single one-call
orchestrator that produces a deduplicated corpus plus a libFuzzer dictionary.
"""
from __future__ import annotations

import hashlib
import shutil
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fuzzer_llm.ingestion.bug_pattern_transfer import (
    export_transfer_seeds,
    scan_and_transfer_patterns,
)
from fuzzer_llm.verification.branch_solver import (
    extract_branch_predicates,
    solve_predicates_to_seeds,
)
from fuzzer_llm.verification.corpus_minimizer import minimize_corpus_offline
from fuzzer_llm.verification.format_seed_bank import (
    detect_formats_for_project,
    export_format_seeds,
)
from fuzzer_llm.verification.grammar_miner import mine_corpus_grammar, synthesize_infilled_seeds

_SOURCE_EXTS = (".c", ".h", ".cc", ".cpp", ".hpp", ".rs", ".go", ".py", ".js", ".ts")
_SKIP_DIRS = {".git", ".venv", "target", "node_modules", "__pycache__"}


def _iter_source_files(root: Path, max_files: int) -> list[Path]:
    found: list[Path] = []
    if root.is_file():
        if root.suffix.lower() in _SOURCE_EXTS:
            found.append(root)
        return found
    for path in sorted(root.rglob("*")):
        if path.is_dir() or path.suffix.lower() not in _SOURCE_EXTS:
            continue
        if any(part in _SKIP_DIRS for part in path.parts):
            continue
        found.append(path)
        if len(found) >= max_files:
            break
    return found


def _escape_dict_token(token: str) -> str:
    return (
        token.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )


def _dedupe_tokens(tokens: list[bytes | str]) -> list[bytes | str]:
    seen: set[bytes | str] = set()
    unique: list[bytes | str] = []
    for tok in tokens:
        if tok not in seen:
            seen.add(tok)
            unique.append(tok)
    return unique


def _write_dictionary(tokens: list[bytes | str], dict_path: Path) -> int:
    lines: list[str] = []
    for index, tok in enumerate(tokens):
        if isinstance(tok, bytes):
            rendered = "".join(f"\\x{byte:02x}" for byte in tok)
        else:
            rendered = _escape_dict_token(tok)
        lines.append(f'tok_{index}="{rendered}"')
    dict_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return len(lines)


def _write_seed_bytes(path: Path, payload: bytes) -> None:
    path.write_bytes(payload)


@dataclass
class SuperCorpusReport:
    source_root: str
    output_dir: str
    dictionary_path: str
    detected_formats: list[str] = field(default_factory=list)
    format_seeds_added: int = 0
    branch_solver_seeds_added: int = 0
    bug_transfer_seeds_added: int = 0
    grammar_seeds_added: int = 0
    raw_seeds_total: int = 0
    minimized_seeds_total: int = 0
    dictionary_tokens: int = 0
    elapsed_secs: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_root": self.source_root,
            "output_dir": self.output_dir,
            "dictionary_path": self.dictionary_path,
            "detected_formats": list(self.detected_formats),
            "format_seeds_added": self.format_seeds_added,
            "branch_solver_seeds_added": self.branch_solver_seeds_added,
            "bug_transfer_seeds_added": self.bug_transfer_seeds_added,
            "grammar_seeds_added": self.grammar_seeds_added,
            "raw_seeds_total": self.raw_seeds_total,
            "minimized_seeds_total": self.minimized_seeds_total,
            "dictionary_tokens": self.dictionary_tokens,
            "elapsed_secs": round(self.elapsed_secs, 6),
        }

    def to_markdown(self) -> str:
        rows = [
            ("Source root", self.source_root),
            ("Output dir", self.output_dir),
            ("Dictionary", self.dictionary_path),
            ("Detected formats", ", ".join(self.detected_formats) or "none"),
            ("Format seeds", str(self.format_seeds_added)),
            ("Branch-solver seeds", str(self.branch_solver_seeds_added)),
            ("Bug-transfer seeds", str(self.bug_transfer_seeds_added)),
            ("Grammar seeds", str(self.grammar_seeds_added)),
            ("Raw seeds total", str(self.raw_seeds_total)),
            ("Minimized seeds total", str(self.minimized_seeds_total)),
            ("Dictionary tokens", str(self.dictionary_tokens)),
            ("Elapsed (s)", f"{self.elapsed_secs:.6f}"),
        ]
        width = max(len(label) for label, _ in rows)
        lines = ["# Super-Seed Corpus Report", ""]
        lines.append(f"| {'Metric':<{width}} | Value |")
        lines.append(f"| {'-' * width} | ----- |")
        for label, value in rows:
            lines.append(f"| {label:<{width}} | {value} |")
        return "\n".join(lines)


def build_super_corpus(
    source_path: Path,
    out_dir: Path,
    *,
    existing_corpus: Path | None = None,
    max_files: int = 120,
    minimize: bool = True,
) -> SuperCorpusReport:
    if not source_path.exists():
        raise FileNotFoundError(f"source path not found: {source_path}")

    scan_root = source_path if source_path.is_dir() else source_path.parent
    staging_dir = out_dir / "_raw_staging"
    corpus_dir = out_dir / "corpus"
    dict_path = out_dir / "fuzzer.dict"

    start = time.perf_counter()
    detected_formats: list[str] = []
    format_seeds_added = 0
    branch_solver_seeds_added = 0
    bug_transfer_seeds_added = 0
    grammar_seeds_added = 0
    tokens: list[bytes | str] = []

    try:
        staging_dir.mkdir(parents=True, exist_ok=True)
        corpus_dir.mkdir(parents=True, exist_ok=True)

        # Step 1: Format Bank
        detected_formats = [
            fmt for fmt in detect_formats_for_project(scan_root, max_files=max_files)
        ]
        if detected_formats:
            written = export_format_seeds(detected_formats, staging_dir)
            format_seeds_added = len(written)

        # Step 2: Branch Solver
        for src in _iter_source_files(source_path, max_files=max_files):
            try:
                text = src.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            lang = src.suffix.lower().lstrip(".")
            preds = extract_branch_predicates(text, language=lang)
            seeds = solve_predicates_to_seeds(preds)
            for seed in seeds:
                _write_seed_bytes(staging_dir / f"{seed.name}.seed", seed.payload)
                branch_solver_seeds_added += 1
            for pred in preds:
                for value in pred.parameters.values():
                    if isinstance(value, (str, bytes)):
                        tokens.append(value)

        # Step 3: Bug-Pattern Transfer
        transfer_report = scan_and_transfer_patterns(
            scan_root, max_files=max_files
        )
        if transfer_report is not None:
            written = export_transfer_seeds(transfer_report, staging_dir)
            bug_transfer_seeds_added = len(written)

        # Step 4: Optional Grammar Miner
        if existing_corpus is not None and existing_corpus.is_dir():
            for existing in existing_corpus.iterdir():
                if existing.is_file():
                    _write_seed_bytes(staging_dir / existing.name, existing.read_bytes())
            grammar = mine_corpus_grammar(existing_corpus)
            infilled_seeds = synthesize_infilled_seeds(grammar)
            for idx, infilled in enumerate(infilled_seeds):
                payload = getattr(infilled, "payload", None)
                if payload is None:
                    payload = getattr(infilled, "data", None)
                if payload is None and isinstance(infilled, bytes):
                    payload = infilled
                if payload is None:
                    continue
                seed_name = getattr(infilled, "name", f"grammar_{idx}")
                _write_seed_bytes(
                    staging_dir / f"{seed_name}.seed", payload
                )
                grammar_seeds_added += 1

        # Step 5: Dictionary Synthesis
        tokens = _dedupe_tokens(tokens)
        dictionary_tokens = _write_dictionary(tokens, dict_path)

        # Step 6: Minimization
        raw_files = [p for p in staging_dir.iterdir() if p.is_file()]
        raw_seeds_total = len(raw_files)
        if minimize and raw_files:
            stats = minimize_corpus_offline(staging_dir, corpus_dir)
            minimized_seeds_total = stats.seeds_after
        else:
            seen_hashes: set[str] = set()
            for path in raw_files:
                digest = hashlib.sha256(path.read_bytes()).hexdigest()
                if digest in seen_hashes:
                    continue
                seen_hashes.add(digest)
                _write_seed_bytes(corpus_dir / path.name, path.read_bytes())
            minimized_seeds_total = len(seen_hashes)
    finally:
        shutil.rmtree(staging_dir, ignore_errors=True)

    return SuperCorpusReport(
        source_root=str(source_path),
        output_dir=str(out_dir),
        dictionary_path=str(dict_path),
        detected_formats=detected_formats,
        format_seeds_added=format_seeds_added,
        branch_solver_seeds_added=branch_solver_seeds_added,
        bug_transfer_seeds_added=bug_transfer_seeds_added,
        grammar_seeds_added=grammar_seeds_added,
        raw_seeds_total=raw_seeds_total,
        minimized_seeds_total=minimized_seeds_total,
        dictionary_tokens=dictionary_tokens,
        elapsed_secs=time.perf_counter() - start,
    )
