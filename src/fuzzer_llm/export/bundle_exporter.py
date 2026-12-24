"""Portable multi-language fuzz harness bundle exporter (zero execution)."""

from __future__ import annotations

import contextlib
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

from fuzzer_llm.backends.base import EmittedFile
from fuzzer_llm.export.oss_fuzz_pack import (
    render_dockerfile,
    render_oss_fuzz_build_sh,
    render_project_yaml,
    render_summary_card,
)
from fuzzer_llm.ir.harness_spec import HarnessSpec
from fuzzer_llm.ir.static_checks import StaticAuditReport

_SLUG_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _slugify(target_id: str) -> str:
    return _SLUG_RE.sub("_", target_id).strip("_") or "target"


def _write_bytes_atomic(path: Path, data: bytes, executable: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(dir=path.parent, prefix=".tmp-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp_path, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_path)
        raise
    os.chmod(path, 0o755 if executable else 0o644)


def _write_text_atomic(path: Path, text: str, executable: bool = False) -> None:
    _write_bytes_atomic(path, text.encode("utf-8"), executable=executable)


def _escape_dict_token(tok: str) -> str:
    """Format a token using libFuzzer-compatible dictionary escapes (\\xHH, \\\\, \\\")."""
    out: list[str] = []
    for ch in tok:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif code > 255:
            out.extend(f"\\x{b:02X}" for b in ch.encode("utf-8"))
        elif code < 32 or code >= 127:
            out.append(f"\\x{code:02X}")
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def _safe_rel(bundle_dir: Path, rel_path: str) -> Path:
    base = bundle_dir.resolve()
    rel = Path(rel_path)
    if rel.is_absolute():
        raise ValueError(f"Refusing to write absolute path outside bundle_dir: {rel_path!r}")
    target = (base / rel).resolve()
    if not target.is_relative_to(base) or target == base:
        raise ValueError(f"Refusing to write outside bundle_dir: {rel_path!r}")
    return target


def export_bundle(
    bundle_dir: Path,
    spec: HarnessSpec,
    emitted_files: list[EmittedFile],
    audit_report: StaticAuditReport,
    *,
    symbol_payload: dict[str, Any] | None = None,
    usage_snippets_payload: list[dict[str, Any]] | None = None,
    triage_payload: dict[str, Any] | None = None,
    repair_history: list[dict[str, Any]] | None = None,
    cost_summary: dict[str, Any] | None = None,
    quality_score: dict[str, Any] | None = None,
    oracle_mode: str = "auto",
    constraints_block: str = "",
) -> Path:
    """Write a complete portable harness bundle without executing any generated script."""
    root = bundle_dir.resolve()
    for subdir in ("seeds", "context", "reports", "trajectory"):
        (root / subdir).mkdir(parents=True, exist_ok=True)

    for ef in emitted_files:
        _write_text_atomic(_safe_rel(root, ef.rel_path), ef.content, executable=ef.executable)

    seeds_manifest: list[dict[str, Any]] = []
    for idx, seed in enumerate(spec.seed_inputs):
        if seed.content_hex is not None:
            try:
                raw = bytes.fromhex(seed.content_hex.strip())
            except ValueError:
                continue
            rel = f"seeds/seed_{idx:03d}.bin"
            _write_bytes_atomic(_safe_rel(root, rel), raw)
            seeds_manifest.append(
                {"file": rel, "name": seed.name, "kind": "bin", "size_bytes": len(raw)}
            )
        elif seed.content_utf8 is not None:
            text = seed.content_utf8
            rel = f"seeds/seed_{idx:03d}.txt"
            _write_text_atomic(_safe_rel(root, rel), text)
            seeds_manifest.append(
                {
                    "file": rel,
                    "name": seed.name,
                    "kind": "txt",
                    "size_bytes": len(text.encode("utf-8")),
                }
            )
    _write_text_atomic(
        root / "seeds_manifest.json",
        json.dumps(seeds_manifest, indent=2) + "\n",
    )

    dict_lines = ["# fuzzerllm dictionary"]
    dict_lines.extend(_escape_dict_token(tok) for tok in spec.dict_tokens)
    _write_text_atomic(root / "fuzz.dict", "\n".join(dict_lines) + "\n")

    _write_text_atomic(root / "context" / "symbol.json", json.dumps(symbol_payload or {}, indent=2) + "\n")
    _write_text_atomic(
        root / "context" / "usage_snippets.json",
        json.dumps(usage_snippets_payload or [], indent=2) + "\n",
    )
    _write_text_atomic(
        root / "context" / "triage_decision.json",
        json.dumps(triage_payload or {}, indent=2) + "\n",
    )
    _write_text_atomic(
        root / "reports" / "static_checks.json",
        json.dumps(audit_report.model_dump(mode="json"), indent=2) + "\n",
    )
    _write_text_atomic(
        root / "reports" / "repair_history.json",
        json.dumps(repair_history or [], indent=2) + "\n",
    )
    if quality_score is not None:
        _write_text_atomic(
            root / "reports" / "quality_score.json",
            json.dumps(quality_score, indent=2) + "\n",
        )

    primary_rel = emitted_files[0].rel_path if emitted_files else "harness"
    target_id = spec.target_id
    slug = _slugify(target_id)
    _write_text_atomic(
        root / "oss_fuzz" / "project.yaml",
        render_project_yaml(spec.language),
    )
    _write_text_atomic(
        root / "oss_fuzz" / "Dockerfile",
        render_dockerfile(spec.language, project_name=slug),
    )
    _write_text_atomic(
        root / "oss_fuzz" / "build.sh",
        render_oss_fuzz_build_sh(spec.language, primary_rel, slug),
        executable=True,
    )
    _write_text_atomic(
        root / "reports" / "summary_card.md",
        render_summary_card(
            target_id=target_id,
            language=spec.language,
            engine=spec.engine,
            static_status=audit_report.overall_status,
            oracle_mode=oracle_mode,
            quality_score=quality_score,
            dict_tokens=spec.dict_tokens,
            seed_count=len(spec.seed_inputs),
            constraints_block=constraints_block,
        ),
    )
    quality_score_line = (
        f" | **Quality Score:** {quality_score['total']}/100"
        if isinstance(quality_score, dict) and quality_score.get("total") is not None
        else ""
    )
    target_report = (
        f"# Target Report: `{target_id}`\n\n"
        f"- **Language:** `{spec.language}`\n"
        f"- **Engine:** `{spec.engine}`\n"
        f"- **Overall Static Status:** `{audit_report.overall_status}`\n"
        f"- **Errors:** {audit_report.error_count}\n"
        f"- **Warnings:** {audit_report.warning_count}\n"
        f"- **Skipped Optional Checks:** {audit_report.skipped_count}\n"
        f"- **Emitted Files:** {len(emitted_files)}\n"
        f"- **Seeds:** {len(spec.seed_inputs)}\n"
        f"- **Oracle Mode:** `{oracle_mode}`{quality_score_line}\n\n"
        "## External Run Instructions\n\n"
        "Run these scripts yourself inside your own isolated sandbox:\n\n"
        "```bash\n"
        "./build.sh\n"
        "./run.sh\n"
        "```\n"
    )
    _write_text_atomic(root / "reports" / "target_report.md", target_report)

    trajectory = {
        "schema_version": spec.schema_version,
        "target_id": target_id,
        "language": spec.language,
        "engine": spec.engine,
        "overall_status": audit_report.overall_status,
        "error_count": audit_report.error_count,
        "warning_count": audit_report.warning_count,
        "skipped_count": audit_report.skipped_count,
        "calls_target": audit_report.calls_target,
        "spec_hash": spec.canonical_hash(),
        "spec": spec.model_dump(mode="json"),
        "repair_attempts": len(repair_history or []),
        "cost_summary": cost_summary or {},
        "oracle_mode": oracle_mode,
        "quality_score": quality_score,
    }
    _write_text_atomic(
        root / "trajectory" / f"{slug}_trajectory.json",
        json.dumps(trajectory, indent=2) + "\n",
    )
    return root
