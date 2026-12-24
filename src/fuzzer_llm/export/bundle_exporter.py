from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any

from fuzzer_llm.backends.base import EmittedFile
from fuzzer_llm.ir.harness_spec import HarnessSpec
from fuzzer_llm.ir.static_checks import StaticAuditReport


def _write_text_atomic(path: Path, text: str, executable: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(dir=path.parent, prefix=".tmp-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    if executable:
        os.chmod(path, 0o755)
    else:
        os.chmod(path, 0o644)


def _escape_dict_token(tok: str) -> str:
    out = tok.replace("\\", "\\\\").replace('"', '\\"')
    out = out.replace("\n", "\\n").replace("\t", "\\t")
    return out


def _safe_rel(bundle_dir: Path, rel_path: str) -> Path:
    p = Path(os.path.normpath(os.path.join(bundle_dir, rel_path)))
    if p.is_absolute() or not p.relative_to(bundle_dir):
        raise ValueError(f"refuses to write outside bundle_dir: {rel_path}")
    return p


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
) -> Path:
    bundle_dir = Path(os.path.abspath(bundle_dir))
    (bundle_dir / "seeds").mkdir(parents=True, exist_ok=True)
    (bundle_dir / "context").mkdir(parents=True, exist_ok=True)
    (bundle_dir / "reports").mkdir(parents=True, exist_ok=True)
    (bundle_dir / "trajectory").mkdir(parents=True, exist_ok=True)

    for ef in emitted_files:
        _safe_rel(bundle_dir, ef.rel_path)
        p = _safe_rel(bundle_dir, ef.rel_path)
        _write_text_atomic(p, ef.content, executable=ef.executable)

    for ef in emitted_files:
        if ef.content_hex is not None:
            seed_name = f"seed_{ef.content_hex}"
            _safe_rel(bundle_dir, "seeds/" + seed_name)
            _write_text_atomic(_safe_rel(bundle_dir, "seeds/" + seed_name), seed_name, executable=False)
        if ef.content_utf8 is not None:
            seed_name = f"seed_{ef.content_utf8}"
            _safe_rel(bundle_dir, "seeds/" + seed_name)
            _write_text_atomic(_safe_rel(bundle_dir, "seeds/" + seed_name), seed_name, executable=False)

    if spec.dict_tokens:
        dict_lines = ["# dictionary for the target harness"]
        dict_lines += [_escape_dict_token(tok) for tok in spec.dict_tokens]
        _write_text_atomic(bundle_dir / "fuzz.dict", "\n".join(dict_lines) + "\n")

    _write_text_atomic(
        bundle_dir / "context" / "symbol.json",
        json.dumps(symbol_payload or {}, indent=2) + "\n",
    )
    _write_text_atomic(
        bundle_dir / "context" / "usage_snippets.json",
        json.dumps(usage_snippets_payload or [], indent=2) + "\n",
    )
    _write_text_atomic(
        bundle_dir / "context" / "triage_decision.json",
        json.dumps(triage_payload or {}, indent=2) + "\n",
    )
    _write_text_atomic(
        bundle_dir / "reports" / "static_checks.json",
        json.dumps(audit_report.model_dump(mode="json"), indent=2) + "\n",
    )
    _write_text_atomic(
        bundle_dir / "reports" / "repair_history.json",
        json.dumps(repair_history or [], indent=2) + "\n",
    )

    counts = audit_report.counts
    target_id = audit_report.target_id
    language = spec.language
    engine = spec.fuzzing_engine
    overall_status = audit_report.overall_status

    target_report = f"""# Target report

- target_id: {target_id}
- language: {language}
- engine: {engine}
- overall_status: {overall_status}

## Counts

- emitted_files: {len(emitted_files)}
- emitted_executables: {sum(1 for ef in emitted_files if ef.executable)}
- static_checks_findings: {counts.get("total", 0)}
- repair_history_entries: {len(repair_history or [])}

## How to run

From the bundle root directory:

```
./build.sh
./run.sh
```

Both scripts must be executed externally from this directory.
"""
    _write_text_atomic(bundle_dir / "reports" / "target_report.md", target_report, executable=False)

    trajectory = {
        "target_id": target_id,
        "language": language,
        "engine": engine,
        "overall_status": overall_status,
        "counts": counts,
    }
    _write_text_atomic(
        bundle_dir / "trajectory" / f"{target_id}_trajectory.json",
        json.dumps(trajectory, indent=2) + "\n",
    )

    return bundle_dir
