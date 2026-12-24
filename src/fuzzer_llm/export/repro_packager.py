"""Reproducibility and integrity packager for fuzzing bundles."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

CHECKSUMS_FILENAME = "checksums.json"
REPRODUCE_FILENAME = "reproduce.md"
SCHEMA_VERSION = "1.0"
_CHUNK_SIZE = 1 << 20


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(_CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_bundle_checksums(bundle_dir: Path) -> Path:
    """Compute and persist SHA-256 checksums for every file in ``bundle_dir``."""
    bundle_dir = Path(bundle_dir)
    checksums: dict[str, str] = {}
    for path in sorted(p for p in bundle_dir.rglob("*") if p.is_file()):
        if path.name == CHECKSUMS_FILENAME:
            continue
        relative = path.relative_to(bundle_dir).as_posix()
        checksums[relative] = _sha256_file(path)

    payload = {
        "schema_version": SCHEMA_VERSION,
        "file_count": len(checksums),
        "sha256": checksums,
    }
    out_path = bundle_dir / CHECKSUMS_FILENAME
    out_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return out_path


def verify_bundle_checksums(bundle_dir: Path) -> tuple[bool, list[str]]:
    """Verify stored checksums, returning ``(ok, errors)``."""
    bundle_root = Path(bundle_dir).resolve()
    manifest_path = bundle_root / CHECKSUMS_FILENAME
    if not manifest_path.is_file():
        return False, [f"missing manifest: {manifest_path}"]

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return False, [f"invalid manifest JSON: {exc}"]

    expected = manifest.get("sha256")
    if not isinstance(expected, dict):
        return False, ["manifest missing 'sha256' mapping"]

    errors: list[str] = []
    for relative, expected_digest in expected.items():
        rel_path = Path(str(relative))
        if rel_path.is_absolute():
            errors.append(f"invalid path outside bundle: {relative}")
            continue
        target = (bundle_root / rel_path).resolve()
        if not target.is_relative_to(bundle_root) or target == bundle_root:
            errors.append(f"path traversal blocked: {relative}")
            continue
        if not target.is_file():
            errors.append(f"missing file: {relative}")
            continue
        try:
            actual = _sha256_file(target)
        except OSError as exc:
            errors.append(f"unreadable file: {relative} ({exc})")
            continue
        if actual != expected_digest:
            errors.append(f"checksum mismatch: {relative}")

    return len(errors) == 0, errors


def write_reproduce_guide(bundle_dir: Path, target_id: str, language: str, engine: str) -> Path:
    """Write a ``reproduce.md`` guide for reproducing the bundle deterministically."""
    bundle_dir = Path(bundle_dir)
    lines = [
        "# Reproduce",
        "",
        f"- Target: `{target_id}`",
        f"- Language: `{language}`",
        f"- Engine: `{engine}`",
        "",
        "## Overview",
        "",
        ("This bundle contains only statically generated artifacts. No network "
        "access, secrets, or host-specific values are required to reproduce it."),
        "",
        "## Verify integrity",
        "",
        "Confirm the bundle integrity before use:",
        "",
        "```sh",
        "python3 -c 'from pathlib import Path; from fuzzer_llm.export.repro_packager import verify_bundle_checksums; ok, errs = verify_bundle_checksums(Path(\".\")); print(\"OK\" if ok else \"\\n\".join(errs)); raise SystemExit(0 if ok else 1)'",
        "```",
        "",
        "Each entry in `checksums.json` maps a relative path to its SHA-256 digest.",
        "",
        "## Generate",
        "",
        ("Generation is deterministic and offline. Run the build script from the "
        "bundle root:"),
        "",
        "```sh",
        "./build.sh",
        "```",
        "",
        "## Execute",
        "",
        "Run the target in an isolated sandbox:",
        "",
        "```sh",
        "./run.sh",
        "```",
        "",
        ("Never embed secrets, credentials, or personal hostnames in generated "
        "artifacts or this guide."),
        "",
    ]
    out_path = bundle_dir / REPRODUCE_FILENAME
    out_path.write_text("\n".join(lines), encoding="utf-8")
    return out_path
