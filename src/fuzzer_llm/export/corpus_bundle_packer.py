"""Security-hardened corpus & PoV bundle packer/unpacker with SHA-256 integrity verification."""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import io
import json
import os
import tarfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

__all__ = [
    "BundleManifest",
    "pack_corpus_bundle",
    "unpack_corpus_bundle_safely",
]

MANIFEST_FILENAME = "manifest.json"
SEEDS_DIRNAME = "seeds"

DEFAULT_MAX_FILES = 5000
DEFAULT_MAX_TOTAL_BYTES = 100 * 1024 * 1024


def _sha256_bytes(data: bytes) -> str:
    """Compute SHA-256 hex digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    """Compute SHA-256 hex digest of a file's contents."""
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(chunk_size), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def _is_hidden(name: str) -> bool:
    """Return True if the path component starts with a dot."""
    return name.startswith(".")


def _validate_member_name(name: str) -> None:
    """Validate a tar member name for safety against path traversal."""
    if not name:
        raise ValueError("tar member has empty name")
    if "\x00" in name:
        raise ValueError(f"tar member name contains NUL byte: {name!r}")
    if name.startswith("/"):
        raise ValueError(f"tar member has absolute path: {name!r}")
    # Reject Windows drive letters (e.g. "C:...")
    if len(name) >= 2 and name[1] == ":" and name[0].isalpha():
        raise ValueError(f"tar member has Windows drive path: {name!r}")
    # Reject any ".." path segment
    parts = name.replace("\\", "/").split("/")
    if ".." in parts:
        raise ValueError(f"tar member contains '..' path segment: {name!r}")


def _iter_source_files(
    source_dir: Path, max_files: int
) -> Iterator[tuple[Path, str]]:
    """Yield (absolute_path, safe_relative_name) for each valid source file.

    Only regular, non-hidden files are included. Symlinks are skipped.
    """
    count = 0
    for root, dirs, files in os.walk(source_dir):
        # Prune hidden directories in-place to avoid descending into them.
        dirs[:] = [d for d in dirs if not _is_hidden(d)]
        for filename in files:
            if _is_hidden(filename):
                continue
            abs_path = Path(root) / filename
            # Skip symlinks explicitly.
            if abs_path.is_symlink():
                continue
            # Skip non-regular files.
            if not abs_path.is_file():
                continue
            rel_path = abs_path.relative_to(source_dir)
            safe_name = SEEDS_DIRNAME + "/" + "/".join(rel_path.parts)
            yield abs_path, safe_name
            count += 1
            if count >= max_files:
                raise ValueError(
                    f"source directory exceeds max_files ({max_files})"
                )


@dataclass(frozen=True)
class BundleManifest:
    """Immutable manifest describing a corpus bundle."""

    bundle_name: str
    file_count: int
    total_bytes: int
    sha256_by_file: dict[str, str] = field(default_factory=dict)
    bundle_sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize the manifest to a plain dict."""
        return {
            "bundle_name": self.bundle_name,
            "file_count": self.file_count,
            "total_bytes": self.total_bytes,
            "sha256_by_file": dict(self.sha256_by_file),
            "bundle_sha256": self.bundle_sha256,
        }


def _build_manifest(
    source_dir: Path,
    bundle_name: str,
    max_files: int,
    max_total_bytes: int,
) -> tuple[BundleManifest, dict[str, tuple[Path, str, int]]]:
    """Walk source files, compute per-file hashes, and build a manifest.

    Returns the manifest and a mapping of safe_name -> (abs_path, name, size).
    """
    sha256_by_file: dict[str, str] = {}
    file_entries: dict[str, tuple[Path, str, int]] = {}
    total_bytes = 0
    count = 0

    for abs_path, safe_name in _iter_source_files(source_dir, max_files):
        file_size = abs_path.stat().st_size
        if total_bytes + file_size > max_total_bytes:
            raise ValueError(
                f"total size exceeds max_total_bytes ({max_total_bytes})"
            )
        digest = _sha256_file(abs_path)
        sha256_by_file[safe_name] = digest
        file_entries[safe_name] = (abs_path, safe_name, file_size)
        total_bytes += file_size
        count += 1

    manifest = BundleManifest(
        bundle_name=bundle_name,
        file_count=count,
        total_bytes=total_bytes,
        sha256_by_file=sha256_by_file,
    )
    return manifest, file_entries


def pack_corpus_bundle(
    source_dir: Path,
    out_archive: Path,
    *,
    bundle_name: str = "corpus",
    max_files: int = DEFAULT_MAX_FILES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
) -> BundleManifest:
    """Pack a corpus directory into a secure .tar.gz bundle.

    Embeds a deterministic manifest.json alongside seeds/<safe_rel_path>
    entries. Computes the overall SHA-256 of the written archive.
    """
    source_dir = Path(source_dir)
    if not source_dir.is_dir():
        raise ValueError(f"source directory does not exist: {source_dir!r}")

    manifest, file_entries = _build_manifest(
        source_dir, bundle_name, max_files, max_total_bytes
    )

    out_archive = Path(out_archive)
    out_archive.parent.mkdir(parents=True, exist_ok=True)

    manifest_bytes = json.dumps(
        manifest.to_dict(), sort_keys=True, indent=2, ensure_ascii=False
    ).encode("utf-8")

    # Write the archive with deterministic settings for reproducibility.
    with out_archive.open("wb") as raw, tarfile.open(fileobj=raw, mode="w:gz") as tar:
        # Add the manifest first.
        manifest_info = tarfile.TarInfo(name=MANIFEST_FILENAME)
        manifest_info.size = len(manifest_bytes)
        manifest_info.mtime = 0
        manifest_info.mode = 0o644
        tar.addfile(manifest_info, io.BytesIO(manifest_bytes))

        # Add each seed file.
        for _safe_name, (abs_path, name, size) in sorted(
            file_entries.items()
        ):
            info = tarfile.TarInfo(name=name)
            info.size = size
            info.mtime = 0
            info.mode = 0o644
            # Guard against symlinks at pack time.
            if abs_path.is_symlink():
                raise ValueError(
                    f"source path is a symlink: {abs_path!r}"
                )
            with abs_path.open("rb") as fh:
                tar.addfile(info, fh)

    # Compute overall SHA-256 of the written archive.
    bundle_sha256 = _sha256_file(out_archive)
    return dataclasses.replace(manifest, bundle_sha256=bundle_sha256)


def _extract_member_safely(
    tar: tarfile.TarFile,
    member: tarfile.TarInfo,
    dest_root: Path,
    max_files: int,
    max_total_bytes: int,
    extracted_count: list[int],
    extracted_bytes: list[int],
) -> None:
    """Validate and extract a single tar member safely."""
    # Enforce file count cap.
    if extracted_count[0] >= max_files:
        raise ValueError(f"archive exceeds max_files ({max_files})")

    # Reject symlinks and hardlinks.
    if member.issym() or member.islnk():
        raise ValueError(
            f"archive contains symlink/hardlink member: {member.name!r}"
        )

    # Reject devices, FIFOs, and other non-regular/non-directory entries.
    if not member.isfile() and not member.isdir():
        raise ValueError(f"archive contains non-file member: {member.name!r}")

    # Validate the member name for path traversal safety.
    _validate_member_name(member.name)

    # Resolve the target path inside dest_root.
    target = (dest_root / member.name)
    target_resolved = target.resolve()
    dest_root_resolved = dest_root.resolve()
    if not target_resolved.is_relative_to(dest_root_resolved):
        raise ValueError(
            f"resolved path escapes destination: {member.name!r}"
        )

    if member.isdir():
        target_resolved.mkdir(parents=True, exist_ok=True)
        return

    # Enforce byte cap before writing.
    if extracted_bytes[0] + member.size > max_total_bytes:
        raise ValueError(
            f"cumulative size exceeds max_total_bytes ({max_total_bytes})"
        )

    # Ensure parent directory exists.
    target_resolved.parent.mkdir(parents=True, exist_ok=True)

    # Extract the file content safely.
    src = tar.extractfile(member)
    if src is None:
        raise ValueError(f"cannot extract file member: {member.name!r}")

    with target_resolved.open("wb") as out_fh:
        while True:
            chunk = src.read(1024 * 1024)
            if not chunk:
                break
            out_fh.write(chunk)

    extracted_count[0] += 1
    extracted_bytes[0] += member.size


def unpack_corpus_bundle_safely(
    archive_path: Path,
    dest_dir: Path,
    *,
    expected_sha256: str | None = None,
    max_files: int = DEFAULT_MAX_FILES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
) -> BundleManifest:
    """Safely unpack a corpus bundle with integrity and extraction defenses.

    Raises ValueError on any security violation BEFORE writing malicious files.
    """
    archive_path = Path(archive_path)
    if not archive_path.is_file():
        raise ValueError(f"archive does not exist: {archive_path!r}")

    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_root = dest_dir.resolve()

    # SECURITY CHECK 1: Verify overall archive SHA-256 if expected is provided.
    actual_bundle_sha256 = _sha256_file(archive_path)
    if expected_sha256 is not None and not hmac.compare_digest(
        actual_bundle_sha256.lower(), expected_sha256.lower()
    ):
        raise ValueError(
            "archive SHA-256 mismatch: possible tampering "
            f"(expected={expected_sha256}, actual={actual_bundle_sha256})"
        )

    # Open the archive read-only.
    with tarfile.open(archive_path, mode="r:gz") as tar:
        # SECURITY CHECK 2: Inspect EVERY member before extracting any.
        members = list(tar.getmembers())

        # Enforce max_files on the raw member list first.
        if len(members) > max_files:
            raise ValueError(
                f"archive member count exceeds max_files ({max_files})"
            )

        # Validate all members up-front (before writing anything).
        for member in members:
            if member.issym() or member.islnk():
                raise ValueError(
                    f"archive contains symlink/hardlink member: {member.name!r}"
                )
            if not member.isfile() and not member.isdir():
                raise ValueError(
                    f"archive contains non-file member: {member.name!r}"
                )
            _validate_member_name(member.name)

            target = (dest_root / member.name).resolve()
            if not target.is_relative_to(dest_root):
                raise ValueError(
                    f"resolved path escapes destination: {member.name!r}"
                )

        # Compute cumulative size to enforce byte cap.
        total_member_bytes = sum(m.size for m in members if m.isfile())
        if total_member_bytes > max_total_bytes:
            raise ValueError(
                f"cumulative size exceeds max_total_bytes ({max_total_bytes})"
            )

        # Locate the manifest member.
        manifest_member = None
        for member in members:
            if member.name == MANIFEST_FILENAME:
                manifest_member = member
                break

        # Parse the manifest if present.
        manifest: BundleManifest | None = None
        expected_sha256_by_file: dict[str, str] = {}
        if manifest_member is not None:
            src = tar.extractfile(manifest_member)
            if src is None:
                raise ValueError("manifest member is unreadable")
            manifest_data = src.read()
            try:
                manifest_obj = json.loads(manifest_data.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ValueError(f"invalid manifest.json: {exc}") from exc
            manifest = BundleManifest(
                bundle_name=manifest_obj.get("bundle_name", ""),
                file_count=manifest_obj.get("file_count", 0),
                total_bytes=manifest_obj.get("total_bytes", 0),
                sha256_by_file=manifest_obj.get("sha256_by_file", {}),
                bundle_sha256=manifest_obj.get("bundle_sha256", ""),
            )
            expected_sha256_by_file = manifest.sha256_by_file

        # Extract all members safely.
        extracted_count = [0]
        extracted_bytes = [0]
        for member in members:
            if member.name == MANIFEST_FILENAME:
                # Skip the manifest; it's metadata, not a seed file.
                continue
            _extract_member_safely(
                tar,
                member,
                dest_root,
                max_files,
                max_total_bytes,
                extracted_count,
                extracted_bytes,
            )

    # SECURITY CHECK 3: Verify extracted seed files against manifest checksums.
    if expected_sha256_by_file:
        for safe_name, expected_digest in expected_sha256_by_file.items():
            seed_path = dest_root / safe_name
            if not isinstance(safe_name, str):
                raise ValueError("invalid manifest format")
            _validate_member_name(safe_name)
            if seed_path.is_symlink():
                raise ValueError(f"seed path is a symlink: {seed_path!r}")
            if not seed_path.resolve().is_relative_to(dest_root):
                raise ValueError("manifest entry escapes destination directory")
            if not seed_path.is_file():
                raise ValueError(
                    f"seed file missing after extraction: {safe_name!r}"
                )
            actual_digest = _sha256_file(seed_path)
            if not hmac.compare_digest(actual_digest, expected_digest):
                raise ValueError(
                    f"seed file checksum mismatch: {safe_name!r} "
                    f"(expected={expected_digest}, actual={actual_digest})"
                )

    # Return the manifest if we have one, otherwise reconstruct from extraction.
    if manifest is not None:
        return dataclasses.replace(
            manifest, bundle_sha256=actual_bundle_sha256
        )

    # Reconstruct manifest from what was extracted.
    reconstructed = BundleManifest(
        bundle_name="",
        file_count=extracted_count[0],
        total_bytes=extracted_bytes[0],
    )
    return dataclasses.replace(
        reconstructed, bundle_sha256=actual_bundle_sha256
    )
