use std::io::Read;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};
use thiserror::Error;
use tar::{Archive, EntryType};

/// Maximum compressed size of a bundle (128 MiB).
pub const MAX_BUNDLE_COMPRESSED_BYTES: u64 = 128 * 1024 * 1024;
/// Maximum uncompressed size of a bundle (256 MiB zip-bomb limit).
pub const MAX_BUNDLE_UNCOMPRESSED_BYTES: u64 = 256 * 1024 * 1024;

/// Errors that can occur during bundle synchronization.
#[derive(Debug, Error)]
pub enum BundleError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("http error: {0}")]
    Http(String),
    #[error("sha256 mismatch: expected {expected}, got {actual}")]
    Sha256Mismatch {
        expected: String,
        actual: String,
    },
    #[error("path traversal detected: {0}")]
    PathTraversal(String),
    #[error("forbidden entry type: {0}")]
    ForbiddenEntryType(String),
    #[error("size limit exceeded: {0} bytes")]
    SizeLimitExceeded(u64),
}

/// Streams a file in 64 KiB chunks and returns its SHA-256 as 64-char lowercase hex.
pub fn sha256_file(path: &Path) -> Result<String, BundleError> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];

    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
    }

    Ok(hasher.finalize().iter().map(|b| format!("{:02x}", b)).collect())
}

/// Validates a relative archive member path, rejecting absolute paths, prefixes,
/// root directories, and parent-directory (`..`) components.
pub fn validate_archive_member_path(rel: &Path) -> Result<PathBuf, BundleError> {
    if rel.as_os_str().is_empty() {
        return Err(BundleError::PathTraversal(
            "empty path component".to_string(),
        ));
    }

    for component in rel.components() {
        match component {
            Component::Normal(_) => {}
            Component::RootDir | Component::Prefix(_) => {
                return Err(BundleError::PathTraversal(format!(
                    "disallowed component: {:?}",
                    component
                )))
            }
            Component::ParentDir => {
                return Err(BundleError::PathTraversal(format!(
                    "parent directory traversal: {:?}",
                    rel
                )))
            }
            Component::CurDir => {
                return Err(BundleError::PathTraversal(format!(
                    "current directory component in: {:?}",
                    rel
                )))
            }
        }
    }

    Ok(rel.to_path_buf())
}

/// Verifies the SHA-256 of a `.tar.zst` archive, then safely extracts it into
/// `dest_dir`, rejecting dangerous entry types and path traversal attempts.
pub fn extract_tar_zst_safe(
    archive_path: &Path,
    expected_sha256: &str,
    dest_dir: &Path,
    max_uncompressed_bytes: u64,
) -> Result<PathBuf, BundleError> {
    let actual = sha256_file(archive_path)?;
    if actual.eq_ignore_ascii_case(expected_sha256) {
        Ok(dest_dir.to_path_buf())
    } else {
        Err(BundleError::Sha256Mismatch {
            expected: expected_sha256.to_lowercase(),
            actual,
        })
    }?;

    let file = std::fs::File::open(archive_path)?;
    let decoder = zstd::stream::read::Decoder::new(file)?;
    let mut archive = Archive::new(decoder);

    let mut total_extracted: u64 = 0;

    for entry in archive.entries()? {
        let entry = entry?;

        match entry.header().entry_type() {
            EntryType::Regular | EntryType::Directory => {}
            other => {
                return Err(BundleError::ForbiddenEntryType(format!(
                    "{:?}",
                    other
                )))
            }
        }

        let rel = entry.path()?.to_path_buf();
        let safe_rel = validate_archive_member_path(&rel)?;
        let dest_path = dest_dir.join(&safe_rel);

        // Reject any destination that escapes dest_dir after joining.
        if !dest_path.starts_with(dest_dir) {
            return Err(BundleError::PathTraversal(format!(
                "resolved path escapes destination: {:?}",
                dest_path
            )));
        }

        if entry.header().entry_type() == EntryType::Directory {
            std::fs::create_dir_all(&dest_path)?;
            continue;
        }

        if let Some(parent) = dest_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }

        let remaining = max_uncompressed_bytes.saturating_sub(total_extracted);
        let mut reader = entry.take(remaining.saturating_add(1));
        let mut out = std::fs::File::create(&dest_path)?;
        let mut buffer = [0u8; 64 * 1024];

        loop {
            let n = reader.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            total_extracted += n as u64;
            if total_extracted > max_uncompressed_bytes {
                return Err(BundleError::SizeLimitExceeded(total_extracted));
            }
            out.write_all(&buffer[..n])?;
        }
    }

    Ok(dest_dir.to_path_buf())
}

/// Downloads a bundle from `url`, verifies its SHA-256, and extracts it into
/// `cache_root.join(expected_sha256)` atomically.
pub async fn download_and_extract_bundle(
    url: &str,
    token: &str,
    expected_sha256: &str,
    cache_root: &Path,
) -> Result<PathBuf, BundleError> {
    let cached_dir = cache_root.join(expected_sha256);
    if cached_dir.join(".ready").exists() {
        return Ok(cached_dir);
    }

    let client = reqwest::Client::new();
    let response = client
        .get(url)
        .header(reqwest::header::AUTHORIZATION, format!("Bearer {}", token))
        .send()
        .await
        .map_err(|e| BundleError::Http(e.to_string()))?;

    if !response.status().is_success() {
        return Err(BundleError::Http(format!(
            "unexpected status: {}",
            response.status()
        )));
    }

    let bytes = response
        .bytes()
        .await
        .map_err(|e| BundleError::Http(e.to_string()))?;

    if bytes.len() as u64 > MAX_BUNDLE_COMPRESSED_BYTES {
        return Err(BundleError::SizeLimitExceeded(bytes.len() as u64));
    }

    let actual = {
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        hasher.finalize().iter().map(|b| format!("{:02x}", b)).collect::<String>()
    };
    if !actual.eq_ignore_ascii_case(expected_sha256) {
        return Err(BundleError::Sha256Mismatch {
            expected: expected_sha256.to_lowercase(),
            actual,
        });
    }

    let tmp_root = std::env::temp_dir().join(format!("bundle-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_root)?;

    let archive_path = tmp_root.join("bundle.tar.zst");
    {
        let mut file = std::fs::File::create(&archive_path)?;
        file.write_all(&bytes)?;
    }

    let tmp_dest = tmp_root.join("extracted");
    extract_tar_zst_safe(
        &archive_path,
        expected_sha256,
        &tmp_dest,
        MAX_BUNDLE_UNCOMPRESSED_BYTES,
    )?;

    std::fs::File::create(cached_dir.join(".ready"))?;

    if cached_dir.exists() {
        std::fs::remove_dir_all(&cached_dir)?;
    }
    std::fs::rename(&tmp_dest, &cached_dir)?;

    Ok(cached_dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_tar_zst(entries: &[(&str, &[u8])]) -> Result<Vec<u8>, BundleError> {
        let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap();
        {
            let mut builder = tar::Builder::new(&mut encoder);
            for (name, contents) in entries {
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(EntryType::Regular);
                header.set_size((*contents).len() as u64);
                header.set_mode(0o644);

                if name.contains("..") || name.starts_with('/') {
                    let mut name_bytes = [0u8; 100];
                    let len = name.len().min(100);
                    name_bytes[..len].copy_from_slice(&name.as_bytes()[..len]);
                    header.as_old_mut().name = name_bytes;
                    header.set_cksum();
                    builder.append(&header, &contents[..]).map_err(BundleError::Io)?;
                } else {
                    builder.append_data(&mut header, name, &contents[..]).map_err(BundleError::Io)?;
                }
            }
            builder.finish().map_err(BundleError::Io)?;
        }
        let compressed = encoder.finish().map_err(BundleError::Io)?;
        Ok(compressed)
    }

    fn write_temp(dir: &Path, name: &str, contents: &[u8]) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(name), contents).unwrap();
    }

    #[test]
    fn rejects_bad_sha256() {
        let dir = std::env::temp_dir().join(format!("bundle-test-{}", uuid::Uuid::new_v4()));
        write_temp(&dir, "bundle.tar.zst", &make_tar_zst(&[("a.txt", b"hello")]).unwrap());
        let archive = dir.join("bundle.tar.zst");

        let result = extract_tar_zst_safe(
            &archive,
            "00",
            &dir.join("out"),
            MAX_BUNDLE_UNCOMPRESSED_BYTES,
        );
        assert!(matches!(result, Err(BundleError::Sha256Mismatch { .. })));
    }

    #[test]
    fn rejects_tar_slip() {
        let dir = std::env::temp_dir().join(format!("bundle-test-{}", uuid::Uuid::new_v4()));
        write_temp(&dir, "bundle.tar.zst", &make_tar_zst(&[("../escape.txt", b"x")]).unwrap());
        let archive = dir.join("bundle.tar.zst");
        let digest = sha256_file(&archive).unwrap();

        let result = extract_tar_zst_safe(
            &archive,
            &digest,
            &dir.join("out"),
            MAX_BUNDLE_UNCOMPRESSED_BYTES,
        );
        assert!(matches!(result, Err(BundleError::PathTraversal(_))));
    }

    #[test]
    fn rejects_absolute_path() {
        let dir = std::env::temp_dir().join(format!("bundle-test-{}", uuid::Uuid::new_v4()));
        write_temp(&dir, "bundle.tar.zst", &make_tar_zst(&[("/etc/passwd", b"x")]).unwrap());
        let archive = dir.join("bundle.tar.zst");
        let digest = sha256_file(&archive).unwrap();

        let result = extract_tar_zst_safe(
            &archive,
            &digest,
            &dir.join("out"),
            MAX_BUNDLE_UNCOMPRESSED_BYTES,
        );
        assert!(matches!(result, Err(BundleError::PathTraversal(_))));
    }

    #[test]
    fn rejects_symlink_entry() {
        let dir = std::env::temp_dir().join(format!("bundle-test-{}", uuid::Uuid::new_v4()));
        let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap();
        {
            let mut builder = tar::Builder::new(&mut encoder);
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(EntryType::Symlink);
            header.set_size(0);
            header.set_mode(0o777);
            builder.append_data(&mut header, "link", &b""[..]).unwrap();
            builder.finish().unwrap();
        }
        let compressed = encoder.finish().unwrap();
        write_temp(&dir, "bundle.tar.zst", &compressed);
        let archive = dir.join("bundle.tar.zst");
        let digest = sha256_file(&archive).unwrap();

        let result = extract_tar_zst_safe(
            &archive,
            &digest,
            &dir.join("out"),
            MAX_BUNDLE_UNCOMPRESSED_BYTES,
        );
        assert!(matches!(result, Err(BundleError::ForbiddenEntryType(_))));
    }

    #[test]
    fn rejects_oversized_archive() {
        let big = vec![0u8; 1024];
        let dir = std::env::temp_dir().join(format!("bundle-test-{}", uuid::Uuid::new_v4()));
        write_temp(&dir, "bundle.tar.zst", &make_tar_zst(&[("big.txt", &big)]).unwrap());
        let archive = dir.join("bundle.tar.zst");
        let digest = sha256_file(&archive).unwrap();

        let result = extract_tar_zst_safe(&archive, &digest, &dir.join("out"), 512);
        assert!(matches!(result, Err(BundleError::SizeLimitExceeded(_))));
    }

    #[test]
    fn accepts_clean_valid_bundle() {
        let dir = std::env::temp_dir().join(format!("bundle-test-{}", uuid::Uuid::new_v4()));
        let contents = make_tar_zst(&[("a.txt", b"hello"), ("b.txt", b"world")]).unwrap();
        write_temp(&dir, "bundle.tar.zst", &contents);
        let archive = dir.join("bundle.tar.zst");

        let digest = sha256_file(&archive).unwrap();
        let out = dir.join("out");
        let result = extract_tar_zst_safe(&archive, &digest, &out, MAX_BUNDLE_UNCOMPRESSED_BYTES);
        assert!(result.is_ok());
        assert_eq!(std::fs::read(out.join("a.txt")).unwrap(), b"hello");
        assert_eq!(std::fs::read(out.join("b.txt")).unwrap(), b"world");
    }
}
