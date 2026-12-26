#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::fmt::Write;

const MAX_PAYLOAD_BYTES: usize = 4096;
const MAX_SLUG_LEN: usize = 96;
const MAX_PATH_LEN: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReproManifestRequest {
    pub crash_id: String,
    pub target_id: String,
    pub language: String,
    pub sanitizer: String,
    pub error_kind: String,
    pub seed_rel_path: String,
    pub harness_rel_path: String,
    #[serde(default)]
    pub payload_hex: String,
    #[serde(default)]
    pub cwe_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReproManifest {
    pub schema_version: u32,
    pub crash_id: String,
    pub target_id: String,
    pub language: String,
    pub sanitizer: String,
    pub error_kind: String,
    pub cwe_id: String,
    pub seed_rel_path: String,
    pub harness_rel_path: String,
    pub payload_bytes: usize,
    pub payload_fnv64: String,
    pub bwrap_repro_cmd: Vec<String>,
    pub manifest_digest: String,
}

pub fn validate_safe_rel_path(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("relative path is empty".to_string());
    }
    if trimmed.len() > MAX_PATH_LEN {
        return Err(format!("relative path exceeds {} bytes", MAX_PATH_LEN));
    }
    if trimmed.contains('\0') {
        return Err("relative path contains null byte".to_string());
    }
    if trimmed.contains('\\') {
        return Err("relative path contains backslash".to_string());
    }
    if trimmed.starts_with('/') {
        return Err("relative path must not be absolute".to_string());
    }
    if trimmed.chars().nth(1) == Some(':') {
        return Err("relative path must not carry a drive prefix".to_string());
    }
    for component in trimmed.split('/') {
        if component == ".." || component == "." {
            return Err(format!("relative path contains unsafe component: {component}"));
        }
    }
    Ok(trimmed.to_string())
}

pub fn fnv1a_64_hex(bytes: &[u8]) -> String {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;

    let mut hash = OFFSET_BASIS;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(PRIME);
    }
    format!("{hash:016x}")
}

fn validate_slug(field: &str, value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(format!("{field} must not be empty"));
    }
    if trimmed.len() > MAX_SLUG_LEN {
        return Err(format!("{field} exceeds {MAX_SLUG_LEN} chars"));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
    {
        return Err(format!("{field} contains illegal characters"));
    }
    Ok(trimmed.to_string())
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, String> {
    if !hex.len().is_multiple_of(2) {
        return Err("payload_hex has odd length".to_string());
    }
    let bytes = hex.as_bytes();
    let decoded_len = bytes.len() / 2;
    if decoded_len > MAX_PAYLOAD_BYTES {
        return Err(format!("payload exceeds {MAX_PAYLOAD_BYTES} bytes"));
    }
    let mut out = Vec::with_capacity(decoded_len);
    for chunk in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(format!("payload_hex contains invalid byte: {byte}")),
    }
}

fn build_bwrap_cmd(language: &str, seed: &str, harness: &str) -> Vec<String> {
    let mut cmd: Vec<String> = vec![
        "bwrap".to_string(),
        "--unshare-all".to_string(),
        "--unshare-net".to_string(),
        "--die-with-parent".to_string(),
        "--ro-bind".to_string(),
        "/usr".to_string(),
        "/usr".to_string(),
        "--".to_string(),
    ];
    let lang = language.to_ascii_lowercase();
    match lang.as_str() {
        "python" | "python3" => {
            cmd.extend([
                "python3".to_string(),
                harness.to_string(),
                seed.to_string(),
            ]);
        }
        "rust" => {
            cmd.extend([
                "cargo".to_string(),
                "run".to_string(),
                "--quiet".to_string(),
                "--".to_string(),
                seed.to_string(),
            ]);
        }
        _ => {
            cmd.extend([harness.to_string(), seed.to_string()]);
        }
    }
    cmd
}

pub fn build_repro_manifest(req: &ReproManifestRequest) -> Result<ReproManifest, String> {
    let crash_id = validate_slug("crash_id", &req.crash_id)?;
    let target_id = validate_slug("target_id", &req.target_id)?;
    let seed_rel_path = validate_safe_rel_path(&req.seed_rel_path)?;
    let harness_rel_path = validate_safe_rel_path(&req.harness_rel_path)?;

    let payload = decode_hex(&req.payload_hex)?;
    let payload_fnv64 = fnv1a_64_hex(&payload);
    let cwe_id = req.cwe_id.clone().unwrap_or_default();

    let bwrap_repro_cmd = build_bwrap_cmd(&req.language, &seed_rel_path, &harness_rel_path);

    let mut canonical = String::new();
    let _ = writeln!(canonical, "schema_version=1");
    let _ = writeln!(canonical, "crash_id={crash_id}");
    let _ = writeln!(canonical, "target_id={target_id}");
    let _ = writeln!(canonical, "language={}", req.language);
    let _ = writeln!(canonical, "sanitizer={}", req.sanitizer);
    let _ = writeln!(canonical, "error_kind={}", req.error_kind);
    let _ = writeln!(canonical, "cwe_id={cwe_id}");
    let _ = writeln!(canonical, "seed_rel_path={seed_rel_path}");
    let _ = writeln!(canonical, "harness_rel_path={harness_rel_path}");
    let _ = writeln!(canonical, "payload_bytes={}", payload.len());
    let _ = writeln!(canonical, "payload_fnv64={payload_fnv64}");
    let _ = writeln!(canonical, "bwrap_repro_cmd={}", bwrap_repro_cmd.join("\u{1f}"));

    let manifest_digest = fnv1a_64_hex(canonical.as_bytes());

    Ok(ReproManifest {
        schema_version: 1,
        crash_id,
        target_id,
        language: req.language.clone(),
        sanitizer: req.sanitizer.clone(),
        error_kind: req.error_kind.clone(),
        cwe_id,
        seed_rel_path,
        harness_rel_path,
        payload_bytes: payload.len(),
        payload_fnv64,
        bwrap_repro_cmd,
        manifest_digest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_request() -> ReproManifestRequest {
        ReproManifestRequest {
            crash_id: "crash-001".to_string(),
            target_id: "target_alpha".to_string(),
            language: "rust".to_string(),
            sanitizer: "asan".to_string(),
            error_kind: "heap-buffer-overflow".to_string(),
            seed_rel_path: "seeds/input.bin".to_string(),
            harness_rel_path: "harness/run.sh".to_string(),
            payload_hex: "deadbeef".to_string(),
            cwe_id: Some("CWE-787".to_string()),
        }
    }

    #[test]
    fn builds_valid_manifest_with_network_isolation() {
        let manifest = build_repro_manifest(&base_request()).expect("manifest should build");
        assert_eq!(manifest.schema_version, 1);
        assert!(manifest.bwrap_repro_cmd.iter().any(|a| a == "--unshare-net"));
        assert_eq!(manifest.bwrap_repro_cmd.first().unwrap(), "bwrap");
        assert_eq!(manifest.payload_bytes, 4);
        assert_eq!(manifest.cwe_id, "CWE-787");
        assert_eq!(manifest.manifest_digest.len(), 16);
    }

    #[test]
    fn rejects_path_traversal_variants() {
        for bad in [
            "../etc/passwd",
            "/etc/shadow",
            "C:\\evil",
            "seeds/null\0byte",
            "seeds/../escape",
            ".",
        ] {
            assert!(
                validate_safe_rel_path(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn rejects_bad_crash_id() {
        let mut req = base_request();
        req.crash_id = "bad id/with spaces".to_string();
        assert!(build_repro_manifest(&req).is_err());

        let mut empty = base_request();
        empty.crash_id = "   ".to_string();
        assert!(build_repro_manifest(&empty).is_err());

        let mut long = base_request();
        long.target_id = "a".repeat(MAX_SLUG_LEN + 1);
        assert!(build_repro_manifest(&long).is_err());
    }

    #[test]
    fn manifest_digest_is_deterministic() {
        let req = base_request();
        let first = build_repro_manifest(&req).expect("first build");
        let second = build_repro_manifest(&req).expect("second build");
        assert_eq!(first.manifest_digest, second.manifest_digest);
        assert_eq!(first, second);

        let mut changed = base_request();
        changed.payload_hex = "deadbeee".to_string();
        let third = build_repro_manifest(&changed).expect("third build");
        assert_ne!(first.manifest_digest, third.manifest_digest);
    }

    #[test]
    fn rejects_invalid_and_oversized_hex() {
        let mut odd = base_request();
        odd.payload_hex = "abc".to_string();
        assert!(build_repro_manifest(&odd).is_err());

        let mut invalid = base_request();
        invalid.payload_hex = "zz".to_string();
        assert!(build_repro_manifest(&invalid).is_err());

        let mut oversized = base_request();
        oversized.payload_hex = "00".repeat(MAX_PAYLOAD_BYTES + 1);
        assert!(build_repro_manifest(&oversized).is_err());
    }
}