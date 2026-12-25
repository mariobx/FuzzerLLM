use arena_core::{HostCapabilities, Language};
use arena_runner::sandbox::{check_bwrap_available, find_binary};

/// Sanitize a raw host identifier.
///
/// Keeps only ASCII alphanumeric characters plus `-` and `_`, truncates to
/// 48 characters, and falls back to `"agent"` when the result is empty.
pub fn sanitize_host_id(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();

    if cleaned.is_empty() {
        return "agent".to_string();
    }

    cleaned.chars().take(48).collect()
}

/// Determine a sensible default host id from the environment.
///
/// Prefers the `HOSTNAME` environment variable, then `/etc/hostname`, and
/// finally sanitizes whatever value is available.
pub fn default_host_id() -> String {
    let raw = std::env::var("HOSTNAME").unwrap_or_default();
    let raw = if raw.is_empty() {
        std::fs::read_to_string("/etc/hostname")
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    } else {
        raw
    };

    sanitize_host_id(&raw)
}

/// Read total and available memory from `/proc/meminfo` in MiB.
///
/// Returns `(0, 0)` cleanly if the file cannot be read or the expected keys
/// are missing.
pub fn read_meminfo_mb() -> (u64, u64) {
    let content = match std::fs::read_to_string("/proc/meminfo") {
        Ok(content) => content,
        Err(_) => return (0, 0),
    };

    let mut total_kb: Option<u64> = None;
    let mut avail_kb: Option<u64> = None;

    for line in content.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };

        let key = key.trim();
        let value = value.trim();

        let Some(kb) = value.split_whitespace().next().and_then(|part| part.parse::<u64>().ok())
        else {
            continue;
        };

        match key {
            "MemTotal" => total_kb = Some(kb),
            "MemAvailable" => avail_kb = Some(kb),
            _ => {}
        }

        if total_kb.is_some() && avail_kb.is_some() {
            break;
        }
    }

    match (total_kb, avail_kb) {
        (Some(total), Some(avail)) => (total / 1024, avail / 1024),
        _ => (0, 0),
    }
}

/// Probe the host for runtime capabilities.
pub fn probe_host_capabilities() -> HostCapabilities {
    let languages = detect_languages();

    HostCapabilities {
        num_cpus: num_cpus::get() as u32,
        total_ram_mb: read_meminfo_mb().0,
        avail_ram_mb: read_meminfo_mb().1,
        has_bwrap: check_bwrap_available().is_ok(),
        has_aflpp: find_binary("afl-fuzz").is_some(),
        has_llvm_cov: find_binary("llvm-cov").is_some(),
        languages,
    }
}

fn detect_languages() -> Vec<Language> {
    let mut languages: Vec<Language> = Vec::new();

    if find_binary("clang").is_some() {
        languages.push(Language::C);
    }
    if find_binary("clang++").is_some() {
        languages.push(Language::Cpp);
    }
    if find_binary("python3").is_some() {
        languages.push(Language::Python);
    }
    if find_binary("go").is_some() {
        languages.push(Language::Go);
    }
    if find_binary("cargo").is_some() {
        languages.push(Language::Rust);
    }
    if find_binary("node").is_some() {
        languages.push(Language::Js);
        languages.push(Language::Ts);
    }
    if find_binary("java").is_some() {
        languages.push(Language::Kotlin);
    }
    if find_binary("swiftc").is_some() {
        languages.push(Language::Swift);
    }

    languages
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sanitize_host_id_keeps_allowed_characters() {
        assert_eq!(sanitize_host_id("host-01_test"), "host-01_test");
    }

    #[test]
    fn test_sanitize_host_id_truncates_and_defaults() {
        let long = "a".repeat(100);
        assert_eq!(sanitize_host_id(&long).len(), 48);
        assert_eq!(sanitize_host_id("!!!"), "agent");
        assert_eq!(sanitize_host_id(""), "agent");
    }

    #[test]
    fn test_read_meminfo_mb_returns_valid_tuple() {
        let (total, avail) = read_meminfo_mb();
        assert!(avail <= total);
    }
}
