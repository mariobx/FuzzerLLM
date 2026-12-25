#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderProtocol {
    OpenAi,
    Anthropic,
    Gemini,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderPreset {
    pub id: String,
    pub label: String,
    pub default_url: String,
    pub protocol: ProviderProtocol,
    pub env_keys: Vec<String>,
    pub category: String,
    pub description: String,
    pub requires_key: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedProviderRecord {
    pub id: String,
    pub label: String,
    pub base_url: String,
    pub protocol: ProviderProtocol,
    pub default_model: Option<String>,
    pub env_key_name: Option<String>,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderStatusEntry {
    pub id: String,
    pub label: String,
    pub base_url: String,
    pub protocol: ProviderProtocol,
    pub category: String,
    pub description: String,
    pub requires_key: bool,
    pub configured: bool,
    pub key_detected: bool,
    pub key_source: String,
    pub key_hint: Option<String>,
    pub default_model: Option<String>,
    pub is_custom: bool,
}

#[allow(clippy::too_many_arguments)]
fn preset(
    id: &str,
    label: &str,
    default_url: &str,
    protocol: ProviderProtocol,
    env_keys: &[&str],
    category: &str,
    description: &str,
    requires_key: bool,
) -> ProviderPreset {
    ProviderPreset {
        id: id.to_string(),
        label: label.to_string(),
        default_url: default_url.to_string(),
        protocol,
        env_keys: env_keys.iter().map(|s| (*s).to_string()).collect(),
        category: category.to_string(),
        description: description.to_string(),
        requires_key,
    }
}

pub fn default_provider_presets() -> Vec<ProviderPreset> {
    vec![
        preset(
            "openai",
            "OpenAI",
            "https://api.openai.com/v1",
            ProviderProtocol::OpenAi,
            &["OPENAI_API_KEY"],
            "official",
            "OpenAI API (GPT models)",
            true,
        ),
        preset(
            "anthropic",
            "Anthropic Claude",
            "https://api.anthropic.com",
            ProviderProtocol::Anthropic,
            &["ANTHROPIC_API_KEY"],
            "official",
            "Anthropic Claude API",
            true,
        ),
        preset(
            "gemini",
            "Google Gemini",
            "https://generativelanguage.googleapis.com/v1beta/openai",
            ProviderProtocol::OpenAi,
            &["GEMINI_API_KEY", "GOOGLE_API_KEY"],
            "official",
            "Google Gemini via OpenAI-compatible endpoint",
            true,
        ),
        preset(
            "openrouter",
            "OpenRouter",
            "https://openrouter.ai/api/v1",
            ProviderProtocol::OpenAi,
            &["OPENROUTER_API_KEY"],
            "aggregator",
            "OpenRouter multi-model gateway",
            true,
        ),
        preset(
            "nous",
            "Nous Research",
            "https://inference-api.nousresearch.com/v1",
            ProviderProtocol::OpenAi,
            &["NOUS_API_KEY"],
            "official",
            "Nous Research inference API",
            true,
        ),
        preset(
            "kimi",
            "Kimi Coding",
            "https://api.kimi.ai/coding/v1",
            ProviderProtocol::OpenAi,
            &["KIMI_API_KEY", "MOONSHOT_API_KEY"],
            "official",
            "Kimi / Moonshot coding endpoint",
            true,
        ),
        preset(
            "deepseek",
            "DeepSeek",
            "https://api.deepseek.com/v1",
            ProviderProtocol::OpenAi,
            &["DEEPSEEK_API_KEY"],
            "official",
            "DeepSeek API",
            true,
        ),
        preset(
            "murmur",
            "Murmur Local Gateway",
            "http://127.0.0.1:11435/v1",
            ProviderProtocol::OpenAi,
            &[],
            "local",
            "Local Murmur gateway (no key required)",
            false,
        ),
        preset(
            "colab",
            "Colab GPU Tunnel",
            "http://127.0.0.1:8000/v1",
            ProviderProtocol::OpenAi,
            &[],
            "local",
            "Colab GPU tunnel endpoint (no key required)",
            false,
        ),
        preset(
            "custom",
            "Custom OpenAI Endpoint",
            "http://127.0.0.1:8080/v1",
            ProviderProtocol::OpenAi,
            &[],
            "custom",
            "Custom OpenAI-compatible endpoint",
            false,
        ),
    ]
}

pub fn default_config_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("fuzzerllm");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home).join(".config").join("fuzzerllm");
        }
    }
    PathBuf::from(".fuzzerllm")
}

fn validate_id(id: &str) -> io::Result<()> {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > 48 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "provider id must be 1..=48 characters",
        ));
    }
    for &b in bytes {
        let ok = b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-';
        if !ok {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "provider id must match [a-z0-9_-]{1,48}",
            ));
        }
    }
    Ok(())
}

fn validate_base_url(url: &str) -> io::Result<()> {
    if url.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "base_url must not be empty",
        ));
    }
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "base_url must not contain whitespace or control characters",
        ));
    }
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "base_url must start with http:// or https://",
        ));
    }
    Ok(())
}

fn validate_env_key_name(name: &str) -> io::Result<()> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "env_key_name must be 1..=128 characters",
        ));
    }
    let first = bytes[0];
    if !(first.is_ascii_uppercase() || first == b'_') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "env_key_name must start with A-Z or _",
        ));
    }
    for &b in bytes {
        let ok = b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_';
        if !ok {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "env_key_name must match [A-Z_][A-Z0-9_]*",
            ));
        }
    }
    Ok(())
}

fn validate_secret_value(value: &str) -> io::Result<()> {
    if value.chars().any(|c| c == '\n' || c == '\r' || c == '\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "api key must not contain newline or NUL characters",
        ));
    }
    Ok(())
}

fn parse_env_file(contents: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line).trim();
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        if key.is_empty() {
            continue;
        }
        let mut val = v.trim().to_string();
        if val.len() >= 2 {
            let bytes = val.as_bytes();
            let first = bytes[0];
            let last = bytes[bytes.len() - 1];
            if (first == b'"' && last == b'"') || (first == b'\'' && last == b'\'') {
                val = val[1..val.len() - 1].to_string();
            }
        }
        map.insert(key.to_string(), val);
    }
    map
}

fn render_env_file(map: &BTreeMap<String, String>) -> String {
    let mut out = String::new();
    out.push_str("# Managed by Arena v2. Do not commit this file.\n");
    for (k, v) in map {
        out.push_str(k);
        out.push('=');
        out.push_str(v);
        out.push('\n');
    }
    out
}

fn write_secret_file(path: &Path, contents: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o600);
        fs::set_permissions(path, perms)?;
    }
    Ok(())
}

fn write_metadata_file(path: &Path, contents: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, contents)
}

pub struct ProviderStore {
    config_dir: PathBuf,
}

impl ProviderStore {
    pub fn new(config_dir: PathBuf) -> Self {
        Self { config_dir }
    }

    fn providers_json_path(&self) -> PathBuf {
        self.config_dir.join("providers.json")
    }

    fn secrets_env_path(&self) -> PathBuf {
        self.config_dir.join("secrets.env")
    }

    fn read_records(&self) -> Vec<SavedProviderRecord> {
        let path = self.providers_json_path();
        let Ok(contents) = fs::read_to_string(&path) else {
            return Vec::new();
        };
        serde_json::from_str::<Vec<SavedProviderRecord>>(&contents).unwrap_or_default()
    }

    fn write_records(&self, records: &[SavedProviderRecord]) -> io::Result<()> {
        let json = serde_json::to_string_pretty(records).map_err(io::Error::other)?;
        write_metadata_file(&self.providers_json_path(), &json)
    }

    fn read_secrets(&self) -> BTreeMap<String, String> {
        let path = self.secrets_env_path();
        let Ok(contents) = fs::read_to_string(&path) else {
            return BTreeMap::new();
        };
        parse_env_file(&contents)
    }

    fn write_secrets(&self, map: &BTreeMap<String, String>) -> io::Result<()> {
        let rendered = render_env_file(map);
        write_secret_file(&self.secrets_env_path(), &rendered)
    }

    fn secret_env_name_for(rec: &SavedProviderRecord) -> String {
        if let Some(name) = rec.env_key_name.as_deref() {
            if validate_env_key_name(name).is_ok() {
                return name.to_string();
            }
        }
        let mut out = String::from("ARENA_PROVIDER_KEY_");
        for ch in rec.id.chars() {
            if ch.is_ascii_lowercase() {
                out.push(ch.to_ascii_uppercase());
            } else if ch.is_ascii_uppercase() || ch.is_ascii_digit() {
                out.push(ch);
            } else {
                out.push('_');
            }
        }
        out
    }

    pub fn mask_key(raw: &str) -> String {
        let len = raw.chars().count();
        if len >= 12 {
            let chars: Vec<char> = raw.chars().collect();
            let prefix: String = chars[..3].iter().collect();
            let suffix: String = chars[len - 4..].iter().collect();
            format!("{prefix}...{suffix}")
        } else {
            "****".to_string()
        }
    }

    pub fn list_status(&self) -> Vec<ProviderStatusEntry> {
        let presets = default_provider_presets();
        let records = self.read_records();
        let secrets = self.read_secrets();

        let mut record_by_id: BTreeMap<String, SavedProviderRecord> = BTreeMap::new();
        for rec in records {
            record_by_id.insert(rec.id.clone(), rec);
        }

        let mut entries: Vec<ProviderStatusEntry> = Vec::new();
        let mut seen: BTreeMap<String, bool> = BTreeMap::new();

        for p in &presets {
            seen.insert(p.id.clone(), true);
            let rec = record_by_id.get(&p.id);
            let base_url = rec
                .map(|r| r.base_url.clone())
                .unwrap_or_else(|| p.default_url.clone());
            let label = rec
                .map(|r| r.label.clone())
                .unwrap_or_else(|| p.label.clone());
            let protocol = rec.map(|r| r.protocol).unwrap_or(p.protocol);
            let default_model = rec.and_then(|r| r.default_model.clone());
            let enabled = rec.map(|r| r.enabled).unwrap_or(true);

            let (key_detected, key_source, key_hint) =
                self.detect_key(p, rec, &secrets);

            let configured = if p.requires_key {
                key_detected && enabled
            } else {
                enabled
            };

            entries.push(ProviderStatusEntry {
                id: p.id.clone(),
                label,
                base_url,
                protocol,
                category: p.category.clone(),
                description: p.description.clone(),
                requires_key: p.requires_key,
                configured,
                key_detected,
                key_source,
                key_hint,
                default_model,
                is_custom: false,
            });
        }

        for (id, rec) in &record_by_id {
            if seen.contains_key(id) {
                continue;
            }
            let (key_detected, key_source, key_hint) =
                self.detect_key_custom(rec, &secrets);
            let configured = if key_detected { rec.enabled } else { false };
            entries.push(ProviderStatusEntry {
                id: rec.id.clone(),
                label: rec.label.clone(),
                base_url: rec.base_url.clone(),
                protocol: rec.protocol,
                category: "custom".to_string(),
                description: "Custom provider".to_string(),
                requires_key: true,
                configured,
                key_detected,
                key_source,
                key_hint,
                default_model: rec.default_model.clone(),
                is_custom: true,
            });
        }

        entries
    }

    fn detect_key(
        &self,
        preset: &ProviderPreset,
        rec: Option<&SavedProviderRecord>,
        secrets: &BTreeMap<String, String>,
    ) -> (bool, String, Option<String>) {
        if let Some(r) = rec {
            let env_name = Self::secret_env_name_for(r);
            if let Some(v) = secrets.get(&env_name) {
                if !v.is_empty() {
                    return (true, "secrets_file".to_string(), Some(Self::mask_key(v)));
                }
            }
        }
        for env_key in &preset.env_keys {
            if let Ok(v) = std::env::var(env_key) {
                if !v.is_empty() {
                    return (true, "env".to_string(), Some(Self::mask_key(&v)));
                }
            }
        }
        if let Some(r) = rec {
            if let Some(name) = r.env_key_name.as_deref() {
                if let Ok(v) = std::env::var(name) {
                    if !v.is_empty() {
                        return (true, "env".to_string(), Some(Self::mask_key(&v)));
                    }
                }
            }
        }
        (false, "none".to_string(), None)
    }

    fn detect_key_custom(
        &self,
        rec: &SavedProviderRecord,
        secrets: &BTreeMap<String, String>,
    ) -> (bool, String, Option<String>) {
        let env_name = Self::secret_env_name_for(rec);
        if let Some(v) = secrets.get(&env_name) {
            if !v.is_empty() {
                return (true, "secrets_file".to_string(), Some(Self::mask_key(v)));
            }
        }
        if let Some(name) = rec.env_key_name.as_deref() {
            if let Ok(v) = std::env::var(name) {
                if !v.is_empty() {
                    return (true, "env".to_string(), Some(Self::mask_key(&v)));
                }
            }
        }
        (false, "none".to_string(), None)
    }

    pub fn upsert_provider(
        &self,
        rec: SavedProviderRecord,
        api_key: Option<&str>,
    ) -> io::Result<()> {
        validate_id(&rec.id)?;
        validate_base_url(&rec.base_url)?;
        if let Some(name) = rec.env_key_name.as_deref() {
            validate_env_key_name(name)?;
        }
        if let Some(key) = api_key {
            validate_secret_value(key)?;
        }

        let mut records = self.read_records();
        if let Some(existing) = records.iter_mut().find(|r| r.id == rec.id) {
            *existing = rec.clone();
        } else {
            records.push(rec.clone());
        }
        self.write_records(&records)?;

        if let Some(key) = api_key {
            if !key.is_empty() {
                let mut secrets = self.read_secrets();
                let env_name = Self::secret_env_name_for(&rec);
                secrets.insert(env_name, key.to_string());
                self.write_secrets(&secrets)?;
            }
        }

        Ok(())
    }

    pub fn delete_provider(&self, id: &str) -> io::Result<bool> {
        validate_id(id)?;
        let mut records = self.read_records();
        let before = records.len();
        let removed: Vec<SavedProviderRecord> = records
            .iter()
            .filter(|r| r.id == id)
            .cloned()
            .collect();
        records.retain(|r| r.id != id);
        let did_remove = records.len() != before;
        if did_remove {
            self.write_records(&records)?;
        }

        let mut secrets = self.read_secrets();
        let mut secrets_changed = false;
        for rec in &removed {
            let env_name = Self::secret_env_name_for(rec);
            if secrets.remove(&env_name).is_some() {
                secrets_changed = true;
            }
        }
        if secrets_changed {
            self.write_secrets(&secrets)?;
        }

        Ok(did_remove)
    }

    pub fn resolve_secret_server_side(
        &self,
        id: &str,
    ) -> Option<(SavedProviderRecord, Option<String>)> {
        let records = self.read_records();
        let rec = records.into_iter().find(|r| r.id == id)?;
        let secrets = self.read_secrets();
        let env_name = Self::secret_env_name_for(&rec);
        let key = secrets.get(&env_name).cloned().filter(|v| !v.is_empty());
        Some((rec, key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_record(id: &str) -> SavedProviderRecord {
        SavedProviderRecord {
            id: id.to_string(),
            label: "Test Provider".to_string(),
            base_url: "https://api.example.com/v1".to_string(),
            protocol: ProviderProtocol::OpenAi,
            default_model: Some("gpt-test".to_string()),
            env_key_name: None,
            enabled: true,
        }
    }

    #[test]
    fn upsert_persists_metadata_and_secret_with_0600() {
        let dir = tempdir().unwrap();
        let store = ProviderStore::new(dir.path().to_path_buf());
        let rec = sample_record("myprov");
        store
            .upsert_provider(rec.clone(), Some("sk-secret-test-9999"))
            .unwrap();

        let providers_json = dir.path().join("providers.json");
        let secrets_env = dir.path().join("secrets.env");
        assert!(providers_json.exists());
        assert!(secrets_env.exists());

        let meta = fs::read_to_string(&providers_json).unwrap();
        assert!(meta.contains("myprov"));
        assert!(!meta.contains("sk-secret-test-9999"));

        let secrets = fs::read_to_string(&secrets_env).unwrap();
        assert!(secrets.contains("sk-secret-test-9999"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&secrets_env).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn list_status_never_leaks_raw_secret() {
        let dir = tempdir().unwrap();
        let store = ProviderStore::new(dir.path().to_path_buf());
        let rec = sample_record("leakcheck");
        store
            .upsert_provider(rec, Some("sk-secret-test-9999"))
            .unwrap();

        let entries = store.list_status();
        let json = serde_json::to_string(&entries).unwrap();
        assert!(!json.contains("sk-secret-test-9999"));
        let entry = entries.iter().find(|e| e.id == "leakcheck").unwrap();
        assert!(entry.key_detected);
        assert_eq!(entry.key_source, "secrets_file");
        assert!(entry.key_hint.is_some());
    }

    #[test]
    fn resolve_secret_server_side_returns_real_key() {
        let dir = tempdir().unwrap();
        let store = ProviderStore::new(dir.path().to_path_buf());
        let rec = sample_record("resolvecheck");
        store
            .upsert_provider(rec, Some("sk-secret-test-9999"))
            .unwrap();

        let (resolved_rec, key) = store.resolve_secret_server_side("resolvecheck").unwrap();
        assert_eq!(resolved_rec.id, "resolvecheck");
        assert_eq!(key.as_deref(), Some("sk-secret-test-9999"));
    }

    #[test]
    fn invalid_urls_are_rejected() {
        let dir = tempdir().unwrap();
        let store = ProviderStore::new(dir.path().to_path_buf());

        let mut rec = sample_record("badurl");
        rec.base_url = "file:///etc/passwd".to_string();
        let err = store.upsert_provider(rec, None).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        let mut rec = sample_record("badurl");
        rec.base_url = "ftp://example.com/v1".to_string();
        let err = store.upsert_provider(rec, None).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        let mut rec = sample_record("badurl");
        rec.base_url = "https://example.com/v1\nX-Injected: yes".to_string();
        let err = store.upsert_provider(rec, None).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn invalid_ids_are_rejected() {
        let dir = tempdir().unwrap();
        let store = ProviderStore::new(dir.path().to_path_buf());
        let mut rec = sample_record("Bad ID!");
        rec.id = "Bad ID!".to_string();
        let err = store.upsert_provider(rec, None).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn delete_provider_removes_record_and_secret() {
        let dir = tempdir().unwrap();
        let store = ProviderStore::new(dir.path().to_path_buf());
        let rec = sample_record("todelete");
        store
            .upsert_provider(rec, Some("sk-secret-test-9999"))
            .unwrap();

        let removed = store.delete_provider("todelete").unwrap();
        assert!(removed);
        assert!(store.resolve_secret_server_side("todelete").is_none());

        let secrets = fs::read_to_string(dir.path().join("secrets.env")).unwrap();
        assert!(!secrets.contains("sk-secret-test-9999"));
    }

    #[test]
    fn mask_key_behavior() {
        assert_eq!(ProviderStore::mask_key("short"), "****");
        assert_eq!(ProviderStore::mask_key("sk-1234567890abcd"), "sk-...abcd");
    }
}
