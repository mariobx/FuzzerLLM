use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// Tracks globally known seed SHA-256 hashes per `target_id` and per
/// `(host_id, target_id)` so distributed hosts exchange novel seeds ONCE with
/// zero infinite echo loops.
pub struct GossipRegistry {
    /// All seed hashes known globally, keyed by target id.
    global: HashMap<String, HashSet<String>>,
    /// Seed hashes known by each host, keyed by host id then target id.
    per_host: HashMap<String, HashMap<String, HashSet<String>>>,
    /// Hosts registered for each target id.
    hosts: HashMap<String, HashSet<String>>,
}

impl GossipRegistry {
    /// Maximum size (in bytes) of a seed payload accepted by the registry.
    pub const MAX_GOSSIP_SEED_BYTES: usize = 1024 * 1024;

    /// Creates a new, empty gossip registry.
    pub fn new() -> Self {
        GossipRegistry {
            global: HashMap::new(),
            per_host: HashMap::new(),
            hosts: HashMap::new(),
        }
    }

    /// Marks all `sha256s` as known by `host_id` for `target_id`.
    ///
    /// Returns only the hashes NOT yet seen globally for `target_id`, so the hub
    /// requests only genuinely novel seeds from that agent.
    pub fn record_host_announce(
        &mut self,
        host_id: &str,
        target_id: &str,
        sha256s: &[String],
    ) -> Vec<String> {
        let global = self
            .global
            .entry(target_id.to_string())
            .or_default();
        let host = self
            .per_host
            .entry(host_id.to_string())
            .or_default()
            .entry(target_id.to_string())
            .or_default();

        let mut novel = Vec::new();
        for sha in sha256s {
            if host.insert(sha.clone()) && !global.contains(sha) {
                global.insert(sha.clone());
                novel.push(sha.clone());
            }
        }
        novel
    }

    /// Registers a seed payload received from `from_host` for `target_id`.
    ///
    /// Rejects empty or oversized (`> MAX_GOSSIP_SEED_BYTES`) payloads. Computes
    /// the SHA-256 hex digest, stores it in the global and per-host sets, and
    /// returns the list of OTHER registered hosts for `target_id` that do not yet
    /// have this seed. Those hosts are marked as queued/sent so no duplicate echo
    /// occurs.
    pub fn register_seed_payload(
        &mut self,
        from_host: &str,
        target_id: &str,
        bytes: &[u8],
    ) -> Option<(String, Vec<String>)> {
        if bytes.is_empty() || bytes.len() > Self::MAX_GOSSIP_SEED_BYTES {
            return None;
        }

        let mut hasher = Sha256::new();
        hasher.update(bytes);
        let digest = hasher.finalize();
        let sha256 = digest
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<String>();

        let global = self
            .global
            .entry(target_id.to_string())
            .or_default();
        global.insert(sha256.clone());

        let host = self
            .per_host
            .entry(from_host.to_string())
            .or_default()
            .entry(target_id.to_string())
            .or_default();
        host.insert(sha256.clone());

        let mut peers = Vec::new();
        if let Some(targets) = self.hosts.get(target_id) {
            for peer in targets {
                if peer == from_host {
                    continue;
                }
                let already_has = self
                    .per_host
                    .get(peer)
                    .and_then(|h| h.get(target_id))
                    .map(|s| s.contains(&sha256))
                    .unwrap_or(false);
                if !already_has {
                    peers.push(peer.clone());
                    self.per_host
                        .entry(peer.clone())
                        .or_default()
                        .entry(target_id.to_string())
                        .or_default()
                        .insert(sha256.clone());
                }
            }
        }

        Some((sha256, peers))
    }

    /// Registers `host_id` as a participant for `target_id`.
    pub fn register_host(&mut self, host_id: &str, target_id: &str) {
        self.hosts
            .entry(target_id.to_string())
            .or_default()
            .insert(host_id.to_string());
    }

    /// Unregisters `host_id` from all targets it participated in.
    pub fn unregister_host(&mut self, host_id: &str) {
        for peers in self.hosts.values_mut() {
            peers.remove(host_id);
        }
        self.hosts.retain(|_, peers| !peers.is_empty());
        self.per_host.remove(host_id);
    }

    /// Scans `corpus_dir` for regular, non-crash files whose size is
    /// `<= MAX_GOSSIP_SEED_BYTES`, returning `(sha256_hex, path)` pairs.
    pub fn scan_local_hashes(corpus_dir: &Path) -> Vec<(String, PathBuf)> {
        let mut out = Vec::new();
        let Ok(entries) = std::fs::read_dir(corpus_dir) else {
            return out;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(metadata) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if !metadata.file_type().is_file() {
                continue;
            }
            let name = path.file_name();
            let is_crash = name
                .and_then(|n| n.to_str())
                .map(|n| {
                    let lower = n.to_ascii_lowercase();
                    lower.contains("crash") || lower.contains("panic")
                })
                .unwrap_or(false);
            if is_crash {
                continue;
            }
            if metadata.len() as usize > Self::MAX_GOSSIP_SEED_BYTES {
                continue;
            }
            let Ok(contents) = std::fs::read(&path) else {
                continue;
            };
            let mut hasher = Sha256::new();
            hasher.update(&contents);
            let digest = hasher.finalize();
            let sha256 = digest
                .iter()
                .map(|b| format!("{:02x}", b))
                .collect::<String>();
            out.push((sha256, path));
        }
        out
    }
}

impl Default for GossipRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn announce_returns_novel_seeds_once_per_host() {
        let mut reg = GossipRegistry::new();

        let a_seeds = vec![
            "aaa".to_string(),
            "bbb".to_string(),
            "ccc".to_string(),
        ];
        let requested_a = reg.record_host_announce("HostA", "target-1", &a_seeds);
        assert_eq!(requested_a.len(), 3);

        // Host B announces the same 3 seeds -> zero echo loop, nothing requested.
        let requested_b = reg.record_host_announce("HostB", "target-1", &a_seeds);
        assert!(requested_b.is_empty());
    }

    #[test]
    fn register_seed_payload_lists_only_peers_missing_seed() {
        let mut reg = GossipRegistry::new();
        reg.register_host("HostA", "target-1");
        reg.register_host("HostB", "target-1");

        let payload = b"novel-seed-content";

        let (sha, peers) = reg
            .register_seed_payload("HostA", "target-1", payload)
            .expect("seed should register");
        assert!(!sha.is_empty());
        assert_eq!(peers, vec!["HostB".to_string()]);

        // Repeat from a different host -> HostB already has it, so no peers.
        let (_, peers2) = reg
            .register_seed_payload("HostB", "target-1", payload)
            .expect("seed should register again");
        assert!(peers2.is_empty());
    }

    #[test]
    fn oversized_seed_is_rejected() {
        let mut reg = GossipRegistry::new();
        let big = vec![0u8; GossipRegistry::MAX_GOSSIP_SEED_BYTES + 1];
        assert!(reg.register_seed_payload("HostA", "target-1", &big).is_none());

        let mut exactly = vec![0u8; GossipRegistry::MAX_GOSSIP_SEED_BYTES];
        exactly[0] = 1;
        assert!(reg
            .register_seed_payload("HostA", "target-1", &exactly)
            .is_some());

        assert!(reg.register_seed_payload("HostA", "target-1", &[]).is_none());
    }

    #[test]
    fn unregister_host_removes_host_from_all_targets() {
        let mut reg = GossipRegistry::new();
        reg.register_host("HostA", "target-1");
        reg.register_host("HostB", "target-1");

        reg.unregister_host("HostA");

        let peers = reg.hosts.get("target-1").expect("target-1 should still exist");
        assert!(!peers.contains("HostA"));
        assert!(peers.contains("HostB"));
    }
}
