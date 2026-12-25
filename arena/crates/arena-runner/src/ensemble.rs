use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

use arena_core::protocol::WsServerMsg;
use crate::sandbox::RunnerError;

const DEFAULT_MAX_SEED_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone)]
pub struct EnsembleLaneDir {
    pub target_id: String,
    pub lane_id: String,
    pub corpus_dir: PathBuf,
    pub import_dir: PathBuf,
}

#[derive(Debug, Clone, Default)]
pub struct SyncStats {
    pub seeds_discovered: usize,
    pub seeds_copied: usize,
    pub events: Vec<WsServerMsg>,
}

#[derive(Debug, Clone)]
pub struct EnsembleCoordinator {
    pub max_seed_bytes: usize,
    pub seen_per_target: HashMap<String, HashSet<[u8; 32]>>,
    pub seen_per_lane: HashMap<String, HashSet<[u8; 32]>>,
}

impl Default for EnsembleCoordinator {
    fn default() -> Self {
        Self {
            max_seed_bytes: DEFAULT_MAX_SEED_BYTES,
            seen_per_target: HashMap::new(),
            seen_per_lane: HashMap::new(),
        }
    }
}

impl EnsembleCoordinator {
    pub fn new(max_seed_bytes: usize) -> Self {
        Self {
            max_seed_bytes: if max_seed_bytes == 0 {
                DEFAULT_MAX_SEED_BYTES
            } else {
                max_seed_bytes
            },
            seen_per_target: HashMap::new(),
            seen_per_lane: HashMap::new(),
        }
    }

    pub fn default_coordinator() -> Self {
        Self::default()
    }

    fn is_skippable_name(name: &str) -> bool {
        if name.starts_with('.') {
            return true;
        }
        if name.starts_with("crash-")
            || name.starts_with("oom-")
            || name.starts_with("timeout-")
            || name.starts_with("README")
        {
            return true;
        }
        false
    }

    fn hash_file(path: &Path) -> Result<[u8; 32], RunnerError> {
        let contents = std::fs::read(path)?;
        let mut hasher = Sha256::new();
        hasher.update(&contents);
        Ok(hasher.finalize().into())
    }

    fn copy_seed_atomic(src: &Path, dest: &Path) -> Result<(), RunnerError> {
        if dest.exists() {
            return Ok(());
        }
        if let Some(parent) = dest.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let tmp = dest.with_extension("sync.tmp");
        std::fs::copy(src, &tmp)?;
        std::fs::rename(&tmp, dest)?;
        Ok(())
    }

    pub fn sync_once(
        &mut self,
        lanes: &[EnsembleLaneDir],
        now_ms: i64,
    ) -> Result<SyncStats, RunnerError> {
        let mut stats = SyncStats::default();

        let mut by_target: HashMap<&str, Vec<usize>> = HashMap::new();
        for (idx, lane) in lanes.iter().enumerate() {
            by_target
                .entry(lane.target_id.as_str())
                .or_default()
                .push(idx);
        }

        for (_target_id, lane_indices) in by_target {
            let mut discovered: Vec<(usize, [u8; 32], PathBuf)> = Vec::new();

            for &idx in &lane_indices {
                let lane = &lanes[idx];
                let entries = match std::fs::read_dir(&lane.corpus_dir) {
                    Ok(entries) => entries,
                    Err(_) => continue,
                };
                for entry in entries {
                    let entry = match entry {
                        Ok(entry) => entry,
                        Err(_) => continue,
                    };
                    let path = entry.path();
                    let meta = match std::fs::symlink_metadata(&path) {
                        Ok(meta) => meta,
                        Err(_) => continue,
                    };
                    if !meta.file_type().is_file() {
                        continue;
                    }
                    let fname = entry.file_name();
                    let name = match fname.to_str() {
                        Some(name) => name,
                        None => continue,
                    };
                    if Self::is_skippable_name(name) {
                        continue;
                    }
                    if meta.len() as usize > self.max_seed_bytes {
                        continue;
                    }
                    let hash = match Self::hash_file(&path) {
                        Ok(hash) => hash,
                        Err(_) => continue,
                    };
                    stats.seeds_discovered += 1;
                    discovered.push((idx, hash, path));
                }
            }

            for &(from_idx, hash, ref src_path) in &discovered {
                let from_lane = &lanes[from_idx];
                self.seen_per_target
                    .entry(from_lane.target_id.clone())
                    .or_default()
                    .insert(hash);
                self.seen_per_lane
                    .entry(from_lane.lane_id.clone())
                    .or_default()
                    .insert(hash);

                for &to_idx in &lane_indices {
                    if to_idx == from_idx {
                        continue;
                    }
                    let to_lane = &lanes[to_idx];
                    let peer_seen = self
                        .seen_per_lane
                        .entry(to_lane.lane_id.clone())
                        .or_default();
                    if peer_seen.contains(&hash) {
                        continue;
                    }
                    let dest = to_lane.import_dir.join(format!("sync_{}", hex16(&hash)));
                    Self::copy_seed_atomic(src_path, &dest)?;
                    peer_seen.insert(hash);
                    stats.seeds_copied += 1;
                    self.seen_per_lane
                        .entry(to_lane.lane_id.clone())
                        .or_default()
                        .insert(hash);
                    self.seen_per_target
                        .entry(to_lane.target_id.clone())
                        .or_default()
                        .insert(hash);
                    stats.events.push(WsServerMsg::CorpusSyncEvent {
                        from_lane: from_lane.lane_id.clone(),
                        to_lane: to_lane.lane_id.clone(),
                        seeds_copied: 1,
                        ts_ms: now_ms,
                    });
                }
            }
        }

        Ok(stats)
    }

    pub fn spawn_sync_loop(
        mut self,
        lanes: Vec<EnsembleLaneDir>,
        interval_secs: u64,
        ws_tx: mpsc::Sender<WsServerMsg>,
        mut shutdown_rx: tokio::sync::oneshot::Receiver<()>,
    ) -> tokio::task::JoinHandle<()> {
        let interval = tokio::time::Duration::from_secs(interval_secs.max(1));
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        break;
                    }
                    _ = tokio::time::sleep(interval) => {
                        if ws_tx.is_closed() {
                            break;
                        }
                        let now_ms = now_unix_ms();
                        if let Ok(stats) = self.sync_once(&lanes, now_ms) {
                            for event in stats.events {
                                if ws_tx.send(event).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                }
            }
        })
    }
}

fn hex16(hash: &[u8; 32]) -> String {
    let mut out = String::with_capacity(16);
    for byte in hash.iter().take(8) {
        out.push_str(&format!("{:02x}", byte));
    }
    out
}

fn now_unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_seed(dir: &Path, name: &str, contents: &[u8]) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(name), contents).unwrap();
    }

    fn make_lane(target: &str, lane: &str, corpus: &str, import: &str) -> EnsembleLaneDir {
        EnsembleLaneDir {
            target_id: target.to_string(),
            lane_id: lane.to_string(),
            corpus_dir: PathBuf::from(corpus),
            import_dir: PathBuf::from(import),
        }
    }

    #[test]
    fn three_lanes_exchange_distinct_seeds_once() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let base = tmp.path();
        for lane in ["asan", "ubsan", "aflpp"] {
            let _ = std::fs::create_dir_all(base.join(lane).join("corpus"));
            let _ = std::fs::create_dir_all(base.join(lane).join("import"));
        }

        let lanes = vec![
            make_lane("t1", "asan", &base.join("asan/corpus").to_string_lossy(), &base.join("asan/import").to_string_lossy()),
            make_lane("t1", "ubsan", &base.join("ubsan/corpus").to_string_lossy(), &base.join("ubsan/import").to_string_lossy()),
            make_lane("t1", "aflpp", &base.join("aflpp/corpus").to_string_lossy(), &base.join("aflpp/import").to_string_lossy()),
        ];

        write_seed(&base.join("asan/corpus"), "seed_asan", b"payload-asan");
        write_seed(&base.join("ubsan/corpus"), "seed_ubsan", b"payload-ubsan");
        write_seed(&base.join("aflpp/corpus"), "seed_aflpp", b"payload-aflpp");

        let mut coord = EnsembleCoordinator::default_coordinator();
        let stats = coord.sync_once(&lanes, 1_700_000_000).expect("sync_once ok");

        assert_eq!(stats.seeds_discovered, 3, "each lane has one seed");
        assert_eq!(stats.seeds_copied, 6, "each of the 3 seeds fans out to 2 peers");

        for lane in ["asan", "ubsan", "aflpp"] {
            let import_dir = base.join(lane).join("import");
            let entries: Vec<_> = std::fs::read_dir(&import_dir)
                .unwrap()
                .filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().to_string())
                .collect();
            assert_eq!(entries.len(), 2, "lane {} import should have 2 seeds", lane);
        }
    }

    #[test]
    fn repeated_syncs_copy_nothing() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let base = tmp.path();
        for lane in ["asan", "ubsan", "aflpp"] {
            let _ = std::fs::create_dir_all(base.join(lane).join("corpus"));
            let _ = std::fs::create_dir_all(base.join(lane).join("import"));
        }

        let lanes = vec![
            make_lane("t1", "asan", &base.join("asan/corpus").to_string_lossy(), &base.join("asan/import").to_string_lossy()),
            make_lane("t1", "ubsan", &base.join("ubsan/corpus").to_string_lossy(), &base.join("ubsan/import").to_string_lossy()),
            make_lane("t1", "aflpp", &base.join("aflpp/corpus").to_string_lossy(), &base.join("aflpp/import").to_string_lossy()),
        ];

        write_seed(&base.join("asan/corpus"), "seed_asan", b"payload-asan");
        write_seed(&base.join("ubsan/corpus"), "seed_ubsan", b"payload-ubsan");
        write_seed(&base.join("aflpp/corpus"), "seed_aflpp", b"payload-aflpp");

        let mut coord = EnsembleCoordinator::default_coordinator();
        let first = coord.sync_once(&lanes, 1).expect("sync 1 ok");
        assert_eq!(first.seeds_copied, 6);

        let second = coord.sync_once(&lanes, 2).expect("sync 2 ok");
        assert_eq!(second.seeds_copied, 0, "no ping-pong on 2nd pass");
        assert!(second.events.is_empty());

        let third = coord.sync_once(&lanes, 3).expect("sync 3 ok");
        assert_eq!(third.seeds_copied, 0, "no ping-pong on 3rd pass");
        assert!(third.events.is_empty());
    }

    #[test]
    fn ignored_files_and_oversize_seeds() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let base = tmp.path();
        let _ = std::fs::create_dir_all(base.join("corpus"));
        let _ = std::fs::create_dir_all(base.join("import"));

        let lanes = vec![make_lane(
            "t1",
            "asan",
            &base.join("corpus").to_string_lossy(),
            &base.join("import").to_string_lossy(),
        )];

        write_seed(&base.join("corpus"), "good_seed", b"real-seed");
        write_seed(&base.join("corpus"), "crash-abc", b"should-ignore");
        write_seed(&base.join("corpus"), "oom-1", b"should-ignore");
        write_seed(&base.join("corpus"), "timeout-1", b"should-ignore");
        write_seed(&base.join("corpus"), "README.md", b"should-ignore");
        write_seed(&base.join("corpus"), ".hidden", b"should-ignore");

        let big = vec![0u8; 2048];
        write_seed(&base.join("corpus"), "big_seed", &big);

        let mut coord = EnsembleCoordinator::new(1024);
        let stats = coord.sync_once(&lanes, 1).expect("sync ok");

        assert_eq!(stats.seeds_discovered, 1, "only good_seed counts");
        assert_eq!(stats.seeds_copied, 0, "single lane has no peers");
    }
}
