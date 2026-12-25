use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path as AxumPath, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

use arena_core::{AgentTaskAssign, AgentWireMsg, HostNodeStatus, WsServerMsg};
use arena_runner::gossip::GossipRegistry;

use crate::state::AppState;

pub struct AgentHub {
    pub senders: HashMap<String, mpsc::Sender<AgentWireMsg>>,
    pub assignments: HashMap<String, Vec<AgentTaskAssign>>,
    pub gossip: GossipRegistry,
    pub bundle_cache: HashMap<String, (PathBuf, String)>,
}

impl AgentHub {
    pub fn new() -> Self {
        Self {
            senders: HashMap::new(),
            assignments: HashMap::new(),
            gossip: GossipRegistry::new(),
            bundle_cache: HashMap::new(),
        }
    }

    pub fn build_target_bundle(
        target: &arena_core::TargetSpec,
        _source_root: &Path,
        out_dir: &Path,
    ) -> Result<(PathBuf, String), std::io::Error> {
        let archive_path = out_dir.join("bundle.tar.zst");
        let file = std::fs::File::create(&archive_path)?;
        let encoder = zstd::stream::write::Encoder::new(file, 3)?;
        let mut builder = tar::Builder::new(encoder);

        let binary_path = target.binary_path.as_ref();
        if let Some(p) = binary_path {
            if p.exists() {
                builder.append_path(p)?;
            } else {
                let mut header = tar::Header::new_gnu();
                header.set_size(12);
                header.set_mode(0o644);
                builder.append_data(&mut header, "manifest.txt", &b"arena-bundle"[..])?;
            }
        } else {
            let mut header = tar::Header::new_gnu();
            header.set_size(12);
            header.set_mode(0o644);
            builder.append_data(&mut header, "manifest.txt", &b"arena-bundle"[..])?;
        }

        let encoder = builder.into_inner()?;
        encoder.finish()?;

        let bytes = std::fs::read(&archive_path)?;
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        let sha256 = format!("{:x}", hasher.finalize());

        Ok((archive_path, sha256))
    }

    pub fn assign_lane(&mut self, host_id: &str, task: AgentTaskAssign) -> bool {
        self.assignments
            .entry(host_id.to_string())
            .or_default()
            .push(task.clone());
        if let Some(sender) = self.senders.get(host_id) {
            let msg = AgentWireMsg::TaskAssign(task);
            if sender.try_send(msg).is_ok() {
                return true;
            }
        }
        false
    }

    pub fn handle_disconnect(&mut self, host_id: &str) -> Vec<AgentTaskAssign> {
        self.senders.remove(host_id);
        self.gossip.unregister_host(host_id);
        self.assignments.remove(host_id).unwrap_or_default()
    }
}

impl Default for AgentHub {
    fn default() -> Self {
        Self::new()
    }
}

pub async fn agent_ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    if state.is_replay() {
        return (StatusCode::CONFLICT, "replay mode is read-only").into_response();
    }
    ws.on_upgrade(move |socket| agent_ws_inner(state, socket))
}

async fn agent_ws_inner(state: Arc<AppState>, socket: WebSocket) {
    let (mut ws_tx, mut ws_rx) = socket.split();
    let (tx, mut rx) = mpsc::channel::<AgentWireMsg>(64);
    let mut host_id: Option<String> = None;

    loop {
        tokio::select! {
            Some(msg) = ws_rx.next() => {
                let msg = match msg {
                    Ok(m) => m,
                    Err(_) => break,
                };
                if let Message::Text(text) = msg {
                    let wire: AgentWireMsg = match serde_json::from_str(&text) {
                        Ok(w) => w,
                        Err(_) => continue,
                    };

                    match wire {
                        AgentWireMsg::Hello(hello) => {
                            let hid = hello.host_id.clone();
                            host_id = Some(hid.clone());
                            state.agent_hub.lock().await.senders.insert(hid.clone(), tx.clone());

                            let status = HostNodeStatus {
                                host_id: hid.clone(),
                                online: true,
                                last_heartbeat_ms: chrono::Utc::now().timestamp_millis(),
                                max_workers: hello.max_workers,
                                active_workers: 0,
                                cpu_pct: 0.0,
                                ram_used_mb: 0,
                                ram_total_mb: hello.capabilities.total_ram_mb,
                                execs_per_sec: 0.0,
                                capabilities: hello.capabilities,
                            };
                            state.fleet_hosts.write().await.insert(hid, status);
                            let hosts = state.fleet_hosts.read().await.values().cloned().collect();
                            state.broadcast(WsServerMsg::FleetStatus { hosts });
                        }
                        AgentWireMsg::Heartbeat(hb) => {
                            let mut hosts = state.fleet_hosts.write().await;
                            if let Some(h) = hosts.get_mut(&hb.host_id) {
                                h.last_heartbeat_ms = hb.ts_ms;
                                h.cpu_pct = hb.cpu_pct;
                                h.ram_used_mb = hb.ram_used_mb;
                                h.active_workers = hb.active_workers;
                                h.online = true;
                            }
                        }
                        AgentWireMsg::Telemetry { host_id: msg_host, workers } => {
                            let now_ms = chrono::Utc::now().timestamp_millis();
                            let mut hosts = state.fleet_hosts.write().await;
                            let mut agg = state.aggregator.lock().await;
                            for w in &workers {
                                agg.ingest_worker(w.clone(), now_ms);
                            }
                            if let Some(h) = hosts.get_mut(&msg_host) {
                                h.active_workers = workers.len() as u32;
                                h.execs_per_sec = workers.iter().map(|w| w.execs_per_sec).sum::<f64>();
                                h.last_heartbeat_ms = now_ms;
                            }
                        }
                        AgentWireMsg::Logs { host_id: _, lines } => {
                            for line in lines {
                                state.push_log(line).await;
                            }
                        }
                        AgentWireMsg::SeedAnnounce { host_id: msg_host, target_id, sha256s } => {
                            let novel = {
                                let mut hub = state.agent_hub.lock().await;
                                hub.gossip.record_host_announce(&msg_host, &target_id, &sha256s)
                            };
                            if !novel.is_empty() {
                                let _ = tx.send(AgentWireMsg::SeedRequest { target_id, sha256s: novel }).await;
                            }
                        }
                        AgentWireMsg::SeedPayload { target_id, sha256, bytes_b64 } => {
                            if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(&bytes_b64) {
                                let from_host = host_id.as_deref().unwrap_or("unknown");
                                let targets = {
                                    let mut hub = state.agent_hub.lock().await;
                                    hub.gossip.register_seed_payload(from_host, &target_id, &bytes)
                                };
                                if let Some((_sha, peers)) = targets {
                                    let hub = state.agent_hub.lock().await;
                                    for peer in peers {
                                        if let Some(peer_tx) = hub.senders.get(&peer) {
                                            let _ = peer_tx.try_send(AgentWireMsg::SeedPayload {
                                                target_id: target_id.clone(),
                                                sha256: sha256.clone(),
                                                bytes_b64: bytes_b64.clone()
                                            });
                                        }
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            Some(out_msg) = rx.recv() => {
                if let Ok(json) = serde_json::to_string(&out_msg) {
                    if ws_tx.send(Message::Text(json.into())).await.is_err() { break; }
                }
            }
        }
    }

    if let Some(hid) = host_id {
        state.agent_hub.lock().await.handle_disconnect(&hid);
        let mut hosts = state.fleet_hosts.write().await;
        if let Some(h) = hosts.get_mut(&hid) {
            h.online = false;
        }
        let fleet = hosts.values().cloned().collect();
        state.broadcast(WsServerMsg::FleetStatus { hosts: fleet });
    }
}

pub async fn download_bundle_handler(
    AxumPath(target_id): AxumPath<String>,
    State(state): State<Arc<AppState>>,
) -> Response {
    if target_id.contains("..") || target_id.contains('/') || target_id.contains('\\') {
        return (StatusCode::BAD_REQUEST, "invalid target_id").into_response();
    }

    let bundle = state.agent_hub.lock().await.bundle_cache.get(&target_id).cloned();
    if let Some((path, sha)) = bundle {
        match std::fs::read(path) {
            Ok(bytes) => {
                let mut resp = Response::new(Body::from(bytes));
                resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
                resp.headers_mut().insert("X-Arena-Sha256", HeaderValue::from_str(&sha).unwrap_or(HeaderValue::from_static("")));
                resp
            }
            Err(_) => (StatusCode::NOT_FOUND, "bundle missing").into_response(),
        }
    } else {
        (StatusCode::NOT_FOUND, "bundle not found").into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arena_core::TargetSpec;

    #[test]
    fn test_build_target_bundle_sha256() {
        let target = TargetSpec {
            id: "t1".into(),
            name: "T1".into(),
            language: arena_core::Language::Rust,
            harness_path: PathBuf::from("h.rs"),
            binary_path: None,
            corpus_dir: PathBuf::from("c"),
            dict_path: None,
            source_files: vec![],
            lanes: vec![],
            static_reachability: None,
            static_blockers: vec![],
        };
        let root = std::env::temp_dir().join("arena_test_src");
        let out = std::env::temp_dir().join("arena_test_out");
        std::fs::create_dir_all(&root).ok();
        std::fs::create_dir_all(&out).ok();
        let (path, sha) = AgentHub::build_target_bundle(&target, &root, &out).unwrap();
        assert!(!sha.is_empty());
        assert!(path.ends_with("bundle.tar.zst"));
    }

    #[test]
    fn test_assign_lane() {
        let mut hub = AgentHub::new();
        let task = AgentTaskAssign {
            target_id: "t1".into(),
            lane_id: "l1".into(),
            workers: 2,
            bundle_url: "http://x".into(),
            bundle_sha256: "abc".into(),
            duration_secs: 60,
            mem_limit_mb: 512,
        };
        let (tx, _rx) = mpsc::channel(8);
        hub.senders.insert("h1".into(), tx);
        assert!(hub.assign_lane("h1", task.clone()));
        assert_eq!(hub.assignments.get("h1").unwrap().len(), 1);
    }

    #[test]
    fn test_handle_disconnect_failover() {
        let mut hub = AgentHub::new();
        let task = AgentTaskAssign {
            target_id: "t1".into(),
            lane_id: "l1".into(),
            workers: 1,
            bundle_url: "http://x".into(),
            bundle_sha256: "abc".into(),
            duration_secs: 60,
            mem_limit_mb: 512,
        };
        hub.assign_lane("h1", task.clone());
        let orphans = hub.handle_disconnect("h1");
        assert_eq!(orphans.len(), 1);
        assert!(!hub.senders.contains_key("h1"));
        assert!(!hub.assignments.contains_key("h1"));
    }
}
