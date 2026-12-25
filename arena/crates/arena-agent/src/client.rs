#![forbid(unsafe_code)]

use std::fmt;
use std::path::PathBuf;

use futures_util::{Sink, SinkExt, StreamExt};
use tokio::sync::oneshot;
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_tungstenite::tungstenite::http::header::{AUTHORIZATION, HeaderValue};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

use arena_core::protocol::{
    AgentHeartbeat, AgentHello, AgentWireMsg, ControlCommand,
};

use crate::capabilities;
use crate::bundle_sync;

/// Configuration for connecting the agent to the hub over WebSocket.
#[derive(Clone)]
pub struct AgentClientConfig {
    pub hub_ws_url: String,
    pub token: String,
    pub host_id: String,
    pub max_workers: u32,
    pub mem_limit_mb: u64,
    pub work_root: PathBuf,
}

impl fmt::Debug for AgentClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentClientConfig")
            .field("hub_ws_url", &self.hub_ws_url)
            .field("token", &"[REDACTED]")
            .field("host_id", &self.host_id)
            .field("max_workers", &self.max_workers)
            .field("mem_limit_mb", &self.mem_limit_mb)
            .field("work_root", &self.work_root)
            .finish()
    }
}

/// Build the WebSocket upgrade request with the bearer token attached.
pub fn build_ws_request(cfg: &AgentClientConfig) -> Result<
    tokio_tungstenite::tungstenite::http::Request<()>,
    String,
> {
    let mut request = cfg
        .hub_ws_url
        .as_str()
        .into_client_request()
        .map_err(|e| format!("invalid ws url: {e}"))?;

    let header = HeaderValue::from_str(&format!("Bearer {}", cfg.token))
        .map_err(|e| format!("invalid bearer header: {e}"))?;
    request
        .headers_mut()
        .insert(
            AUTHORIZATION,
            header,
        );

    Ok(request)
}

/// Run the agent loop, reconnecting with exponential backoff until shutdown.
pub async fn run_agent_loop(
    cfg: AgentClientConfig,
    mut shutdown_rx: oneshot::Receiver<()>,
) -> Result<(), String> {
    let mut backoff_ms: u64 = 1_000;

    loop {
        if shutdown_rx.try_recv().is_ok() {
            return Ok(());
        }

        let request = build_ws_request(&cfg)?;

        let (ws_stream, _resp) = match tokio_tungstenite::connect_async(request).await {
            Ok(pair) => pair,
            Err(e) => {
                eprintln!("agent: connect failed: {e}; retrying in {}ms", backoff_ms);
                tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)).await;
                backoff_ms = (backoff_ms * 2).min(30_000);
                continue;
            }
        };

        backoff_ms = 1_000;
        let (mut ws_tx, mut ws_rx) = ws_stream.split();

        match run_session(&cfg, &mut ws_tx, &mut ws_rx, &mut shutdown_rx).await {
            Ok(()) => {
                return Ok(());
            }
            Err(reason) => {
                eprintln!("agent: session ended: {reason}; retrying in {}ms", backoff_ms);
                tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)).await;
                backoff_ms = (backoff_ms * 2).min(30_000);
            }
        }
    }
}

async fn run_session<S, R>(
    cfg: &AgentClientConfig,
    ws_tx: &mut S,
    ws_rx: &mut R,
    shutdown_rx: &mut oneshot::Receiver<()>,
) -> Result<(), String> 
where 
    S: SinkExt<Message> + Unpin,
    R: StreamExt<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
    <S as Sink<Message>>::Error: std::fmt::Display,
{
    let capabilities = capabilities::probe_host_capabilities();

    let hello = AgentWireMsg::Hello(AgentHello {
        host_id: cfg.host_id.clone(),
        max_workers: cfg.max_workers,
        capabilities,
    });
    let payload = serde_json::to_string(&hello).map_err(|e| format!("serialize hello: {e}"))?;
    ws_tx
        .send(Message::Text(payload.into()))
        .await
        .map_err(|e| format!("send hello: {e}"))?;

    let mut active_workers: u32 = 0;
    let mut heartbeat = tokio::time::interval(std::time::Duration::from_secs(5));
    heartbeat.tick().await;

    loop {
        tokio::select! {
            biased;
            res = &mut *shutdown_rx => {
                if res.is_ok() {
                    let _ = ws_tx.send(Message::Close(None)).await;
                    return Ok(());
                }
            }
            _ = heartbeat.tick() => {
                let (_, avail) = capabilities::read_meminfo_mb();
                let heartbeat = AgentWireMsg::Heartbeat(AgentHeartbeat {
                    host_id: cfg.host_id.clone(),
                    ts_ms: chrono::Utc::now().timestamp_millis(),
                    cpu_pct: 0.0,
                    ram_used_mb: avail,
                    active_workers,
                });
                let payload = serde_json::to_string(&heartbeat)
                    .map_err(|e| format!("serialize heartbeat: {e}"))?;
                if ws_tx.send(Message::Text(payload.into())).await.is_err() {
                    return Err("heartbeat send failed".to_string());
                }
            }
            next = ws_rx.next() => {
                match next {
                    Some(Ok(Message::Text(txt))) => {
                        match serde_json::from_str::<AgentWireMsg>(&txt) {
                            Ok(AgentWireMsg::TaskAssign(task)) => {
                                let dest = cfg.work_root.join(&task.target_id);
                                match bundle_sync::download_and_extract_bundle(
                                    &task.bundle_url,
                                    &cfg.token,
                                    &task.bundle_sha256,
                                    &dest,
                                ).await {
                                    Ok(path) => {
                                        eprintln!("agent: extracted bundle to {path:?}");
                                        active_workers = active_workers.saturating_add(1);
                                    }
                                    Err(e) => {
                                        eprintln!("agent: bundle sync failed: {e}");
                                    }
                                }
                            }
                            Ok(AgentWireMsg::Control(ControlCommand::StopAll)) => {
                                active_workers = 0;
                                eprintln!("agent: StopAll received");
                            }
                            Ok(AgentWireMsg::SeedRequest { .. })
                            | Ok(AgentWireMsg::SeedPayload { .. }) => {}
                            Ok(_) => {}
                            Err(e) => {
                                eprintln!("agent: failed to parse message: {e}");
                            }
                        }
                    }
                    Some(Ok(Message::Ping(p))) => {
                        let _ = ws_tx.send(Message::Pong(p)).await;
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => {
                        return Err("connection closed".to_string());
                    }
                    _ => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_config() -> AgentClientConfig {
        AgentClientConfig {
            hub_ws_url: "ws://localhost:8080/ws".to_string(),
            token: "my-secret".to_string(),
            host_id: "host-1".to_string(),
            max_workers: 4,
            mem_limit_mb: 2048,
            work_root: PathBuf::from("/tmp/agent-work"),
        }
    }

    #[test]
    fn config_debug_redacts_token() {
        let cfg = sample_config();
        let rendered = format!("{:?}", cfg);
        assert!(
            !rendered.contains("my-secret"),
            "token must not leak: {rendered}"
        );
        assert!(rendered.contains("REDACTED"), "expected REDACTED: {rendered}");
    }

    #[test]
    fn build_ws_request_attaches_bearer_header() {
        let cfg = sample_config();
        let request = build_ws_request(&cfg).expect("request");
        let header = request
            .headers()
            .get(AUTHORIZATION)
            .expect("authorization header present");
        assert_eq!(header.to_str().unwrap(), "Bearer my-secret");
    }
}
