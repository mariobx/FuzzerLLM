#![forbid(unsafe_code)]

use std::path::PathBuf;

use clap::Parser;
use tokio::sync::oneshot;
use tokio::signal::unix::{signal, SignalKind};

mod bundle_sync;
mod capabilities;
mod client;

/// Arena agent: connects to a hub and executes assigned tasks.
#[derive(Debug, Parser)]
#[command(name = "arena-agent", version, about)]
pub struct AgentCli {
    /// Hub WebSocket URL.
    #[arg(long)]
    hub: String,

    /// Hub bearer token.
    #[arg(long, env = "FUZZERLLM_ARENA_TOKEN")]
    token: Option<String>,

    /// Host identifier reported to the hub.
    #[arg(long)]
    host_id: Option<String>,

    /// Maximum number of concurrent workers (0 = auto).
    #[arg(long, default_value_t = 0)]
    max_workers: u32,

    /// Per-task memory limit in MiB.
    #[arg(long, default_value_t = 2048)]
    mem_limit_mb: u64,

    /// Root directory for downloaded work.
    #[arg(long)]
    work_root: Option<PathBuf>,

    /// Explicitly opt in to executing created code.
    #[arg(long)]
    dangerously_execute_created_code: bool,
}

/// Compute the effective worker count from the requested value and CPU count.
fn effective_max_workers(requested: u32) -> u32 {
    if requested > 0 {
        return requested;
    }

    let cpus = num_cpus::get().max(1) as u32;
    cpus.div_ceil(2).max(1)
}

/// Validate the parsed CLI arguments and build an `AgentClientConfig`.
///
/// Returns `Err((exit_code, message))` on any validation failure.
pub fn validate_agent_cli(cli: &AgentCli) -> Result<client::AgentClientConfig, (i32, String)> {
    if !cli.dangerously_execute_created_code {
        return Err((
            2,
            "refusing to start without --dangerously-execute-created-code".to_string(),
        ));
    }

    let token = match &cli.token {
        Some(token) if !token.is_empty() => token.clone(),
        _ => {
            return Err((
                2,
                "missing or empty --token (set FUZZERLLM_ARENA_TOKEN)".to_string(),
            ))
        }
    };

    let hub = cli.hub.trim().to_string();
    if !hub.starts_with("ws://") && !hub.starts_with("wss://") {
        return Err((
            2,
            format!("invalid --hub (must start with ws:// or wss://): {hub}"),
        ));
    }

    let host_id = match &cli.host_id {
        Some(host_id) if !host_id.trim().is_empty() => capabilities::sanitize_host_id(host_id),
        _ => capabilities::default_host_id(),
    };

    let max_workers = effective_max_workers(cli.max_workers);

    let work_root = match &cli.work_root {
        Some(work_root) => work_root.clone(),
        None => std::env::temp_dir().join("fuzzerllm-arena-agent"),
    };

    Ok(client::AgentClientConfig {
        hub_ws_url: hub,
        token,
        host_id,
        max_workers,
        mem_limit_mb: cli.mem_limit_mb,
        work_root,
    })
}

/// Install a shutdown signal handler that sends once on SIGINT or SIGTERM.
fn install_shutdown_signal() -> oneshot::Receiver<()> {
    let (tx, rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        let mut sigint =
            signal(SignalKind::interrupt()).expect("failed to install SIGINT handler");
        let mut sigterm =
            signal(SignalKind::terminate()).expect("failed to install SIGTERM handler");

        tokio::select! {
            _ = sigint.recv() => {}
            _ = sigterm.recv() => {}
        }

        let _ = tx.send(());
    });

    rx
}

#[tokio::main]
async fn main() {
    let cli = AgentCli::parse();

    let cfg = match validate_agent_cli(&cli) {
        Ok(cfg) => cfg,
        Err((code, message)) => {
            eprintln!("{message}");
            std::process::exit(code);
        }
    };

    eprintln!("arena-agent starting (host_id={})", cfg.host_id);

    let shutdown_rx = install_shutdown_signal();

    if let Err(e) = client::run_agent_loop(cfg, shutdown_rx).await {
        eprintln!("agent loop terminated: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_cli() -> AgentCli {
        AgentCli::try_parse_from([
            "arena-agent",
            "--hub",
            "ws://127.0.0.1:8787/ws/agent",
            "--token",
            "secret",
            "--dangerously-execute-created-code",
        ])
        .unwrap()
    }

    #[test]
    fn missing_dangerously_execute_created_code_is_rejected() {
        let mut cli = base_cli();
        cli.dangerously_execute_created_code = false;

        let Err((code, _)) = validate_agent_cli(&cli) else {
            panic!("expected rejection without the gate flag");
        };
        assert_eq!(code, 2);
    }

    #[test]
    fn missing_token_is_rejected() {
        let mut cli = base_cli();
        cli.token = None;

        let Err((code, _)) = validate_agent_cli(&cli) else {
            panic!("expected rejection without a token");
        };
        assert_eq!(code, 2);
    }

    #[test]
    fn valid_cli_produces_sanitized_config() {
        let cli = base_cli();
        let cfg = validate_agent_cli(&cli).expect("valid CLI should succeed");

        assert_eq!(cfg.hub_ws_url, "ws://127.0.0.1:8787/ws/agent");
        assert_eq!(cfg.token, "secret");
        assert!(cfg.host_id.len() <= 48);
        assert!(cfg.max_workers >= 1);
        assert_eq!(cfg.mem_limit_mb, 2048);
    }
}
