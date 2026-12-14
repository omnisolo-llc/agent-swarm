//! `agent-swarmd` — agent-swarm control-plane daemon.

use agent_swarm_server::config::{DaemonConfig, default_state_dir};
use agent_swarm_server::{AppState, router, validate_bind};
use clap::Parser;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// agent-swarm control-plane daemon (HTTP/SSE).
#[derive(Debug, Parser)]
#[command(name = "agent-swarmd", version, about)]
struct Args {
    /// Address to bind (loopback by default).
    #[arg(long, default_value = "127.0.0.1:7878", env = "AGENT_SWARM_BIND")]
    bind: SocketAddr,
    /// Name of the environment variable holding the bearer token.
    #[arg(long, default_value = "AGENT_SWARM_TOKEN")]
    token_env: String,
    /// Allow binding non-loopback addresses (requires a token).
    #[arg(long)]
    allow_remote: bool,
    /// JSON configuration file.
    #[arg(long, env = "AGENT_SWARM_CONFIG")]
    config: Option<PathBuf>,
    /// State directory (overrides the config file).
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Maintenance interval in seconds.
    #[arg(long, default_value_t = 30)]
    maintenance_secs: u64,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let args = Args::parse();
    let token = match std::env::var(&args.token_env) {
        Ok(raw) if raw.is_empty() => None,
        Ok(raw) => {
            if !agent_swarm_server::is_valid_configured_token(&raw) {
                return Err(format!(
                    "{} must not be whitespace-only, padded with whitespace, or contain control characters",
                    args.token_env
                )
                .into());
            }
            Some(raw)
        }
        Err(std::env::VarError::NotPresent) => None,
        Err(e) => return Err(e.into()),
    };
    validate_bind(&args.bind, token.as_deref(), args.allow_remote)?;
    if token.is_none() {
        tracing::warn!("no bearer token configured; serving unauthenticated on loopback only");
    }

    let mut cfg: DaemonConfig = match &args.config {
        Some(path) => serde_json::from_slice(&std::fs::read(path)?)?,
        None => DaemonConfig::default(),
    };
    if let Some(dir) = args.state_dir {
        cfg.state_dir = Some(dir);
    }
    if cfg.state_dir.is_none() {
        cfg.state_dir = Some(default_state_dir());
    }
    let orch = cfg.build().await?;

    #[cfg(unix)]
    if agent_swarm_sandbox::is_pid1_or_subreaper() {
        tokio::spawn(async {
            let Ok(mut sigchld) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::child()) else {
                return;
            };
            while sigchld.recv().await.is_some() {
                // Brief yield so direct children can claim exit status before orphan reaping.
                tokio::time::sleep(Duration::from_millis(50)).await;
                let tracked = agent_swarm_sandbox::tracked_child_pids();
                let reaped = agent_swarm_sandbox::reap_orphan_zombies(&tracked);
                if reaped > 0 {
                    tracing::debug!(reaped, "reaped orphan zombie children");
                }
            }
        });
    }

    let maint = Arc::clone(&orch);
    let interval = Duration::from_secs(args.maintenance_secs.max(1));
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tick.tick().await;
        loop {
            tick.tick().await;
            match maint.run_maintenance().await {
                Ok(r) => tracing::debug!(?r, "maintenance"),
                Err(e) => tracing::warn!(error = %e, "maintenance failed"),
            }
            if agent_swarm_sandbox::is_pid1_or_subreaper() {
                let tracked = agent_swarm_sandbox::tracked_child_pids();
                let _ = agent_swarm_sandbox::reap_orphan_zombies(&tracked);
            }
        }
    });

    let app = router(AppState { orchestrator: Arc::clone(&orch), token: token.map(Arc::from) });
    let listener = tokio::net::TcpListener::bind(args.bind).await?;
    tracing::info!(addr = %listener.local_addr()?, "agent-swarmd listening");
    axum::serve(listener, app).with_graceful_shutdown(shutdown_signal()).await?;
    tracing::info!("draining");
    orch.shutdown(Duration::from_secs(10)).await;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}
