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
    let token = std::env::var(&args.token_env).ok().filter(|t| !t.is_empty());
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

    let maint = Arc::clone(&orch);
    let interval = Duration::from_secs(args.maintenance_secs.max(1));
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        tick.tick().await;
        loop {
            tick.tick().await;
            match maint.run_maintenance().await {
                Ok(r) => tracing::debug!(?r, "maintenance"),
                Err(e) => tracing::warn!(error = %e, "maintenance failed"),
            }
        }
    });

    let app = router(AppState { orchestrator: Arc::clone(&orch), token: token.map(Arc::from) });
    let listener = tokio::net::TcpListener::bind(args.bind).await?;
    tracing::info!(addr = %listener.local_addr()?, "agent-swarmd listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    tracing::info!("draining");
    orch.shutdown(Duration::from_secs(10)).await;
    Ok(())
}
