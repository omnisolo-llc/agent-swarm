use crate::env_guard::EnvPolicy;
use crate::microvm::CommandTemplate;
use agent_swarm_core::{
    NetworkMode, ReadOnlyMount, RedactedMap, Result, SandboxHandle, SandboxSpec, SandboxTier, SwarmError,
    WorkspaceIsolation,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

/// Label carrying the sandbox id.
pub const LABEL_SANDBOX: &str = "agent-swarm.sandbox";
/// Label carrying the owning process id.
pub const LABEL_OWNER_PID: &str = "agent-swarm.owner-pid";
/// Label carrying the owning host name.
pub const LABEL_OWNER_HOST: &str = "agent-swarm.owner-host";
/// Label carrying the tenant id.
pub const LABEL_TENANT: &str = "agent-swarm.tenant";
/// Label carrying the creation timestamp (ms since epoch) for TTL reaping.
pub const LABEL_CREATED_AT_MS: &str = "agent-swarm.created-at-ms";
/// Label carrying the configured container TTL in ms.
pub const LABEL_TTL_MS: &str = "agent-swarm.ttl-ms";

/// In-container mount point of the read-only source tree for ephemeral copies.
pub const SOURCE_MOUNT: &str = "/agent-swarm-src";

pub(crate) use crate::env_guard::PROTECTED_KEYS;

/// Host variables forwarded to the container CLI itself (never into the sandbox).
pub(super) const CLI_HOST_ENV: &[&str] =
    &["PATH", "HOME", "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "CONTAINER_HOST", "XDG_RUNTIME_DIR"];

pub(super) fn default_docker_api_version() -> String {
    "v1.45".into()
}

/// Transport used by [`DockerProvider`] to drive containers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum DockerTransport {
    /// Invoke the local `docker` or `podman` CLI binary.
    #[default]
    Cli,
    /// Talk directly to the Docker Engine REST API over a Unix socket
    /// (`unix:///var/run/docker.sock`) or restricted HTTP socket proxy
    /// (`http://docker-socket-proxy:2375`).
    EngineApi {
        /// Explicit endpoint (`http://...`, `tcp://...`, `unix://...`); when
        /// `None`, falls back to `DOCKER_HOST` or `unix:///var/run/docker.sock`.
        #[serde(default)]
        endpoint: Option<String>,
        /// Docker Engine API version prefix (default `v1.45`).
        #[serde(default = "default_docker_api_version")]
        api_version: String,
    },
}

/// How `reset_slot` restores a warm container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DockerResetMode {
    /// Wipe `HOME`, `TMPDIR` and the workspace via `exec` (and terminate lingering non-PID-1 processes).
    Exec,
    /// Restart the container (kills every process, remounts every tmpfs).
    #[default]
    Restart,
}

/// Docker / Podman provider configuration.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DockerConfig {
    /// Transport (`Cli` or direct Docker Engine API over Unix socket / socket proxy).
    pub transport: DockerTransport,
    /// Container CLI (`docker` or `podman`, or an absolute path).
    pub cli: String,
    /// Image used when the spec does not name one.
    pub default_image: String,
    /// Explicit image allowlist (exact names or trailing `*` prefix wildcards).
    /// When empty, only `default_image` is permitted.
    pub allowed_images: Vec<String>,
    /// Network attached for `NetworkMode::ProxyOnly` (e.g. `agent-llm-net`);
    /// when unset, proxy-only sandboxes fail closed to `--network none`.
    pub proxy_network: Option<String>,
    /// Network used for `NetworkMode::Host` (single-tenant only; rejected when
    /// `deny_host_network` is `true`).
    pub host_network: String,
    /// Refuse `NetworkMode::Host` and reject sensitive internal/gateway network names.
    pub deny_host_network: bool,
    /// Refuse arbitrary host bind mounts (`spec.source_workspace` outside
    /// `allowed_bind_roots`).
    pub deny_host_bind_mounts: bool,
    /// Host directories permitted for read-only bind mounts when
    /// `deny_host_bind_mounts` is `true`.
    pub allowed_bind_roots: Vec<PathBuf>,
    /// Operator-configured read-only host mounts (e.g. shared skills directory).
    pub read_only_mounts: Vec<ReadOnlyMount>,
    /// Optional OCI runtime (e.g. `runsc` for gVisor). Setting `runsc` promotes
    /// the provider tier to [`SandboxTier::Gvisor`].
    pub runtime: Option<String>,
    /// Optional seccomp profile path.
    pub seccomp_profile: Option<String>,
    /// In-container user.
    pub user: String,
    /// In-container `HOME`.
    pub home: String,
    /// In-container `TMPDIR`.
    pub tmp: String,
    /// In-container workspace.
    pub workdir: String,
    /// `PATH` inside the container.
    pub path: String,
    /// Size of each tmpfs mount in MiB.
    pub tmpfs_mb: u64,
    /// Long-running keepalive command.
    pub keepalive: Vec<String>,
    /// Reset strategy.
    pub reset_mode: DockerResetMode,
    /// Timeout for container CLI / Engine API calls.
    pub cli_timeout_ms: u64,
    /// Environment sanitization policy (unconditional internal/gateway scrubbing +
    /// optional AI-key-only allowlist).
    pub env_policy: EnvPolicy,
    /// Hard ceiling on live containers owned by this provider (`None` = unlimited).
    pub max_concurrent_containers: Option<usize>,
    /// Maximum container lifetime in milliseconds before TTL reaping.
    pub container_ttl_ms: Option<u64>,
    /// Optional custom host-side exec command template for `wrap_process` in
    /// `EngineApi` mode (placeholders: `{id}`, `{native_id}`, `{cwd}`, `{endpoint}`, `{env}`).
    pub exec_wrapper: Option<CommandTemplate>,
    /// Environment of the container CLI process (host side only).
    #[serde(default, skip_serializing)]
    pub cli_env: BTreeMap<String, String>,
}

impl fmt::Debug for DockerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DockerConfig")
            .field("transport", &self.transport)
            .field("cli", &self.cli)
            .field("default_image", &self.default_image)
            .field("allowed_images", &self.allowed_images)
            .field("proxy_network", &self.proxy_network)
            .field("host_network", &self.host_network)
            .field("deny_host_network", &self.deny_host_network)
            .field("deny_host_bind_mounts", &self.deny_host_bind_mounts)
            .field("allowed_bind_roots", &self.allowed_bind_roots)
            .field("read_only_mounts", &self.read_only_mounts)
            .field("runtime", &self.runtime)
            .field("seccomp_profile", &self.seccomp_profile)
            .field("user", &self.user)
            .field("home", &self.home)
            .field("tmp", &self.tmp)
            .field("workdir", &self.workdir)
            .field("path", &self.path)
            .field("tmpfs_mb", &self.tmpfs_mb)
            .field("keepalive", &self.keepalive)
            .field("reset_mode", &self.reset_mode)
            .field("cli_timeout_ms", &self.cli_timeout_ms)
            .field("env_policy", &self.env_policy)
            .field("max_concurrent_containers", &self.max_concurrent_containers)
            .field("container_ttl_ms", &self.container_ttl_ms)
            .field("exec_wrapper", &self.exec_wrapper)
            .field("cli_env", &RedactedMap(&self.cli_env))
            .finish()
    }
}

impl Default for DockerConfig {
    fn default() -> Self {
        Self {
            transport: DockerTransport::Cli,
            cli: "docker".into(),
            default_image: "debian:stable-slim".into(),
            allowed_images: Vec::new(),
            proxy_network: None,
            host_network: "bridge".into(),
            deny_host_network: false,
            deny_host_bind_mounts: false,
            allowed_bind_roots: Vec::new(),
            read_only_mounts: Vec::new(),
            runtime: None,
            seccomp_profile: None,
            user: "65534:65534".into(),
            home: "/home/agent".into(),
            tmp: "/tmp".into(),
            workdir: "/workspace".into(),
            path: "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into(),
            tmpfs_mb: 512,
            keepalive: vec!["sleep".into(), "infinity".into()],
            reset_mode: DockerResetMode::Restart,
            cli_timeout_ms: 120_000,
            env_policy: EnvPolicy::default(),
            max_concurrent_containers: None,
            container_ttl_ms: None,
            exec_wrapper: None,
            cli_env: BTreeMap::new(),
        }
    }
}

impl DockerConfig {
    /// Config for `cli` with the CLI environment captured from this host.
    pub fn new(cli: impl Into<String>) -> Self {
        Self { cli: cli.into(), ..Self::default() }.with_host_cli_env()
    }

    /// Hardened on-demand Docker Engine API configuration (safe by default):
    /// talks directly to `endpoint` (e.g. `http://docker-socket-proxy:2375` or
    /// `unix:///var/run/docker.sock`), pins containers to `proxy_network`
    /// (e.g. `agent-llm-net`), denies host networking and arbitrary host bind
    /// mounts, enables AI-key-only env scrubbing, and enforces container cap
    /// and TTL reaping.
    pub fn on_demand(endpoint: impl Into<String>, proxy_network: impl Into<String>) -> Self {
        Self {
            transport: DockerTransport::EngineApi {
                endpoint: Some(endpoint.into()),
                api_version: default_docker_api_version(),
            },
            proxy_network: Some(proxy_network.into()),
            deny_host_network: true,
            deny_host_bind_mounts: true,
            env_policy: EnvPolicy::ai_keys_only(),
            max_concurrent_containers: Some(16),
            container_ttl_ms: Some(3_600_000),
            ..Self::default()
        }
    }

    /// Enable the gVisor (`runsc`) OCI runtime, promoting tier to [`SandboxTier::Gvisor`].
    #[must_use]
    pub fn with_gvisor(mut self) -> Self {
        self.runtime = Some("runsc".into());
        self
    }

    /// Restrict spawned containers to the given allowed image patterns.
    #[must_use]
    pub fn with_allowed_images(mut self, images: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.allowed_images = images.into_iter().map(Into::into).collect();
        self
    }

    /// Capture the host variables the container CLI needs (`PATH`,
    /// `DOCKER_HOST`, ...). They are used only for the CLI process.
    #[must_use]
    pub fn with_host_cli_env(mut self) -> Self {
        for key in CLI_HOST_ENV {
            if let Ok(v) = std::env::var(key) {
                self.cli_env.insert((*key).into(), v);
            }
        }
        self
    }

    pub(super) fn uid_gid(&self) -> (&str, &str) {
        self.user.split_once(':').unwrap_or((self.user.as_str(), self.user.as_str()))
    }

    pub(super) fn is_gvisor(&self) -> bool {
        self.runtime.as_deref().is_some_and(|r| {
            let l = r.trim().to_ascii_lowercase();
            matches!(l.as_str(), "runsc" | "runsc-kvm" | "gvisor")
        })
    }
}

pub(crate) fn validate_id(id: &str) -> Result<()> {
    let ok = !id.is_empty()
        && id.len() <= 63
        && id.as_bytes()[0].is_ascii_alphanumeric()
        && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if ok { Ok(()) } else { Err(SwarmError::InvalidRequest(format!("invalid sandbox id `{id}`"))) }
}

pub(super) fn validate_positional(what: &str, v: &str) -> Result<()> {
    if v.is_empty() || v.starts_with('-') || v.chars().any(char::is_control) {
        return Err(SwarmError::InvalidRequest(format!("invalid {what} `{v}`")));
    }
    Ok(())
}

pub(crate) fn pid_alive(pid: u32) -> bool {
    let Ok(pid) = i32::try_from(pid) else { return false };
    if pid <= 0 {
        return false;
    }
    // SAFETY: signal 0 only checks for existence/permission; no signal is sent.
    let rc = unsafe { libc::kill(pid, 0) };
    rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

pub(crate) fn host_name() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: the buffer is valid for `len` bytes; gethostname NUL-terminates
    // on success (we also bound the read by the buffer length).
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len() - 1) };
    if rc != 0 {
        return "unknown".into();
    }
    let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
    let raw = String::from_utf8_lossy(&buf[..end]).into_owned();
    let clean: String =
        raw.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')).take(63).collect();
    if clean.is_empty() { "unknown".into() } else { clean }
}

/// Fail closed when the caller demands a stronger tier than offered.
pub(crate) fn check_min_tier(spec: &SandboxSpec, offered: SandboxTier) -> Result<()> {
    if spec.min_tier > offered {
        return Err(SwarmError::TierPolicyViolation { required: spec.min_tier, offered });
    }
    if spec.multi_tenant && matches!(spec.network, NetworkMode::Host) {
        return Err(SwarmError::InvalidRequest("multi-tenant sandboxes may not use host networking".into()));
    }
    Ok(())
}

/// Merge baseline + caller env, scrubbing forbidden keys and refusing to let
/// callers override protected sandbox keys.
pub(crate) fn merged_env_with_policy(
    handle: &SandboxHandle,
    extra: BTreeMap<String, String>,
    policy: &EnvPolicy,
) -> Result<BTreeMap<String, String>> {
    let mut env = handle.env.clone();
    let sanitized = policy.sanitize(&extra)?;
    for (k, v) in sanitized {
        if !PROTECTED_KEYS.contains(&k.as_str()) {
            env.insert(k, v);
        }
    }
    Ok(env)
}

/// Baseline in-sandbox environment shared by container-class providers,
/// applying `policy` to sanitize caller-supplied variables.
pub(crate) fn baseline_env_with_policy(
    spec: &SandboxSpec,
    id: &str,
    home: &str,
    tmp: &str,
    path: &str,
    policy: &EnvPolicy,
) -> Result<BTreeMap<String, String>> {
    let mut env = policy.sanitize(&spec.env)?;
    env.retain(|k, _| !crate::env_guard::is_swarm_mcp_env_key(k) && !PROTECTED_KEYS.contains(&k.as_str()));
    env.insert("PATH".into(), path.into());
    env.insert("LANG".into(), "C.UTF-8".into());
    env.insert("HOME".into(), home.into());
    env.insert("TMPDIR".into(), tmp.into());
    env.insert("TMP".into(), tmp.into());
    env.insert("TEMP".into(), tmp.into());
    env.insert("XDG_CONFIG_HOME".into(), format!("{home}/.config"));
    env.insert("XDG_CACHE_HOME".into(), format!("{home}/.cache"));
    env.insert("XDG_DATA_HOME".into(), format!("{home}/.local/share"));
    env.insert("XDG_STATE_HOME".into(), format!("{home}/.local/state"));
    env.insert("AGENT_SWARM_SANDBOX_ID".into(), id.into());
    match &spec.network {
        NetworkMode::ProxyOnly { proxy_url } => {
            for k in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
                env.insert(k.into(), proxy_url.clone());
            }
            env.insert("NO_PROXY".into(), String::new());
            env.insert("no_proxy".into(), String::new());
            env.insert("SWARM_EGRESS_REQUIRE_PROXY".into(), "1".into());
            env.insert("SWARM_EGRESS_PROXY".into(), proxy_url.clone());
        }
        NetworkMode::None => {
            env.insert("SWARM_EGRESS_REQUIRE_PROXY".into(), "1".into());
        }
        NetworkMode::Host => {}
    }
    Ok(env)
}

/// Non-secret baseline `KEY=VALUE` env pairs placed on a newly created container
/// (shared between CLI `build_run_args` and Docker Engine API `build_create_spec`).
pub(crate) fn container_create_env(cfg: &DockerConfig, spec: &SandboxSpec) -> Vec<String> {
    let mut env = vec![format!("HOME={}", cfg.home), format!("TMPDIR={}", cfg.tmp)];
    match &spec.network {
        NetworkMode::ProxyOnly { proxy_url } => {
            for k in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
                env.push(format!("{k}={proxy_url}"));
            }
            env.push("NO_PROXY=".into());
            env.push("no_proxy=".into());
            env.push("SWARM_EGRESS_REQUIRE_PROXY=1".into());
            env.push(format!("SWARM_EGRESS_PROXY={proxy_url}"));
        }
        NetworkMode::None => {
            env.push("SWARM_EGRESS_REQUIRE_PROXY=1".into());
        }
        NetworkMode::Host => {}
    }
    env
}

/// Baseline in-sandbox environment using the default env policy.
#[cfg(test)]
pub(crate) fn baseline_env(
    spec: &SandboxSpec,
    id: &str,
    home: &str,
    tmp: &str,
    path: &str,
) -> Result<BTreeMap<String, String>> {
    baseline_env_with_policy(spec, id, home, tmp, path, &EnvPolicy::default())
}

/// Shell snippet that terminates lingering non-PID-1 background processes
/// (best-effort) and empties each directory argument (keeping the directory).
pub(crate) const WIPE_SCRIPT: &str = "set -e; if [ -d /proc ]; then for p in /proc/[0-9]*; do pid=${p#/proc/}; case \"$pid\" in 1|\"$$\"|\"$PPID\") continue ;; esac; kill -9 \"$pid\" 2>/dev/null || true; done; fi; for d in \"$@\"; do [ -d \"$d\" ] && [ ! -L \"$d\" ] || continue; find \"$d\" -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +; done";

#[derive(Debug, Clone)]
pub(super) struct Live {
    pub(super) workspace_mode: WorkspaceIsolation,
    pub(super) has_source: bool,
    pub(super) created_at_ms: u64,
}

pub(super) struct DockerEngineExec<'a> {
    pub(super) container_id: &'a str,
    pub(super) cmd: Vec<String>,
    pub(super) env: &'a BTreeMap<String, String>,
    pub(super) cwd: &'a str,
    pub(super) timeout: Duration,
}

/// One row of `ps` output for a labelled container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabeledContainer {
    /// Container id.
    pub container_id: String,
    /// Sandbox id label.
    pub sandbox_id: String,
    /// Owner pid label.
    pub owner_pid: Option<u32>,
    /// Owner host label.
    pub owner_host: String,
    /// Creation timestamp (ms since epoch) if labelled.
    pub created_at_ms: Option<u64>,
    /// TTL (ms) if labelled.
    pub ttl_ms: Option<u64>,
}

/// Parse one tab-separated `ps --format` row produced by [`DockerProvider::ps_args`].
pub fn parse_ps_line(line: &str) -> Option<LabeledContainer> {
    let mut it = line.trim().split('\t');
    let container_id = it.next()?.trim().to_owned();
    let sandbox_id = it.next()?.trim().to_owned();
    let owner_pid = it.next().and_then(|p| p.trim().parse().ok());
    let owner_host = it.next().unwrap_or("").trim().to_owned();
    let created_at_ms = it.next().and_then(|v| v.trim().parse().ok());
    let ttl_ms = it.next().and_then(|v| v.trim().parse().ok());
    if container_id.is_empty() || sandbox_id.is_empty() {
        return None;
    }
    Some(LabeledContainer { container_id, sandbox_id, owner_pid, owner_host, created_at_ms, ttl_ms })
}
