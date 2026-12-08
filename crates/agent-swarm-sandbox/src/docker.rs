//! Hardened OCI container provider driven either through the local container
//! CLI (`docker` / `podman`) or directly via the Docker Engine HTTP / Unix
//! socket API (compatible with restricted socket proxies such as
//! `DOCKER_HOST=http://docker-socket-proxy:2375`).
//!
//! Every sandbox container runs read-only with all capabilities dropped,
//! `no-new-privileges`, tmpfs `HOME`/`TMPDIR`, pids/memory/CPU ceilings, an
//! unprivileged `65534:65534` user, optional gVisor (`runsc`) runtime,
//! image allowlist enforcement, strict env scrubbing, TTL / orphan reaping,
//! max-concurrency cap, and no network unless an isolated proxy network
//! (e.g. `agent-llm-net`) is configured.

use crate::env_guard::{
    EnvPolicy, is_under_allowed_roots, redact_swarm_error, session_cleanup_roots_opts, session_scoped_handle_opts,
    validate_image_allowlist, validate_pinned_network, validate_read_only_mount,
};
use crate::http_client::{HttpEndpoint, demux_docker_stream, percent_encode};
use crate::microvm::CommandTemplate;
use crate::provider::{ExecOutput, SandboxProvider, run_captured};
use agent_swarm_core::{
    NetworkMode, POSIX_ENV_EXEC, ProcessSpec, ReadOnlyMount, RedactedMap, Result, SandboxHandle, SandboxSpec,
    SandboxTier, SwarmError, WorkspaceIsolation, collect_env_secrets, is_safe_argv_env, now_ms,
};
use async_trait::async_trait;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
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

/// Environment keys owned by the sandbox; agent env can never override them.
pub(crate) const PROTECTED_KEYS: &[&str] = &[
    "HOME",
    "TMPDIR",
    "TMP",
    "TEMP",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_RUNTIME_DIR",
    "AGENT_SWARM_SANDBOX_ID",
    "AGENT_SWARM_SESSION_ID",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    "SWARM_EGRESS_REQUIRE_PROXY",
    "SWARM_EGRESS_PROXY",
];

/// Host variables forwarded to the container CLI itself (never into the sandbox).
const CLI_HOST_ENV: &[&str] =
    &["PATH", "HOME", "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "CONTAINER_HOST", "XDG_RUNTIME_DIR"];

fn default_docker_api_version() -> String {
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
    /// Wipe `HOME`, `TMPDIR` and the workspace via `exec`.
    #[default]
    Exec,
    /// Restart the container (kills every process, remounts every tmpfs).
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
            reset_mode: DockerResetMode::Exec,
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

    fn uid_gid(&self) -> (&str, &str) {
        self.user.split_once(':').unwrap_or((self.user.as_str(), self.user.as_str()))
    }

    fn is_gvisor(&self) -> bool {
        self.runtime.as_deref().is_some_and(|r| {
            let l = r.to_ascii_lowercase();
            l == "runsc" || l.contains("gvisor")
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

fn validate_positional(what: &str, v: &str) -> Result<()> {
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

/// Shell snippet that empties each directory argument (keeps the directory).
pub(crate) const WIPE_SCRIPT: &str = "set -e; for d in \"$@\"; do [ -d \"$d\" ] || continue; find \"$d\" -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +; done";

#[derive(Debug, Clone)]
struct Live {
    workspace_mode: WorkspaceIsolation,
    has_source: bool,
    created_at_ms: u64,
}

struct DockerEngineExec<'a> {
    container_id: &'a str,
    cmd: Vec<String>,
    env: &'a BTreeMap<String, String>,
    cwd: &'a str,
    timeout: Duration,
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

/// OCI container provider.
#[derive(Debug)]
pub struct DockerProvider {
    cfg: DockerConfig,
    host: String,
    live: Mutex<BTreeMap<String, Live>>,
}

impl DockerProvider {
    /// Create a provider.
    pub fn new(cfg: DockerConfig) -> Self {
        Self { cfg, host: host_name(), live: Mutex::new(BTreeMap::new()) }
    }

    /// Provider configuration.
    pub fn config(&self) -> &DockerConfig {
        &self.cfg
    }

    /// Number of live containers created by this provider.
    pub fn live_count(&self) -> usize {
        self.live.lock().len()
    }

    fn tmpfs_opts(&self, mode: &str, owned: bool) -> String {
        let (uid, gid) = self.cfg.uid_gid();
        let owner = if owned { format!(",uid={uid},gid={gid}") } else { String::new() };
        format!("rw,nosuid,nodev,size={}m,mode={mode}{owner}", self.cfg.tmpfs_mb)
    }

    fn tmpfs(&self, path: &str, mode: &str, owned: bool) -> String {
        format!("{path}:{}", self.tmpfs_opts(mode, owned))
    }

    fn resolve_network(&self, spec: &SandboxSpec) -> Result<String> {
        let c = &self.cfg;
        let net = match &spec.network {
            NetworkMode::None => "none".to_owned(),
            NetworkMode::ProxyOnly { .. } => c.proxy_network.clone().unwrap_or_else(|| "none".into()),
            NetworkMode::Host => {
                if c.deny_host_network {
                    return Err(SwarmError::InvalidRequest(
                        "host networking is disabled by docker isolation policy".into(),
                    ));
                }
                c.host_network.clone()
            }
        };
        if c.deny_host_network && net != "none" {
            validate_pinned_network(&net)?;
        }
        Ok(net)
    }

    fn collect_read_only_mounts(&self, spec: &SandboxSpec) -> Result<Vec<ReadOnlyMount>> {
        let mut mounts = Vec::new();
        for m in &self.cfg.read_only_mounts {
            validate_read_only_mount(m)?;
            mounts.push(m.clone());
        }
        for m in &spec.read_only_mounts {
            validate_read_only_mount(m)?;
            if self.cfg.deny_host_bind_mounts && !is_under_allowed_roots(&m.host_path, &self.cfg.allowed_bind_roots) {
                return Err(SwarmError::InvalidRequest(format!(
                    "read-only mount `{}` is outside allowed_bind_roots",
                    m.host_path.display()
                )));
            }
            mounts.push(m.clone());
        }
        Ok(mounts)
    }

    fn validate_create_policy(&self, spec: &SandboxSpec) -> Result<(String, String, Vec<ReadOnlyMount>)> {
        let image = spec.image.clone().unwrap_or_else(|| self.cfg.default_image.clone());
        validate_positional("image", &image)?;
        validate_image_allowlist(&image, &self.cfg.default_image, &self.cfg.allowed_images)?;
        if self.cfg.deny_host_network {
            let user = self.cfg.user.trim();
            if user.is_empty() || user.chars().any(|c| c.is_control() || c.is_ascii_whitespace()) {
                return Err(SwarmError::InvalidRequest("container user must be an explicit non-root uid:gid".into()));
            }
            let (uid, gid) = self.cfg.uid_gid();
            let is_root_part = |part: &str| {
                let p = part.trim();
                p.is_empty() || p == "0" || p.eq_ignore_ascii_case("root")
            };
            if is_root_part(uid) || is_root_part(gid) {
                return Err(SwarmError::InvalidRequest(
                    "root container user/group is forbidden in hardened mode".into(),
                ));
            }
        }
        if let Some(src) = &spec.source_workspace {
            path_ok(src)?;
            if self.cfg.deny_host_bind_mounts && !is_under_allowed_roots(src, &self.cfg.allowed_bind_roots) {
                return Err(SwarmError::InvalidRequest(format!(
                    "host bind mount `{}` is denied by docker isolation policy",
                    src.display()
                )));
            }
        }
        let network = self.resolve_network(spec)?;
        let ro_mounts = self.collect_read_only_mounts(spec)?;
        Ok((image, network, ro_mounts))
    }

    /// Pure: the full `run` argument vector (excluding the CLI binary) for `spec`.
    pub fn build_run_args(&self, spec: &SandboxSpec, id: &str) -> Vec<String> {
        let c = &self.cfg;
        let image = spec.image.clone().unwrap_or_else(|| c.default_image.clone());
        let created = now_ms();
        let mut a: Vec<String> = vec!["run".into(), "-d".into(), "--init".into(), "--name".into(), id.into()];
        a.extend(["--hostname".into(), "sandbox".into()]);
        a.extend(["--label".into(), format!("{LABEL_SANDBOX}={id}")]);
        a.extend(["--label".into(), format!("{LABEL_OWNER_PID}={}", std::process::id())]);
        a.extend(["--label".into(), format!("{LABEL_OWNER_HOST}={}", self.host)]);
        a.extend(["--label".into(), format!("{LABEL_CREATED_AT_MS}={created}")]);
        if let Some(ttl) = c.container_ttl_ms {
            a.extend(["--label".into(), format!("{LABEL_TTL_MS}={ttl}")]);
        }
        if let Some(t) = &spec.tenant_id {
            a.extend(["--label".into(), format!("{LABEL_TENANT}={t}")]);
        }
        for (k, v) in &spec.labels {
            if !k.starts_with("agent-swarm.") {
                a.extend(["--label".into(), format!("{k}={v}")]);
            }
        }
        a.extend(["--cap-drop".into(), "ALL".into()]);
        a.extend(["--security-opt".into(), "no-new-privileges".into()]);
        if let Some(p) = &c.seccomp_profile {
            a.extend(["--security-opt".into(), format!("seccomp={p}")]);
        }
        if let Some(rt) = &c.runtime {
            a.extend(["--runtime".into(), rt.clone()]);
        }
        a.push("--read-only".into());
        a.extend(["--tmpfs".into(), self.tmpfs(&c.tmp, "1777", false)]);
        a.extend(["--tmpfs".into(), self.tmpfs(&c.home, "0700", true)]);
        match (spec.workspace_mode, &spec.source_workspace) {
            (WorkspaceIsolation::SharedReadOnly, Some(src)) => {
                a.extend([
                    "--mount".into(),
                    format!("type=bind,source={},target={},readonly", src.display(), c.workdir),
                ]);
            }
            (WorkspaceIsolation::EphemeralWorktree, Some(src)) => {
                a.extend(["--tmpfs".into(), self.tmpfs(&c.workdir, "0700", true)]);
                a.extend([
                    "--mount".into(),
                    format!("type=bind,source={},target={SOURCE_MOUNT},readonly", src.display()),
                ]);
            }
            _ => a.extend(["--tmpfs".into(), self.tmpfs(&c.workdir, "0700", true)]),
        }
        for m in c.read_only_mounts.iter().chain(spec.read_only_mounts.iter()) {
            a.extend([
                "--mount".into(),
                format!("type=bind,source={},target={},readonly", m.host_path.display(), m.guest_path),
            ]);
        }
        let l = spec.limits;
        a.extend(["--pids-limit".into(), l.pids.max(16).to_string()]);
        a.extend(["--memory".into(), format!("{}m", l.memory_mb.max(16))]);
        a.extend(["--memory-swap".into(), format!("{}m", l.memory_mb.max(16))]);
        let millis = l.cpu_millis.max(10);
        a.extend(["--cpus".into(), format!("{}.{:03}", millis / 1000, millis % 1000)]);
        let network = match &spec.network {
            NetworkMode::None => "none".to_owned(),
            NetworkMode::ProxyOnly { .. } => c.proxy_network.clone().unwrap_or_else(|| "none".into()),
            NetworkMode::Host => c.host_network.clone(),
        };
        a.extend(["--network".into(), network]);
        a.extend(["--user".into(), c.user.clone()]);
        a.extend(["--workdir".into(), c.workdir.clone()]);
        a.extend(["--env".into(), format!("HOME={}", c.home), "--env".into(), format!("TMPDIR={}", c.tmp)]);
        a.push(image);
        a.extend(c.keepalive.iter().cloned());
        a
    }

    /// Pure: hardened Docker Engine API `POST /{ver}/containers/create` JSON
    /// payload enforcing all security guardrails (`CapDrop: ["ALL"]`,
    /// `SecurityOpt: ["no-new-privileges:true"]`, `ReadonlyRootfs: true`,
    /// resource limits, optional gVisor `Runtime: "runsc"`, pinned network,
    /// image allowlist, and zero arbitrary host bind mounts).
    pub fn build_engine_create_body(&self, spec: &SandboxSpec, id: &str) -> Result<Value> {
        let c = &self.cfg;
        let (image, network, ro_mounts) = self.validate_create_policy(spec)?;
        let created = now_ms();
        let mut labels = serde_json::Map::new();
        for (k, v) in &spec.labels {
            if !k.starts_with("agent-swarm.") {
                labels.insert(k.clone(), json!(v));
            }
        }
        labels.insert(LABEL_SANDBOX.into(), json!(id));
        labels.insert(LABEL_OWNER_PID.into(), json!(std::process::id().to_string()));
        labels.insert(LABEL_OWNER_HOST.into(), json!(self.host));
        labels.insert(LABEL_CREATED_AT_MS.into(), json!(created.to_string()));
        if let Some(ttl) = c.container_ttl_ms {
            labels.insert(LABEL_TTL_MS.into(), json!(ttl.to_string()));
        }
        if let Some(t) = &spec.tenant_id {
            labels.insert(LABEL_TENANT.into(), json!(t));
        }

        let mut security_opt = vec!["no-new-privileges:true".to_owned()];
        if let Some(p) = &c.seccomp_profile {
            security_opt.push(format!("seccomp={p}"));
        }

        let mut tmpfs = serde_json::Map::new();
        tmpfs.insert(c.tmp.clone(), json!(self.tmpfs_opts("1777", false)));
        tmpfs.insert(c.home.clone(), json!(self.tmpfs_opts("0700", true)));
        let mut mounts = Vec::new();
        match (spec.workspace_mode, &spec.source_workspace) {
            (WorkspaceIsolation::SharedReadOnly, Some(src)) => {
                mounts.push(json!({
                    "Type": "bind",
                    "Source": src.to_string_lossy(),
                    "Target": c.workdir,
                    "ReadOnly": true
                }));
            }
            (WorkspaceIsolation::EphemeralWorktree, Some(src)) => {
                tmpfs.insert(c.workdir.clone(), json!(self.tmpfs_opts("0700", true)));
                mounts.push(json!({
                    "Type": "bind",
                    "Source": src.to_string_lossy(),
                    "Target": SOURCE_MOUNT,
                    "ReadOnly": true
                }));
            }
            _ => {
                tmpfs.insert(c.workdir.clone(), json!(self.tmpfs_opts("0700", true)));
            }
        }
        for m in ro_mounts {
            mounts.push(json!({
                "Type": "bind",
                "Source": m.host_path.to_string_lossy(),
                "Target": m.guest_path,
                "ReadOnly": true
            }));
        }

        let mem_bytes = spec.limits.memory_mb.max(16).saturating_mul(1024 * 1024);
        let nano_cpus = spec.limits.cpu_millis.max(10).saturating_mul(1_000_000);
        let pids_limit = spec.limits.pids.max(16);

        let mut host_config = json!({
            "Init": true,
            "CapDrop": ["ALL"],
            "SecurityOpt": security_opt,
            "ReadonlyRootfs": true,
            "Privileged": false,
            "PidsLimit": pids_limit,
            "Memory": mem_bytes,
            "MemorySwap": mem_bytes,
            "NanoCpus": nano_cpus,
            "NetworkMode": network,
            "Tmpfs": tmpfs,
            "Mounts": mounts
        });
        if let Some(rt) = &c.runtime {
            host_config["Runtime"] = json!(rt);
        }

        // Only safe non-secret baseline vars go in container create Env;
        // ephemeral AI keys are injected per-exec and never persisted on the container spec.
        let mut env = vec![format!("HOME={}", c.home), format!("TMPDIR={}", c.tmp)];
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

        Ok(json!({
            "Hostname": "sandbox",
            "User": c.user,
            "WorkingDir": c.workdir,
            "Image": image,
            "Cmd": c.keepalive,
            "Env": env,
            "Labels": labels,
            "HostConfig": host_config
        }))
    }

    /// Pure: `ps` arguments listing every labelled sandbox container.
    pub fn ps_args() -> Vec<String> {
        vec![
            "ps".into(),
            "-a".into(),
            "--filter".into(),
            format!("label={LABEL_SANDBOX}"),
            "--format".into(),
            format!(
                "{{{{.ID}}}}\t{{{{.Label \"{LABEL_SANDBOX}\"}}}}\t{{{{.Label \"{LABEL_OWNER_PID}\"}}}}\t{{{{.Label \"{LABEL_OWNER_HOST}\"}}}}\t{{{{.Label \"{LABEL_CREATED_AT_MS}\"}}}}\t{{{{.Label \"{LABEL_TTL_MS}\"}}}}"
            ),
        ]
    }

    fn engine_transport(&self) -> Result<Option<(HttpEndpoint, String, String)>> {
        match &self.cfg.transport {
            DockerTransport::Cli => Ok(None),
            DockerTransport::EngineApi { endpoint, api_version } => {
                let raw = endpoint
                    .clone()
                    .or_else(|| self.cfg.cli_env.get("DOCKER_HOST").cloned())
                    .or_else(|| std::env::var("DOCKER_HOST").ok().filter(|v| !v.is_empty()))
                    .unwrap_or_else(|| "unix:///var/run/docker.sock".to_owned());
                let ep = HttpEndpoint::parse(&raw)?;
                let ver = api_version.trim().trim_matches('/').to_owned();
                let ver = if ver.is_empty() { default_docker_api_version() } else { ver };
                Ok(Some((ep, ver, raw)))
            }
        }
    }

    fn cli(&self, args: Vec<String>) -> ProcessSpec {
        ProcessSpec {
            program: self.cfg.cli.clone(),
            args,
            env: self.cfg.cli_env.clone(),
            guest_env_stdin: BTreeMap::new(),
            cwd: None,
        }
    }

    async fn run_cli(&self, args: Vec<String>) -> Result<String> {
        let spec = self.cli(args);
        let what = spec.args.first().cloned().unwrap_or_default();
        let out = run_captured(&spec, Duration::from_millis(self.cfg.cli_timeout_ms)).await?;
        if out.exit_code != 0 {
            return Err(redact_swarm_error(
                SwarmError::Sandbox(format!(
                    "`{} {what}` failed ({}): {}",
                    self.cfg.cli,
                    out.exit_code,
                    out.stderr.trim()
                )),
                &collect_env_secrets(&self.cfg.cli_env),
            ));
        }
        Ok(out.stdout)
    }

    async fn engine_request(
        &self,
        ep: &HttpEndpoint,
        method: &str,
        path: &str,
        body: Option<&Value>,
        timeout_ms: u64,
        secrets: &[String],
    ) -> Result<(u16, Vec<u8>)> {
        let payload = body.map(serde_json::to_vec).transpose()?;
        let mut headers = Vec::new();
        if payload.is_some() {
            headers.push(("Content-Type".into(), "application/json".into()));
        }
        ep.request(method, path, &headers, payload.as_deref(), timeout_ms)
            .await
            .map_err(|e| redact_swarm_error(e, secrets))
    }

    async fn engine_remove(&self, ep: &HttpEndpoint, ver: &str, id: &str) -> Result<()> {
        let path = format!("/{ver}/containers/{}?force=1&v=1", percent_encode(id));
        let (status, body) = self.engine_request(ep, "DELETE", &path, None, self.cfg.cli_timeout_ms, &[]).await?;
        if (200..300).contains(&status) || status == 404 {
            Ok(())
        } else {
            Err(redact_swarm_error(
                SwarmError::Sandbox(format!(
                    "docker API DELETE container `{id}` failed (HTTP {status}): {}",
                    String::from_utf8_lossy(&body).trim()
                )),
                &[],
            ))
        }
    }

    async fn engine_exec_raw(&self, ep: &HttpEndpoint, ver: &str, req: DockerEngineExec<'_>) -> Result<ExecOutput> {
        let DockerEngineExec { container_id, cmd, env, cwd, timeout } = req;
        let secrets = collect_env_secrets(env);
        let timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(self.cfg.cli_timeout_ms).max(100);
        let env_list: Vec<String> = env.iter().map(|(k, v)| format!("{k}={v}")).collect();
        let create_body = json!({
            "AttachStdin": false,
            "AttachStdout": true,
            "AttachStderr": true,
            "Tty": false,
            "WorkingDir": cwd,
            "Env": env_list,
            "Cmd": cmd
        });
        let create_path = format!("/{ver}/containers/{}/exec", percent_encode(container_id));
        let (status, resp) =
            self.engine_request(ep, "POST", &create_path, Some(&create_body), timeout_ms, &secrets).await?;
        if !(200..300).contains(&status) {
            return Err(redact_swarm_error(
                SwarmError::Sandbox(format!(
                    "docker API exec create failed (HTTP {status}): {}",
                    String::from_utf8_lossy(&resp).trim()
                )),
                &secrets,
            ));
        }
        let v: Value = serde_json::from_slice(&resp)?;
        let exec_id = v
            .get("Id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| SwarmError::Sandbox("docker API exec create missing Id".into()))?;
        let start_path = format!("/{ver}/exec/{}/start", percent_encode(exec_id));
        let start_body = json!({ "Detach": false, "Tty": false });
        let (st_status, raw_out) =
            self.engine_request(ep, "POST", &start_path, Some(&start_body), timeout_ms, &secrets).await?;
        if !(200..300).contains(&st_status) {
            return Err(redact_swarm_error(
                SwarmError::Sandbox(format!(
                    "docker API exec start failed (HTTP {st_status}): {}",
                    String::from_utf8_lossy(&raw_out).trim()
                )),
                &secrets,
            ));
        }
        let (stdout, stderr) = demux_docker_stream(&raw_out);
        let inspect_path = format!("/{ver}/exec/{}/json", percent_encode(exec_id));
        let (ins_status, ins_body) = self.engine_request(ep, "GET", &inspect_path, None, timeout_ms, &secrets).await?;
        if !(200..300).contains(&ins_status) {
            return Err(redact_swarm_error(
                SwarmError::Sandbox(format!(
                    "docker API exec inspect failed (HTTP {ins_status}): {}",
                    String::from_utf8_lossy(&ins_body).trim()
                )),
                &secrets,
            ));
        }
        let inspect_doc: Value = serde_json::from_slice(&ins_body).map_err(|e| {
            redact_swarm_error(
                SwarmError::Sandbox(format!("docker API exec inspect returned invalid JSON: {e}")),
                &secrets,
            )
        })?;
        let exit_code = inspect_doc
            .get("ExitCode")
            .and_then(Value::as_i64)
            .and_then(|c| i32::try_from(c).ok())
            .ok_or_else(|| SwarmError::Sandbox("docker API exec inspect missing numeric ExitCode".into()))?;
        Ok(ExecOutput { exit_code, stdout, stderr })
    }

    async fn engine_list_labeled(&self, ep: &HttpEndpoint, ver: &str) -> Result<Vec<LabeledContainer>> {
        let filters = json!({ "label": [LABEL_SANDBOX] }).to_string();
        let path = format!("/{ver}/containers/json?all=1&filters={}", percent_encode(&filters));
        let (status, body) = self.engine_request(ep, "GET", &path, None, self.cfg.cli_timeout_ms, &[]).await?;
        if !(200..300).contains(&status) {
            return Err(SwarmError::Sandbox(format!(
                "docker API list containers failed (HTTP {status}): {}",
                String::from_utf8_lossy(&body).trim()
            )));
        }
        let rows: Vec<Value> = serde_json::from_slice(&body)?;
        let mut out = Vec::new();
        for item in rows {
            let Some(cid) = item.get("Id").and_then(Value::as_str).filter(|s| !s.is_empty()) else { continue };
            let labels = item.get("Labels").and_then(Value::as_object);
            let label = |k: &str| labels.and_then(|m| m.get(k)).and_then(Value::as_str).unwrap_or("").to_owned();
            let sandbox_id = label(LABEL_SANDBOX);
            if sandbox_id.is_empty() {
                continue;
            }
            out.push(LabeledContainer {
                container_id: cid.to_owned(),
                sandbox_id,
                owner_pid: label(LABEL_OWNER_PID).parse().ok(),
                owner_host: label(LABEL_OWNER_HOST),
                created_at_ms: label(LABEL_CREATED_AT_MS).parse().ok(),
                ttl_ms: label(LABEL_TTL_MS).parse().ok(),
            });
        }
        Ok(out)
    }

    fn exec_args(&self, id: &str, script: &str, args: &[&str]) -> Vec<String> {
        let mut a: Vec<String> =
            vec!["exec".into(), id.into(), "/bin/sh".into(), "-c".into(), script.into(), "sh".into()];
        a.extend(args.iter().map(|s| (*s).to_owned()));
        a
    }

    async fn populate_workspace(&self, id: &str) -> Result<()> {
        let script = "cp -a \"$1/.\" \"$2/\"";
        if let Some((ep, ver, _)) = self.engine_transport()? {
            let cmd = vec![
                "/bin/sh".into(),
                "-c".into(),
                script.into(),
                "sh".into(),
                SOURCE_MOUNT.into(),
                self.cfg.workdir.clone(),
            ];
            let empty_env = BTreeMap::new();
            let out = self
                .engine_exec_raw(
                    &ep,
                    &ver,
                    DockerEngineExec {
                        container_id: id,
                        cmd,
                        env: &empty_env,
                        cwd: &self.cfg.workdir,
                        timeout: Duration::from_millis(self.cfg.cli_timeout_ms),
                    },
                )
                .await?;
            if out.exit_code != 0 {
                return Err(SwarmError::Sandbox(format!(
                    "populate_workspace failed ({}): {}",
                    out.exit_code,
                    out.stderr.trim()
                )));
            }
            return Ok(());
        }
        self.run_cli(self.exec_args(id, script, &[SOURCE_MOUNT, &self.cfg.workdir])).await.map(|_| ())
    }

    fn check_handle(&self, handle: &SandboxHandle) -> Result<()> {
        validate_id(&handle.id)?;
        if handle.provider != "docker" {
            return Err(SwarmError::Sandbox(format!("handle `{}` does not belong to the docker provider", handle.id)));
        }
        Ok(())
    }

    fn is_expired(&self, row: &LabeledContainer, now: u64) -> bool {
        let ttl = row.ttl_ms.or(self.cfg.container_ttl_ms);
        match (ttl, row.created_at_ms) {
            (Some(ttl), Some(created)) if ttl > 0 => now.saturating_sub(created) >= ttl,
            _ => false,
        }
    }
}

fn path_ok(p: &Path) -> Result<()> {
    let s = p.to_string_lossy();
    if !p.is_absolute() || s.contains(',') || s.contains('=') || s.chars().any(char::is_control) {
        return Err(SwarmError::InvalidRequest(format!("unsupported source workspace path `{s}`")));
    }
    Ok(())
}

#[async_trait]
impl SandboxProvider for DockerProvider {
    fn tier(&self) -> SandboxTier {
        if self.cfg.is_gvisor() { SandboxTier::Gvisor } else { SandboxTier::Container }
    }

    fn name(&self) -> &str {
        if self.cfg.is_gvisor() { "docker-gvisor" } else { "docker" }
    }

    async fn create(&self, spec: &SandboxSpec) -> Result<SandboxHandle> {
        check_min_tier(spec, self.tier())?;
        let id = spec.sandbox_id.clone().unwrap_or_else(|| format!("sbx-{}", uuid::Uuid::new_v4().simple()));
        validate_id(&id)?;
        let _ = self.validate_create_policy(spec)?;
        let env =
            baseline_env_with_policy(spec, &id, &self.cfg.home, &self.cfg.tmp, &self.cfg.path, &self.cfg.env_policy)?;
        let has_source = spec.source_workspace.is_some();
        let created_at_ms = now_ms();

        // Reserve capacity atomically before spawning.
        {
            let mut live = self.live.lock();
            if live.contains_key(&id) {
                return Err(SwarmError::Sandbox(format!("sandbox `{id}` already exists")));
            }
            if let Some(cap) = self.cfg.max_concurrent_containers {
                if live.len() >= cap {
                    return Err(SwarmError::NoCapacity(format!(
                        "docker max concurrent containers limit reached ({cap})"
                    )));
                }
            }
            live.insert(id.clone(), Live { workspace_mode: spec.workspace_mode, has_source, created_at_ms });
        }

        struct LiveReservationGuard<'a> {
            live: &'a Mutex<BTreeMap<String, Live>>,
            id: String,
            armed: bool,
        }
        impl Drop for LiveReservationGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    self.live.lock().remove(&self.id);
                }
            }
        }
        let mut live_guard = LiveReservationGuard { live: &self.live, id: id.clone(), armed: true };

        let created = async {
            if let Some((ep, ver, _)) = self.engine_transport()? {
                let body = self.build_engine_create_body(spec, &id)?;
                let create_path = format!("/{ver}/containers/create?name={}", percent_encode(&id));
                let secrets = collect_env_secrets(&spec.env);
                let (status, resp) = self
                    .engine_request(&ep, "POST", &create_path, Some(&body), self.cfg.cli_timeout_ms, &secrets)
                    .await?;
                if !(200..300).contains(&status) {
                    return Err(redact_swarm_error(
                        SwarmError::Sandbox(format!(
                            "docker API container create failed (HTTP {status}): {}",
                            String::from_utf8_lossy(&resp).trim()
                        )),
                        &secrets,
                    ));
                }
                let v: Value = serde_json::from_slice(&resp)?;
                let cid = v.get("Id").and_then(Value::as_str).filter(|s| !s.is_empty()).unwrap_or(&id).to_owned();
                let start_path = format!("/{ver}/containers/{}/start", percent_encode(&cid));
                let (st_status, st_resp) =
                    self.engine_request(&ep, "POST", &start_path, None, self.cfg.cli_timeout_ms, &secrets).await?;
                if !(200..300).contains(&st_status) && st_status != 304 {
                    let _ = self.engine_remove(&ep, &ver, &cid).await;
                    return Err(redact_swarm_error(
                        SwarmError::Sandbox(format!(
                            "docker API container start failed (HTTP {st_status}): {}",
                            String::from_utf8_lossy(&st_resp).trim()
                        )),
                        &secrets,
                    ));
                }
                if spec.workspace_mode == WorkspaceIsolation::EphemeralWorktree && has_source {
                    if let Err(e) = self.populate_workspace(&cid).await {
                        let _ = self.engine_remove(&ep, &ver, &cid).await;
                        return Err(e);
                    }
                }
                Ok::<_, SwarmError>(cid)
            } else {
                let stdout = self.run_cli(self.build_run_args(spec, &id)).await?;
                let native = stdout.trim().to_owned();
                if spec.workspace_mode == WorkspaceIsolation::EphemeralWorktree && has_source {
                    if let Err(e) = self.populate_workspace(&id).await {
                        let _ = self.run_cli(vec!["rm".into(), "-f".into(), "-v".into(), id.clone()]).await;
                        return Err(e);
                    }
                }
                Ok(native)
            }
        }
        .await;

        let native = created?;
        live_guard.armed = false;

        let native_opt = (!native.is_empty()).then_some(native);
        let workdir = PathBuf::from(&self.cfg.workdir);
        Ok(SandboxHandle {
            id,
            tier: self.tier(),
            provider: "docker".into(),
            root: PathBuf::new(),
            home: PathBuf::from(&self.cfg.home),
            tmp: PathBuf::from(&self.cfg.tmp),
            workdir,
            env,
            native_id: native_opt,
            created_at_ms,
        })
    }

    fn wrap_process(&self, handle: &SandboxHandle, spec: ProcessSpec) -> Result<ProcessSpec> {
        self.check_handle(handle)?;
        let mut extra = spec.env;
        for (k, v) in spec.guest_env_stdin {
            extra.entry(k).or_insert(v);
        }
        let env = merged_env_with_policy(handle, extra, &self.cfg.env_policy)?;
        let cwd = spec.cwd.unwrap_or_else(|| handle.workdir.clone());
        let cwd_str = cwd.to_string_lossy().into_owned();

        if let Some(wrapper) = &self.cfg.exec_wrapper {
            let endpoint_str = match &self.cfg.transport {
                DockerTransport::EngineApi { endpoint, .. } => endpoint.clone().unwrap_or_default(),
                DockerTransport::Cli => String::new(),
            };
            let mut vars = BTreeMap::new();
            vars.insert("id", handle.id.clone());
            vars.insert("native_id", handle.native_id.clone().unwrap_or_else(|| handle.id.clone()));
            vars.insert("cwd", cwd_str.clone());
            vars.insert("workdir", handle.workdir.to_string_lossy().into_owned());
            vars.insert("home", handle.home.to_string_lossy().into_owned());
            vars.insert("tmp", handle.tmp.to_string_lossy().into_owned());
            vars.insert("endpoint", endpoint_str);
            let (argv_vec, stdin_env) =
                wrapper.render_exec_with_stdin(&vars, &env, &cwd_str, &spec.program, &spec.args);
            let mut argv = argv_vec.into_iter();
            let program =
                argv.next().ok_or_else(|| SwarmError::Unsupported("docker exec_wrapper template is empty".into()))?;
            return Ok(ProcessSpec {
                program,
                args: argv.collect(),
                env: self.cfg.cli_env.clone(),
                guest_env_stdin: stdin_env,
                cwd: None,
            });
        }

        let mut args: Vec<String> = vec!["exec".into(), "-i".into()];
        let mut host_fwd_env = BTreeMap::new();
        let mut stdin_env = BTreeMap::new();
        for (k, v) in &env {
            if is_safe_argv_env(k, v) {
                args.extend(["-e".into(), format!("{k}={v}")]);
            } else if !CLI_HOST_ENV.contains(&k.as_str()) && !v.contains('\0') {
                // Pass only the variable name on `argv` so secrets stay in
                // the `docker exec` child environment instead of `ps`.
                args.extend(["-e".into(), k.clone()]);
                host_fwd_env.insert(k.clone(), v.clone());
            } else {
                stdin_env.insert(k.clone(), v.clone());
            }
        }
        args.extend(["-w".into(), cwd_str.clone(), handle.id.clone()]);
        if stdin_env.is_empty() {
            args.push(spec.program);
            args.extend(spec.args);
        } else {
            args.extend(["/bin/sh".into(), "-c".into(), POSIX_ENV_EXEC.into(), cwd_str, spec.program]);
            args.extend(spec.args);
        }
        let mut out = self.cli(args);
        if let DockerTransport::EngineApi { endpoint: Some(ep), .. } = &self.cfg.transport {
            let cli_host = ep.strip_prefix("http://").map_or_else(|| ep.clone(), |rest| format!("tcp://{rest}"));
            out.env.insert("DOCKER_HOST".into(), cli_host);
        }
        out.env.extend(host_fwd_env);
        out.guest_env_stdin = stdin_env;
        Ok(out)
    }

    async fn exec(&self, handle: &SandboxHandle, spec: ProcessSpec, timeout: Duration) -> Result<ExecOutput> {
        self.check_handle(handle)?;
        if let Some((ep, ver, _)) = self.engine_transport()? {
            let mut extra = spec.env;
            for (k, v) in spec.guest_env_stdin {
                extra.entry(k).or_insert(v);
            }
            let env = merged_env_with_policy(handle, extra, &self.cfg.env_policy)?;
            let cwd = spec.cwd.unwrap_or_else(|| handle.workdir.clone()).to_string_lossy().into_owned();
            let mut cmd = Vec::with_capacity(1 + spec.args.len());
            cmd.push(spec.program);
            cmd.extend(spec.args);
            let target = handle.native_id.as_deref().unwrap_or(&handle.id);
            return self
                .engine_exec_raw(
                    &ep,
                    &ver,
                    DockerEngineExec { container_id: target, cmd, env: &env, cwd: &cwd, timeout },
                )
                .await;
        }
        let wrapped = self.wrap_process(handle, spec)?;
        run_captured(&wrapped, timeout).await
    }

    async fn reset_slot(&self, handle: &SandboxHandle) -> Result<()> {
        self.check_handle(handle)?;
        let live = self.live.lock().get(&handle.id).cloned();
        let shared_ro =
            matches!(live, Some(Live { workspace_mode: WorkspaceIsolation::SharedReadOnly, has_source: true, .. }));
        let ephemeral =
            matches!(live, Some(Live { workspace_mode: WorkspaceIsolation::EphemeralWorktree, has_source: true, .. }));
        let target = handle.native_id.as_deref().unwrap_or(&handle.id);
        match self.cfg.reset_mode {
            DockerResetMode::Restart => {
                if let Some((ep, ver, _)) = self.engine_transport()? {
                    let path = format!("/{ver}/containers/{}/restart?t=1", percent_encode(target));
                    let (status, body) =
                        self.engine_request(&ep, "POST", &path, None, self.cfg.cli_timeout_ms, &[]).await?;
                    if !(200..300).contains(&status) {
                        return Err(SwarmError::Sandbox(format!(
                            "docker API restart failed (HTTP {status}): {}",
                            String::from_utf8_lossy(&body).trim()
                        )));
                    }
                } else {
                    self.run_cli(vec!["restart".into(), "-t".into(), "1".into(), handle.id.clone()]).await?;
                }
            }
            DockerResetMode::Exec => {
                let home = handle.home.to_string_lossy().into_owned();
                let tmp = handle.tmp.to_string_lossy().into_owned();
                let work = handle.workdir.to_string_lossy().into_owned();
                let mut dirs = vec![home, tmp];
                if !shared_ro {
                    dirs.push(work);
                }
                let mut args = vec!["-c".to_owned(), WIPE_SCRIPT.to_owned(), "sh".to_owned()];
                args.extend(dirs);
                let out = self
                    .exec(
                        handle,
                        ProcessSpec::new("/bin/sh").args(args),
                        Duration::from_millis(self.cfg.cli_timeout_ms),
                    )
                    .await?;
                if out.exit_code != 0 {
                    return Err(SwarmError::Sandbox(format!(
                        "docker reset failed ({}): {}",
                        out.exit_code,
                        out.stderr.trim()
                    )));
                }
            }
        }
        if ephemeral {
            self.populate_workspace(target).await?;
        }
        Ok(())
    }

    async fn prepare_session(&self, handle: &SandboxHandle, session_id: &str) -> Result<SandboxHandle> {
        self.check_handle(handle)?;
        let shared_ro = matches!(
            self.live.lock().get(&handle.id),
            Some(Live { workspace_mode: WorkspaceIsolation::SharedReadOnly, has_source: true, .. })
        );
        let (scoped, dirs) = session_scoped_handle_opts(handle, session_id, !shared_ro)?;
        let mut args = vec!["-c".to_owned(), "umask 077 && mkdir -p -- \"$@\"".to_owned(), "sh".to_owned()];
        args.extend(dirs);
        let out = self.exec(handle, ProcessSpec::new("/bin/sh").args(args), Duration::from_secs(30)).await?;
        if out.exit_code != 0 {
            return Err(SwarmError::Sandbox(format!(
                "prepare_session `{session_id}` failed ({}): {}",
                out.exit_code,
                out.stderr.trim()
            )));
        }
        Ok(scoped)
    }

    async fn cleanup_session(&self, handle: &SandboxHandle, session_id: &str) -> Result<()> {
        self.check_handle(handle)?;
        let shared_ro = matches!(
            self.live.lock().get(&handle.id),
            Some(Live { workspace_mode: WorkspaceIsolation::SharedReadOnly, has_source: true, .. })
        );
        let roots = session_cleanup_roots_opts(handle, session_id, !shared_ro)?;
        let mut args = vec!["-c".to_owned(), "rm -rf -- \"$@\"".to_owned(), "sh".to_owned()];
        args.extend(roots);
        let out = self.exec(handle, ProcessSpec::new("/bin/sh").args(args), Duration::from_secs(30)).await?;
        if out.exit_code != 0 {
            return Err(SwarmError::Sandbox(format!(
                "cleanup_session `{session_id}` failed ({}): {}",
                out.exit_code,
                out.stderr.trim()
            )));
        }
        Ok(())
    }

    async fn pause(&self, handle: &SandboxHandle) -> Result<()> {
        self.check_handle(handle)?;
        if let Some((ep, ver, _)) = self.engine_transport()? {
            let target = handle.native_id.as_deref().unwrap_or(&handle.id);
            let path = format!("/{ver}/containers/{}/pause", percent_encode(target));
            let (status, body) = self.engine_request(&ep, "POST", &path, None, self.cfg.cli_timeout_ms, &[]).await?;
            if !(200..300).contains(&status) {
                return Err(SwarmError::Sandbox(format!(
                    "docker API pause failed (HTTP {status}): {}",
                    String::from_utf8_lossy(&body).trim()
                )));
            }
            return Ok(());
        }
        self.run_cli(vec!["pause".into(), handle.id.clone()]).await.map(|_| ())
    }

    async fn resume(&self, handle: &SandboxHandle) -> Result<()> {
        self.check_handle(handle)?;
        if let Some((ep, ver, _)) = self.engine_transport()? {
            let target = handle.native_id.as_deref().unwrap_or(&handle.id);
            let path = format!("/{ver}/containers/{}/unpause", percent_encode(target));
            let (status, body) = self.engine_request(&ep, "POST", &path, None, self.cfg.cli_timeout_ms, &[]).await?;
            if !(200..300).contains(&status) {
                return Err(SwarmError::Sandbox(format!(
                    "docker API unpause failed (HTTP {status}): {}",
                    String::from_utf8_lossy(&body).trim()
                )));
            }
            return Ok(());
        }
        self.run_cli(vec!["unpause".into(), handle.id.clone()]).await.map(|_| ())
    }

    async fn destroy(&self, handle: &SandboxHandle) -> Result<()> {
        self.check_handle(handle)?;
        let res = if let Some((ep, ver, _)) = self.engine_transport()? {
            let target = handle.native_id.as_deref().unwrap_or(&handle.id);
            self.engine_remove(&ep, &ver, target).await
        } else {
            self.run_cli(vec!["rm".into(), "-f".into(), "-v".into(), handle.id.clone()]).await.map(|_| ())
        };
        self.live.lock().remove(&handle.id);
        res
    }

    async fn reap_orphans(&self) -> Result<usize> {
        let rows = if let Some((ep, ver, _)) = self.engine_transport()? {
            self.engine_list_labeled(&ep, &ver).await?
        } else {
            let out = self.run_cli(Self::ps_args()).await?;
            out.lines().filter_map(parse_ps_line).collect()
        };
        let live_created: BTreeMap<String, u64> =
            self.live.lock().iter().map(|(k, v)| (k.clone(), v.created_at_ms)).collect();
        let me = std::process::id();
        let now = now_ms();
        let mut reaped = 0;
        for mut row in rows {
            if row.owner_host != self.host {
                continue;
            }
            if row.created_at_ms.is_none() {
                row.created_at_ms = live_created.get(&row.sandbox_id).copied();
            }
            let orphan = match row.owner_pid {
                Some(pid) if pid == me => !live_created.contains_key(&row.sandbox_id),
                Some(pid) => !pid_alive(pid),
                None => true,
            };
            let expired = self.is_expired(&row, now);
            if orphan || expired {
                let removed = if let Some((ep, ver, _)) = self.engine_transport()? {
                    self.engine_remove(&ep, &ver, &row.container_id).await.is_ok()
                } else {
                    self.run_cli(vec!["rm".into(), "-f".into(), "-v".into(), row.container_id.clone()]).await.is_ok()
                };
                if removed {
                    if expired {
                        self.live.lock().remove(&row.sandbox_id);
                    }
                    reaped += 1;
                }
            }
        }
        Ok(reaped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_swarm_core::ResourceLimits;

    fn provider() -> DockerProvider {
        DockerProvider::new(DockerConfig::default())
    }

    fn pair(args: &[String], flag: &str) -> Vec<String> {
        args.windows(2).filter(|w| w[0] == flag).map(|w| w[1].clone()).collect()
    }

    #[test]
    fn run_args_are_hardened() {
        let p = provider();
        let spec = SandboxSpec {
            limits: ResourceLimits { memory_mb: 1024, cpu_millis: 1500, pids: 256 },
            tenant_id: Some("acme".into()),
            labels: BTreeMap::from([("team".into(), "x".into()), ("agent-swarm.sandbox".into(), "spoof".into())]),
            network: NetworkMode::None,
            ..SandboxSpec::default()
        };
        let a = p.build_run_args(&spec, "sbx-1");
        assert_eq!(&a[..2], ["run", "-d"]);
        assert_eq!(pair(&a, "--cap-drop"), ["ALL"]);
        assert_eq!(pair(&a, "--security-opt"), ["no-new-privileges"]);
        assert!(a.contains(&"--read-only".to_owned()));
        assert_eq!(pair(&a, "--pids-limit"), ["256"]);
        assert_eq!(pair(&a, "--memory"), ["1024m"]);
        assert_eq!(pair(&a, "--cpus"), ["1.500"]);
        assert_eq!(pair(&a, "--network"), ["none"]);
        assert_eq!(pair(&a, "--user"), ["65534:65534"]);
        let tmpfs = pair(&a, "--tmpfs");
        assert!(tmpfs.iter().any(|t| t.starts_with("/tmp:")));
        assert!(tmpfs.iter().any(|t| t.starts_with("/home/agent:") && t.contains("uid=65534")));
        let labels = pair(&a, "--label");
        assert!(labels.contains(&"agent-swarm.sandbox=sbx-1".to_owned()));
        assert!(labels.iter().any(|l| l.starts_with("agent-swarm.owner-pid=")));
        assert!(labels.contains(&"agent-swarm.tenant=acme".to_owned()));
        assert!(labels.contains(&"team=x".to_owned()));
        assert!(!labels.contains(&"agent-swarm.sandbox=spoof".to_owned()));
        assert_eq!(a[a.len() - 3..], ["debian:stable-slim", "sleep", "infinity"]);
    }

    #[test]
    fn proxy_only_uses_proxy_network_or_fails_closed() {
        let spec = SandboxSpec {
            network: NetworkMode::ProxyOnly { proxy_url: "http://10.9.0.2:3128".into() },
            ..SandboxSpec::default()
        };
        assert_eq!(pair(&provider().build_run_args(&spec, "s"), "--network"), ["none"]);
        let p =
            DockerProvider::new(DockerConfig { proxy_network: Some("swarm-egress".into()), ..DockerConfig::default() });
        assert_eq!(pair(&p.build_run_args(&spec, "s"), "--network"), ["swarm-egress"]);
        let env = baseline_env(&spec, "s", "/home/agent", "/tmp", "/bin").unwrap();
        assert_eq!(env["HTTPS_PROXY"], "http://10.9.0.2:3128");
        assert_eq!(env["SWARM_EGRESS_REQUIRE_PROXY"], "1");
    }

    #[test]
    fn workspace_modes_mount_correctly() {
        let p = provider();
        let ro = SandboxSpec {
            source_workspace: Some("/srv/repo".into()),
            workspace_mode: WorkspaceIsolation::SharedReadOnly,
            ..SandboxSpec::default()
        };
        assert_eq!(
            pair(&p.build_run_args(&ro, "s"), "--mount"),
            ["type=bind,source=/srv/repo,target=/workspace,readonly"]
        );
        let eph = SandboxSpec { workspace_mode: WorkspaceIsolation::EphemeralWorktree, ..ro };
        let a = p.build_run_args(&eph, "s");
        assert_eq!(pair(&a, "--mount"), [format!("type=bind,source=/srv/repo,target={SOURCE_MOUNT},readonly")]);
        assert!(pair(&a, "--tmpfs").iter().any(|t| t.starts_with("/workspace:")));
        assert!(path_ok(Path::new("/a,b")).is_err());
    }

    #[test]
    fn wrap_process_merges_env_and_protects_keys() {
        let p = provider();
        let spec = SandboxSpec { env: BTreeMap::from([("FOO".into(), "bar".into())]), ..SandboxSpec::default() };
        let handle = SandboxHandle {
            id: "sbx-9".into(),
            tier: SandboxTier::Container,
            provider: "docker".into(),
            root: PathBuf::new(),
            home: "/home/agent".into(),
            tmp: "/tmp".into(),
            workdir: "/workspace".into(),
            env: baseline_env(&spec, "sbx-9", "/home/agent", "/tmp", "/usr/bin:/bin").unwrap(),
            native_id: None,
            created_at_ms: 0,
        };
        let w = p
            .wrap_process(
                &handle,
                ProcessSpec::new("claude")
                    .arg("--print")
                    .env("HOME", "/etc")
                    .env("EXTRA", "1")
                    .env("SECRET_CANARY", "sk-canary-docker-secret-01"),
            )
            .unwrap();
        assert_eq!(w.program, "docker");
        assert_eq!(&w.args[..2], ["exec", "-i"]);
        let envs = pair(&w.args, "-e");
        assert!(envs.contains(&"HOME=/home/agent".to_owned()));
        assert!(!envs.contains(&"HOME=/etc".to_owned()));
        assert!(envs.contains(&"FOO".to_owned()));
        assert!(!envs.contains(&"FOO=bar".to_owned()));
        assert_eq!(w.env.get("FOO").map(String::as_str), Some("bar"));
        assert!(envs.contains(&"EXTRA".to_owned()));
        assert_eq!(w.env.get("EXTRA").map(String::as_str), Some("1"));
        assert!(envs.contains(&"SECRET_CANARY".to_owned()));
        assert!(!w.args.iter().any(|a| a.contains("sk-canary-docker-secret-01")));
        assert_eq!(w.env.get("SECRET_CANARY").map(String::as_str), Some("sk-canary-docker-secret-01"));
        assert!(!format!("{w:?}").contains("sk-canary-docker-secret-01"));
        assert_eq!(pair(&w.args, "-w"), ["/workspace"]);
        assert_eq!(w.args[w.args.len() - 3..], ["sbx-9", "claude", "--print"]);
        assert!(p.wrap_process(&handle, ProcessSpec::new("x").env("BAD=KEY", "1")).is_err());
        let foreign = SandboxHandle { provider: "local".into(), ..handle };
        assert!(p.wrap_process(&foreign, ProcessSpec::new("x")).is_err());
    }

    #[test]
    fn ps_parsing_and_tier_checks() {
        let row = parse_ps_line("abc123\tsbx-1\t4242\thost-a").unwrap();
        assert_eq!(row.owner_pid, Some(4242));
        assert_eq!(row.owner_host, "host-a");
        assert!(parse_ps_line("\t\t").is_none());
        assert!(DockerProvider::ps_args().iter().any(|a| a.contains("{{.Label \"agent-swarm.owner-pid\"}}")));
        let strong = SandboxSpec { min_tier: SandboxTier::MicroVm, ..SandboxSpec::default() };
        assert!(matches!(check_min_tier(&strong, SandboxTier::Container), Err(SwarmError::TierPolicyViolation { .. })));
        let mt_host = SandboxSpec { multi_tenant: true, network: NetworkMode::Host, ..SandboxSpec::default() };
        assert!(check_min_tier(&mt_host, SandboxTier::Container).is_err());
        assert!(validate_id("../x").is_err());
        assert!(validate_id("-rm").is_err());
    }
}
