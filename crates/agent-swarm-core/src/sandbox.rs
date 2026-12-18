//! Sandbox tiers, workspace isolation and sandbox specifications.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Isolation strength of an execution sandbox, ordered weakest -> strongest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SandboxTier {
    /// Plain host process with scrubbed env and isolated `HOME`/`TMPDIR`.
    #[default]
    LocalProcess,
    /// OS-level sandbox (bubblewrap / seatbelt) around a local process.
    OsSandbox,
    /// OCI container (Docker/Podman) with dropped capabilities.
    Container,
    /// OCI container isolated by a user-space kernel (gVisor `runsc`).
    Gvisor,
    /// Hardware-virtualized microVM (Boxlite / libkrun / Firecracker).
    #[serde(alias = "microvm")]
    MicroVm,
    /// Kubernetes agent-sandbox pod (gVisor / Kata runtime class).
    K8sSandbox,
}

impl SandboxTier {
    /// Whether the tier is strong enough to host untrusted multi-tenant work.
    pub fn is_multi_tenant_safe(self) -> bool {
        self >= SandboxTier::Container
    }

    /// Stable wire string.
    pub fn as_str(self) -> &'static str {
        match self {
            SandboxTier::LocalProcess => "local_process",
            SandboxTier::OsSandbox => "os_sandbox",
            SandboxTier::Container => "container",
            SandboxTier::Gvisor => "gvisor",
            SandboxTier::MicroVm => "micro_vm",
            SandboxTier::K8sSandbox => "k8s_sandbox",
        }
    }
}

/// Caller-configurable sandbox isolation mode for session execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum IsolationMode {
    /// Spawn a fresh ephemeral agent process with its own isolated
    /// `HOME`/`TMPDIR`/`XDG_*`/`workdir` inside a shared warm sandbox
    /// (MicroVM, gVisor container, or K8s pod).
    #[default]
    #[serde(rename = "shared_sandbox")]
    SharedSandbox,
    /// Boot a dedicated fresh MicroVM/sandbox exclusively for this session
    /// and destroy it immediately on exit, error, or cancellation.
    #[serde(rename = "per_session_microvm", alias = "per_session_micro_vm", alias = "per_session_sandbox")]
    PerSessionMicroVm,
}

impl IsolationMode {
    /// Stable wire string.
    pub fn as_str(self) -> &'static str {
        match self {
            IsolationMode::SharedSandbox => "shared_sandbox",
            IsolationMode::PerSessionMicroVm => "per_session_microvm",
        }
    }
}

/// A read-only host path exposed inside a sandbox (e.g. shared read-only skills).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadOnlyMount {
    /// Absolute path on the host (or read-only image for Firecracker).
    pub host_path: PathBuf,
    /// Absolute mount destination inside the guest sandbox.
    pub guest_path: String,
}

/// How the agent's working directory is provisioned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceIsolation {
    /// A throwaway git worktree / copy of the source workspace, removed afterwards.
    EphemeralWorktree,
    /// An empty scratch directory, wiped on reset.
    #[default]
    CleanScratch,
    /// The caller's workspace mounted read-only.
    SharedReadOnly,
}

/// Network posture for a sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum NetworkMode {
    /// No network at all (fail-closed default).
    #[default]
    None,
    /// Only the given egress proxy (e.g. the Sentinel proxy) is reachable.
    ProxyOnly {
        /// `http://host:port` of the egress proxy.
        proxy_url: String,
    },
    /// Host networking (trusted single-tenant development only).
    Host,
}

/// Resource ceilings applied by providers that support them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceLimits {
    /// Memory ceiling in MiB.
    pub memory_mb: u64,
    /// CPU quota in milli-cores.
    pub cpu_millis: u64,
    /// Maximum number of processes.
    pub pids: u64,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self { memory_mb: 2048, cpu_millis: 2000, pids: 512 }
    }
}

/// Request to create a sandbox.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SandboxSpec {
    /// Optional explicit identifier; providers generate one when absent.
    pub sandbox_id: Option<String>,
    /// Owning tenant (multi-tenant isolation key).
    pub tenant_id: Option<String>,
    /// Minimum isolation tier demanded by the caller.
    pub min_tier: SandboxTier,
    /// Whether the work is multi-tenant (forces `>= Container`).
    pub multi_tenant: bool,
    /// Optional source workspace on the host.
    pub source_workspace: Option<PathBuf>,
    /// How the workspace is provisioned.
    pub workspace_mode: WorkspaceIsolation,
    /// Extra environment variables to inject (never inherited from the host).
    #[serde(default, skip_serializing)]
    pub env: BTreeMap<String, String>,
    /// Network posture.
    pub network: NetworkMode,
    /// Resource ceilings.
    pub limits: ResourceLimits,
    /// OCI image for container-class tiers.
    pub image: Option<String>,
    /// Free-form labels (propagated to container labels / pod labels).
    pub labels: BTreeMap<String, String>,
    /// Caller-requested isolation mode (`shared_sandbox` vs `per_session_microvm`).
    #[serde(default)]
    pub isolation_mode: IsolationMode,
    /// Read-only host mounts (e.g. skills directories) exposed into the guest.
    #[serde(default)]
    pub read_only_mounts: Vec<ReadOnlyMount>,
}

impl std::fmt::Debug for SandboxSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SandboxSpec")
            .field("sandbox_id", &self.sandbox_id)
            .field("tenant_id", &self.tenant_id)
            .field("min_tier", &self.min_tier)
            .field("multi_tenant", &self.multi_tenant)
            .field("source_workspace", &self.source_workspace)
            .field("workspace_mode", &self.workspace_mode)
            .field("env", &crate::redact::RedactedMap(&self.env))
            .field("network", &self.network)
            .field("limits", &self.limits)
            .field("image", &self.image)
            .field("labels", &self.labels)
            .field("isolation_mode", &self.isolation_mode)
            .field("read_only_mounts", &self.read_only_mounts)
            .finish()
    }
}

/// A live sandbox created by a provider.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxHandle {
    /// Provider-unique identifier.
    pub id: String,
    /// Tier actually provided.
    pub tier: SandboxTier,
    /// Provider name (e.g. `local`, `docker`, `microvm`, `k8s`).
    pub provider: String,
    /// Host-side root directory owned by the sandbox (if any).
    pub root: PathBuf,
    /// Sandbox-visible `HOME`.
    pub home: PathBuf,
    /// Sandbox-visible `TMPDIR`.
    pub tmp: PathBuf,
    /// Sandbox-visible working directory.
    pub workdir: PathBuf,
    /// Baseline environment every process in the sandbox receives.
    #[serde(default, skip_serializing)]
    pub env: BTreeMap<String, String>,
    /// Native handle (container id, pod name, VM id) when applicable.
    pub native_id: Option<String>,
    /// Creation timestamp (ms since epoch).
    pub created_at_ms: u64,
}

impl std::fmt::Debug for SandboxHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SandboxHandle")
            .field("id", &self.id)
            .field("tier", &self.tier)
            .field("provider", &self.provider)
            .field("root", &self.root)
            .field("home", &self.home)
            .field("tmp", &self.tmp)
            .field("workdir", &self.workdir)
            .field("env", &crate::redact::RedactedMap(&self.env))
            .field("native_id", &self.native_id)
            .field("created_at_ms", &self.created_at_ms)
            .finish()
    }
}
