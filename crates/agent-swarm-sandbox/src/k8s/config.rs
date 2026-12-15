use crate::env_guard::EnvPolicy;
use crate::microvm::CommandTemplate;
use agent_swarm_core::RedactedMap;
use agent_swarm_core::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt;

/// Label: sandbox id.
pub const K8S_LABEL_SANDBOX: &str = "agent-swarm.io/sandbox";
/// Label: owning pid.
pub const K8S_LABEL_OWNER_PID: &str = "agent-swarm.io/owner-pid";
/// Label: owning host.
pub const K8S_LABEL_OWNER_HOST: &str = "agent-swarm.io/owner-host";
/// Label: tenant.
pub const K8S_LABEL_TENANT: &str = "agent-swarm.io/tenant";
/// Label: managed-by marker.
pub const K8S_LABEL_MANAGED: &str = "agent-swarm.io/managed";
/// Label: template name.
pub const K8S_LABEL_TEMPLATE: &str = "agent-swarm.io/template";
/// Label: creation timestamp (ms since epoch) for TTL reaping.
pub const K8S_LABEL_CREATED_AT_MS: &str = "agent-swarm.io/created-at-ms";
/// Label: TTL in seconds.
pub const K8S_LABEL_TTL_S: &str = "agent-swarm.io/ttl-s";

pub(super) const CD_EXEC: &str = "cd -- \"$0\" && exec \"$@\"";
pub(super) const SYSTEM_NAMESPACES: &[&str] = &["default", "kube-system", "kube-public", "kube-node-lease"];

/// Transport used by [`K8sAgentSandboxProvider`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum K8sTransport {
    /// Drive resources via the `kubectl` CLI binary.
    #[default]
    Kubectl,
    /// Talk directly to the Kubernetes REST API over HTTP (e.g. a local
    /// TLS-terminating proxy, `kubectl proxy`, or test mock API server).
    HttpApi {
        /// Base API URL, e.g. `http://127.0.0.1:8001`.
        api_server: String,
        /// Optional host env var holding a namespace-scoped ServiceAccount
        /// bearer token (never serialized).
        #[serde(default)]
        bearer_token_env: Option<String>,
        /// Optional host-side command template used by `wrap_process`
        /// (placeholders: `{id}`, `{native_id}`, `{namespace}`, `{cwd}`, `{api_server}`, `{env}`).
        #[serde(default)]
        exec_wrapper: Option<CommandTemplate>,
    },
}

/// Where sandbox pods may send traffic (the egress proxy).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct K8sProxyTarget {
    /// Proxy address range (`10.0.0.5/32`).
    pub cidr: Option<String>,
    /// Proxy pod labels.
    pub pod_selector: BTreeMap<String, String>,
    /// Proxy namespace labels.
    pub namespace_selector: BTreeMap<String, String>,
    /// Proxy TCP port.
    pub port: u16,
}

/// How sandboxes are obtained.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum K8sSandboxMode {
    /// One `Sandbox` CRD object per request (`agents.x-k8s.io/v1alpha1`).
    #[default]
    Direct,
    /// A `SandboxClaim` against a template (served from a warm pool if any).
    Claim {
        /// `SandboxTemplate` name.
        template: String,
    },
    /// Standard core Kubernetes `v1/Pod` per request (works on vanilla k3s
    /// without custom CRDs).
    Pod,
}

/// Kubernetes provider configuration.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct K8sConfig {
    /// Transport (`Kubectl` CLI or direct Kubernetes REST API `HttpApi`).
    pub transport: K8sTransport,
    /// `kubectl` binary.
    pub kubectl: String,
    /// Optional kubeconfig path.
    pub kubeconfig: Option<String>,
    /// Optional context.
    pub context: Option<String>,
    /// Dedicated sandbox namespace.
    pub namespace: String,
    /// Reject system namespaces (`default`, `kube-system`, `kube-public`, `kube-node-lease`).
    pub deny_system_namespaces: bool,
    /// Runtime class (`gvisor`, `kata`, ...); `None` uses the cluster default.
    pub runtime_class: Option<String>,
    /// Default image.
    pub default_image: String,
    /// Explicit image allowlist (exact names or trailing `*` prefix wildcards).
    /// When empty, only `default_image` is permitted.
    pub allowed_images: Vec<String>,
    /// Agent container name.
    pub container_name: String,
    /// Unprivileged uid/gid (must be non-zero).
    pub run_as: u32,
    /// Guest `HOME`.
    pub home: String,
    /// Guest `TMPDIR`.
    pub tmp: String,
    /// Guest workspace.
    pub workdir: String,
    /// Guest `PATH`.
    pub path: String,
    /// Size of each memory-backed scratch volume in MiB.
    pub scratch_mb: u64,
    /// Egress proxy target; `None` denies all egress for proxy-only pods.
    pub proxy: Option<K8sProxyTarget>,
    /// API version of `Sandbox`.
    pub sandbox_api_version: String,
    /// API version of the template / warm-pool / claim extensions.
    pub extensions_api_version: String,
    /// Direct CRD sandboxes, warm-pool claims, or standard core `v1/Pod`.
    pub mode: K8sSandboxMode,
    /// Optional Pod TTL / `activeDeadlineSeconds` (enforced by k8s + reaper).
    pub pod_ttl_s: Option<u64>,
    /// Optional cap on concurrently tracked sandboxes.
    pub max_concurrent_sandboxes: Option<usize>,
    /// Environment sanitization policy (internal/gateway scrubbing + optional AI-key-only).
    pub env_policy: EnvPolicy,
    /// Readiness timeout in seconds.
    pub ready_timeout_s: u64,
    /// Timeout of individual kubectl / API calls.
    pub cli_timeout_ms: u64,
    /// Environment of the kubectl process (host side only).
    #[serde(default, skip_serializing)]
    pub cli_env: BTreeMap<String, String>,
}

impl fmt::Debug for K8sConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("K8sConfig")
            .field("transport", &self.transport)
            .field("kubectl", &self.kubectl)
            .field("kubeconfig", &self.kubeconfig)
            .field("context", &self.context)
            .field("namespace", &self.namespace)
            .field("deny_system_namespaces", &self.deny_system_namespaces)
            .field("runtime_class", &self.runtime_class)
            .field("default_image", &self.default_image)
            .field("allowed_images", &self.allowed_images)
            .field("container_name", &self.container_name)
            .field("run_as", &self.run_as)
            .field("home", &self.home)
            .field("tmp", &self.tmp)
            .field("workdir", &self.workdir)
            .field("path", &self.path)
            .field("scratch_mb", &self.scratch_mb)
            .field("proxy", &self.proxy)
            .field("sandbox_api_version", &self.sandbox_api_version)
            .field("extensions_api_version", &self.extensions_api_version)
            .field("mode", &self.mode)
            .field("pod_ttl_s", &self.pod_ttl_s)
            .field("max_concurrent_sandboxes", &self.max_concurrent_sandboxes)
            .field("env_policy", &self.env_policy)
            .field("ready_timeout_s", &self.ready_timeout_s)
            .field("cli_timeout_ms", &self.cli_timeout_ms)
            .field("cli_env", &RedactedMap(&self.cli_env))
            .finish()
    }
}

impl Default for K8sConfig {
    fn default() -> Self {
        Self {
            transport: K8sTransport::Kubectl,
            kubectl: "kubectl".into(),
            kubeconfig: None,
            context: None,
            namespace: "agent-swarm".into(),
            deny_system_namespaces: false,
            runtime_class: Some("gvisor".into()),
            default_image: "debian:stable-slim".into(),
            allowed_images: Vec::new(),
            container_name: "agent".into(),
            run_as: 65534,
            home: "/home/agent".into(),
            tmp: "/tmp".into(),
            workdir: "/workspace".into(),
            path: "/usr/local/bin:/usr/bin:/bin".into(),
            scratch_mb: 512,
            proxy: None,
            sandbox_api_version: "agents.x-k8s.io/v1alpha1".into(),
            extensions_api_version: "extensions.agents.x-k8s.io/v1alpha1".into(),
            mode: K8sSandboxMode::Direct,
            pod_ttl_s: None,
            max_concurrent_sandboxes: None,
            env_policy: EnvPolicy::default(),
            ready_timeout_s: 180,
            cli_timeout_ms: 60_000,
            cli_env: BTreeMap::new(),
        }
    }
}

impl K8sConfig {
    /// Hardened on-demand k3s / Kubernetes `v1/Pod` configuration via the
    /// Kubernetes REST API: dedicated namespace, `runtimeClassName: gvisor`,
    /// AI-key-only env scrubbing, Pod TTL, concurrency cap, and system-namespace
    /// rejection.
    pub fn on_demand_pods(api_server: impl Into<String>, namespace: impl Into<String>) -> Self {
        Self {
            transport: K8sTransport::HttpApi {
                api_server: api_server.into(),
                bearer_token_env: None,
                exec_wrapper: None,
            },
            namespace: namespace.into(),
            deny_system_namespaces: true,
            mode: K8sSandboxMode::Pod,
            pod_ttl_s: Some(3600),
            max_concurrent_sandboxes: Some(16),
            env_policy: EnvPolicy::ai_keys_only(),
            ..Self::default()
        }
    }

    /// Restrict spawned pods to the given allowed image patterns.
    #[must_use]
    pub fn with_allowed_images(mut self, images: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.allowed_images = images.into_iter().map(Into::into).collect();
        self
    }

    /// Capture host variables kubectl needs (`PATH`, `HOME`, `KUBECONFIG`).
    #[must_use]
    pub fn with_host_cli_env(mut self) -> Self {
        for key in ["PATH", "HOME", "KUBECONFIG"] {
            if let Ok(v) = std::env::var(key) {
                self.cli_env.insert(key.into(), v);
            }
        }
        self
    }

    pub(super) fn is_sandboxed_runtime(&self) -> bool {
        self.runtime_class.as_deref().is_some_and(|rc| {
            let trimmed = rc.trim();
            !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("runc") && !trimmed.eq_ignore_ascii_case("crun")
        })
    }
}

/// Valid DNS-1123 label (object names).
pub fn is_dns_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

pub(super) fn is_label_value(s: &str) -> bool {
    s.len() <= 63
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && s.bytes().next().is_none_or(|b| b.is_ascii_alphanumeric())
        && s.bytes().last().is_none_or(|b| b.is_ascii_alphanumeric())
}

pub(super) fn is_label_key(s: &str) -> bool {
    let (prefix, name) = s.rsplit_once('/').map_or((None, s), |(p, n)| (Some(p), n));
    !name.is_empty()
        && is_label_value(name)
        && prefix.is_none_or(|p| !p.is_empty() && p.len() <= 253 && p.split('.').all(is_dns_label))
        && !s.starts_with("agent-swarm.io/")
}

/// A candidate row for orphan reaping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct K8sOwnedObject {
    /// `sandbox` or `sandboxclaim`.
    pub kind: String,
    /// Object name.
    pub name: String,
    /// Owner pid label.
    pub owner_pid: Option<u32>,
    /// Owner host label.
    pub owner_host: String,
}

fn list_item_default_kind(doc: &Value) -> Option<String> {
    let top = doc.get("kind").and_then(Value::as_str)?;
    let singular = top.strip_suffix("List")?;
    if singular.is_empty() { None } else { Some(singular.to_ascii_lowercase()) }
}

/// Parse `kubectl get ... -o json` output into owned-object rows.
pub fn parse_owned_objects(raw: &str) -> Result<Vec<K8sOwnedObject>> {
    let v: Value = serde_json::from_str(raw)?;
    let default_kind = list_item_default_kind(&v);
    let items = v.get("items").and_then(Value::as_array).cloned().unwrap_or_default();
    Ok(items
        .iter()
        .filter_map(|it| {
            let kind =
                it.get("kind").and_then(Value::as_str).map(str::to_ascii_lowercase).or_else(|| default_kind.clone())?;
            let meta = it.get("metadata")?;
            let name = meta.get("name")?.as_str()?.to_owned();
            let labels = meta.get("labels");
            let label = |k: &str| labels.and_then(|l| l.get(k)).and_then(Value::as_str).unwrap_or("").to_owned();
            Some(K8sOwnedObject {
                kind,
                name,
                owner_pid: label(K8S_LABEL_OWNER_PID).parse().ok(),
                owner_host: label(K8S_LABEL_OWNER_HOST),
            })
        })
        .collect())
}

/// Extract the bound sandbox name from a `SandboxClaim` JSON object.
pub fn claim_sandbox_name(claim: &Value) -> Option<String> {
    let s = claim.get("status")?.get("sandbox")?;
    s.get("name").or_else(|| s.get("Name")).and_then(Value::as_str).filter(|n| !n.is_empty()).map(Into::into)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LiveKind {
    Sandbox,
    Claim,
    Pod,
}

#[derive(Debug, Clone)]
pub(super) struct Live {
    pub(super) kind: LiveKind,
    pub(super) created_at_ms: u64,
}

#[derive(Debug, Clone)]
pub(super) struct OwnedMeta {
    pub(super) obj: K8sOwnedObject,
    pub(super) created_at_ms: Option<u64>,
    pub(super) ttl_s: Option<u64>,
}

pub(super) fn parse_owned_meta(raw: &str) -> Result<Vec<OwnedMeta>> {
    let v: Value = serde_json::from_str(raw)?;
    let default_kind = list_item_default_kind(&v);
    let items = v.get("items").and_then(Value::as_array).cloned().unwrap_or_default();
    Ok(items
        .iter()
        .filter_map(|it| {
            let kind =
                it.get("kind").and_then(Value::as_str).map(str::to_ascii_lowercase).or_else(|| default_kind.clone())?;
            let meta = it.get("metadata")?;
            let name = meta.get("name")?.as_str()?.to_owned();
            let labels = meta.get("labels");
            let label = |k: &str| labels.and_then(|l| l.get(k)).and_then(Value::as_str).unwrap_or("").to_owned();
            Some(OwnedMeta {
                obj: K8sOwnedObject {
                    kind,
                    name,
                    owner_pid: label(K8S_LABEL_OWNER_PID).parse().ok(),
                    owner_host: label(K8S_LABEL_OWNER_HOST),
                },
                created_at_ms: label(K8S_LABEL_CREATED_AT_MS).parse().ok(),
                ttl_s: label(K8S_LABEL_TTL_S).parse().ok(),
            })
        })
        .collect())
}

pub(super) fn pod_is_ready(doc: &Value) -> std::result::Result<bool, String> {
    let status = doc.get("status");
    let phase = status.and_then(|s| s.get("phase")).and_then(Value::as_str).unwrap_or("");
    if phase == "Failed" || phase == "Succeeded" {
        let reason = status
            .and_then(|s| s.get("message").or_else(|| s.get("reason")))
            .and_then(Value::as_str)
            .unwrap_or(if phase == "Succeeded" { "pod exited prematurely" } else { "pod failed" });
        return Err(reason.to_owned());
    }
    if let Some(conds) = status.and_then(|s| s.get("conditions")).and_then(Value::as_array).filter(|c| !c.is_empty()) {
        return Ok(conds.iter().any(|c| {
            c.get("type").and_then(Value::as_str) == Some("Ready")
                && c.get("status").and_then(Value::as_str) == Some("True")
        }));
    }
    Ok(phase == "Running")
}
