//! Kubernetes agent-sandbox provider.
//!
//! Generates hardened `Pod`, `Sandbox`, `SandboxTemplate`, `SandboxWarmPool`,
//! and `SandboxClaim` manifests (plus an egress `NetworkPolicy`) as JSON and
//! drives them either through the `kubectl` CLI or directly via the Kubernetes
//! REST API ([`K8sTransport::HttpApi`]). Pods run in a dedicated namespace
//! under a configurable sandboxing runtime class (gVisor / Kata), as non-root
//! with every capability dropped, a read-only root filesystem, memory-backed
//! scratch volumes, an image allowlist, env scrubbing, TTL/error cleanup, and
//! no service-account token; egress is denied except to the configured proxy.

use crate::docker::{
    WIPE_SCRIPT, baseline_env_with_policy, check_min_tier, host_name, merged_env_with_policy, pid_alive,
};
use crate::env_guard::{EnvPolicy, redact_swarm_error, validate_image_allowlist};
use crate::http_client::{HttpEndpoint, percent_encode};
use crate::microvm::CommandTemplate;
use crate::provider::{ExecOutput, SandboxProvider, run_captured};
use agent_swarm_core::{
    NetworkMode, POSIX_ENV_EXEC, ProcessSpec, RedactedMap, Result, SandboxHandle, SandboxSpec, SandboxTier, SwarmError,
    collect_env_secrets, is_safe_argv_env, now_ms,
};
use async_trait::async_trait;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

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

const CD_EXEC: &str = "cd -- \"$0\" && exec \"$@\"";
const SYSTEM_NAMESPACES: &[&str] = &["default", "kube-system", "kube-public", "kube-node-lease"];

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

    fn is_sandboxed_runtime(&self) -> bool {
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

fn is_label_value(s: &str) -> bool {
    s.len() <= 63
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && s.bytes().next().is_none_or(|b| b.is_ascii_alphanumeric())
        && s.bytes().last().is_none_or(|b| b.is_ascii_alphanumeric())
}

fn is_label_key(s: &str) -> bool {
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
enum LiveKind {
    Sandbox,
    Claim,
    Pod,
}

#[derive(Debug, Clone)]
struct Live {
    kind: LiveKind,
    created_at_ms: u64,
}

#[derive(Debug, Clone)]
struct K8sApiClient {
    endpoint: HttpEndpoint,
    token: Option<String>,
    has_exec_wrapper: bool,
}

#[derive(Debug, Clone)]
struct OwnedMeta {
    obj: K8sOwnedObject,
    created_at_ms: Option<u64>,
    ttl_s: Option<u64>,
}

fn parse_owned_meta(raw: &str) -> Result<Vec<OwnedMeta>> {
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

fn pod_is_ready(doc: &Value) -> std::result::Result<bool, String> {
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

/// Kubernetes agent-sandbox provider.
#[derive(Debug)]
pub struct K8sAgentSandboxProvider {
    cfg: K8sConfig,
    host: String,
    live: Mutex<BTreeMap<String, Live>>,
}

impl K8sAgentSandboxProvider {
    /// Create a provider.
    pub fn new(cfg: K8sConfig) -> Self {
        Self { cfg, host: host_name(), live: Mutex::new(BTreeMap::new()) }
    }

    /// Provider configuration.
    pub fn config(&self) -> &K8sConfig {
        &self.cfg
    }

    /// Number of currently tracked live sandboxes.
    pub fn live_count(&self) -> usize {
        self.live.lock().len()
    }

    fn validate_policy(&self, spec: &SandboxSpec) -> Result<String> {
        if !is_dns_label(&self.cfg.namespace) {
            return Err(SwarmError::InvalidRequest(format!("invalid k8s namespace `{}`", self.cfg.namespace)));
        }
        if self.cfg.deny_system_namespaces && SYSTEM_NAMESPACES.contains(&self.cfg.namespace.as_str()) {
            return Err(SwarmError::InvalidRequest(format!(
                "namespace `{}` is forbidden; use a dedicated sandbox namespace",
                self.cfg.namespace
            )));
        }
        if self.cfg.run_as == 0 {
            return Err(SwarmError::InvalidRequest("k8s run_as must be a non-zero unprivileged UID".into()));
        }
        if !is_dns_label(&self.cfg.container_name) {
            return Err(SwarmError::InvalidRequest(format!(
                "invalid k8s container_name `{}`",
                self.cfg.container_name
            )));
        }
        if let Some(rc) = &self.cfg.runtime_class {
            if !is_dns_label(rc) {
                return Err(SwarmError::InvalidRequest(format!("invalid k8s runtime_class `{rc}`")));
            }
        }
        if self.cfg.deny_system_namespaces && matches!(spec.network, NetworkMode::Host) {
            return Err(SwarmError::InvalidRequest("host networking is disabled in hardened k8s sandbox mode".into()));
        }
        let image = spec.image.clone().unwrap_or_else(|| self.cfg.default_image.clone());
        validate_image_allowlist(&image, &self.cfg.default_image, &self.cfg.allowed_images)?;
        Ok(image)
    }

    fn owner_labels(&self, id: Option<&str>, spec: &SandboxSpec) -> serde_json::Map<String, Value> {
        let mut l = serde_json::Map::new();
        for (k, v) in &spec.labels {
            if is_label_key(k) && is_label_value(v) {
                l.insert(k.clone(), json!(v));
            }
        }
        l.insert(K8S_LABEL_MANAGED.into(), json!("true"));
        l.insert(K8S_LABEL_OWNER_PID.into(), json!(std::process::id().to_string()));
        l.insert(K8S_LABEL_OWNER_HOST.into(), json!(self.host));
        l.insert(K8S_LABEL_CREATED_AT_MS.into(), json!(now_ms().to_string()));
        if let Some(ttl) = self.cfg.pod_ttl_s {
            l.insert(K8S_LABEL_TTL_S.into(), json!(ttl.to_string()));
        }
        if let Some(t) = spec.tenant_id.as_deref().filter(|t| is_label_value(t)) {
            l.insert(K8S_LABEL_TENANT.into(), json!(t));
        }
        if let Some(id) = id {
            l.insert(K8S_LABEL_SANDBOX.into(), json!(id));
        }
        l
    }

    /// Pure: hardened pod spec (zero persisted secrets, zero sensitive backend env vars,
    /// `automountServiceAccountToken: false`, `runAsNonRoot: true`,
    /// `capabilities.drop: ["ALL"]`, `readOnlyRootFilesystem: true`, optional
    /// `runtimeClassName` e.g. `gvisor`, and optional `activeDeadlineSeconds`).
    pub fn pod_spec(&self, spec: &SandboxSpec) -> Value {
        let c = &self.cfg;
        let image = spec.image.clone().unwrap_or_else(|| c.default_image.clone());
        let millis = spec.limits.cpu_millis.max(10);
        let mem = spec.limits.memory_mb.max(16);
        let resources = json!({ "cpu": format!("{millis}m"), "memory": format!("{mem}Mi") });
        let scratch = |name: &str| json!({ "name": name, "emptyDir": { "medium": "Memory", "sizeLimit": format!("{}Mi", c.scratch_mb) } });
        let mut env = vec![json!({ "name": "HOME", "value": c.home }), json!({ "name": "TMPDIR", "value": c.tmp })];
        match &spec.network {
            NetworkMode::ProxyOnly { proxy_url } => {
                for k in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
                    env.push(json!({ "name": k, "value": proxy_url }));
                }
                env.push(json!({ "name": "NO_PROXY", "value": "" }));
                env.push(json!({ "name": "no_proxy", "value": "" }));
                env.push(json!({ "name": "SWARM_EGRESS_REQUIRE_PROXY", "value": "1" }));
                env.push(json!({ "name": "SWARM_EGRESS_PROXY", "value": proxy_url }));
            }
            NetworkMode::None => {
                env.push(json!({ "name": "SWARM_EGRESS_REQUIRE_PROXY", "value": "1" }));
            }
            NetworkMode::Host => {}
        }
        let mut pod = json!({
            "automountServiceAccountToken": false,
            "enableServiceLinks": false,
            "hostNetwork": false,
            "hostPID": false,
            "hostIPC": false,
            "securityContext": {
                "runAsNonRoot": true,
                "runAsUser": c.run_as,
                "runAsGroup": c.run_as,
                "fsGroup": c.run_as,
                "seccompProfile": { "type": "RuntimeDefault" }
            },
            "containers": [{
                "name": c.container_name,
                "image": image,
                "command": ["sleep", "infinity"],
                "workingDir": c.workdir,
                "env": env,
                "securityContext": {
                    "runAsNonRoot": true,
                    "privileged": false,
                    "allowPrivilegeEscalation": false,
                    "readOnlyRootFilesystem": true,
                    "capabilities": { "drop": ["ALL"] }
                },
                "resources": { "limits": resources, "requests": resources },
                "volumeMounts": [
                    { "name": "home", "mountPath": c.home },
                    { "name": "tmp", "mountPath": c.tmp },
                    { "name": "workspace", "mountPath": c.workdir }
                ]
            }],
            "volumes": [scratch("home"), scratch("tmp"), scratch("workspace")]
        });
        if let Some(rc) = &c.runtime_class {
            pod["runtimeClassName"] = json!(rc);
        }
        if let Some(ttl) = c.pod_ttl_s {
            pod["activeDeadlineSeconds"] = json!(ttl.max(1));
        }
        pod
    }

    /// Pure: a hardened core Kubernetes `v1/Pod` manifest for on-demand k3s spawning.
    pub fn pod_manifest(&self, spec: &SandboxSpec, id: &str) -> Value {
        let labels = self.owner_labels(Some(id), spec);
        let mut pod_spec = self.pod_spec(spec);
        pod_spec["restartPolicy"] = json!("Never");
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": id, "namespace": self.cfg.namespace, "labels": labels },
            "spec": pod_spec
        })
    }

    /// Pure: a direct `Sandbox` object.
    pub fn sandbox_manifest(&self, spec: &SandboxSpec, id: &str) -> Value {
        let labels = self.owner_labels(Some(id), spec);
        json!({
            "apiVersion": self.cfg.sandbox_api_version,
            "kind": "Sandbox",
            "metadata": { "name": id, "namespace": self.cfg.namespace, "labels": labels },
            "spec": { "podTemplate": { "metadata": { "labels": labels }, "spec": self.pod_spec(spec) } }
        })
    }

    /// Pure: a `SandboxTemplate`.
    pub fn template_manifest(&self, name: &str, spec: &SandboxSpec) -> Value {
        let mut labels = self.owner_labels(None, spec);
        labels.remove(K8S_LABEL_OWNER_PID);
        labels.remove(K8S_LABEL_OWNER_HOST);
        labels.remove(K8S_LABEL_CREATED_AT_MS);
        labels.insert(K8S_LABEL_TEMPLATE.into(), json!(name));
        json!({
            "apiVersion": self.cfg.extensions_api_version,
            "kind": "SandboxTemplate",
            "metadata": { "name": name, "namespace": self.cfg.namespace, "labels": labels },
            "spec": { "podTemplate": { "metadata": { "labels": labels }, "spec": self.pod_spec(spec) } }
        })
    }

    /// Pure: a `SandboxWarmPool` keeping `replicas` sandboxes of `template` warm.
    pub fn warm_pool_manifest(&self, name: &str, template: &str, replicas: u32) -> Value {
        json!({
            "apiVersion": self.cfg.extensions_api_version,
            "kind": "SandboxWarmPool",
            "metadata": { "name": name, "namespace": self.cfg.namespace, "labels": { K8S_LABEL_MANAGED: "true" } },
            "spec": { "replicas": replicas, "sandboxTemplateRef": { "name": template } }
        })
    }

    /// Pure: a `SandboxClaim` for `template`.
    pub fn claim_manifest(&self, spec: &SandboxSpec, id: &str, template: &str) -> Value {
        json!({
            "apiVersion": self.cfg.extensions_api_version,
            "kind": "SandboxClaim",
            "metadata": { "name": id, "namespace": self.cfg.namespace, "labels": self.owner_labels(Some(id), spec) },
            "spec": { "sandboxTemplateRef": { "name": template } }
        })
    }

    /// Pure: default-deny `NetworkPolicy` allowing egress only to the proxy.
    /// Returns `None` for host networking (no restriction requested).
    pub fn network_policy_manifest(&self, name: &str, selector: (&str, &str), network: &NetworkMode) -> Option<Value> {
        let egress = match network {
            NetworkMode::Host => return None,
            NetworkMode::None => json!([]),
            NetworkMode::ProxyOnly { .. } => match &self.cfg.proxy {
                Some(p) if p.port != 0 && (p.cidr.is_some() || !p.pod_selector.is_empty()) => {
                    let mut peer = serde_json::Map::new();
                    if let Some(cidr) = &p.cidr {
                        peer.insert("ipBlock".into(), json!({ "cidr": cidr }));
                    } else {
                        peer.insert("podSelector".into(), json!({ "matchLabels": p.pod_selector }));
                        if !p.namespace_selector.is_empty() {
                            peer.insert("namespaceSelector".into(), json!({ "matchLabels": p.namespace_selector }));
                        }
                    }
                    json!([{ "to": [peer], "ports": [{ "protocol": "TCP", "port": p.port }] }])
                }
                _ => json!([]),
            },
        };
        Some(json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": { "name": name, "namespace": self.cfg.namespace, "labels": { K8S_LABEL_MANAGED: "true" } },
            "spec": {
                "podSelector": { "matchLabels": { selector.0: selector.1 } },
                "policyTypes": ["Ingress", "Egress"],
                "ingress": [],
                "egress": egress
            }
        }))
    }

    /// Pure: everything applied for a direct sandbox, as a `List`.
    pub fn direct_bundle(&self, spec: &SandboxSpec, id: &str) -> Value {
        let mut items = Vec::new();
        if let Some(np) = self.network_policy_manifest(&format!("{id}-egress"), (K8S_LABEL_SANDBOX, id), &spec.network)
        {
            items.push(np);
        }
        items.push(self.sandbox_manifest(spec, id));
        json!({ "apiVersion": "v1", "kind": "List", "items": items })
    }

    /// Pure: everything applied for a core `v1/Pod` sandbox, as a `List`.
    pub fn pod_bundle(&self, spec: &SandboxSpec, id: &str) -> Value {
        let mut items = Vec::new();
        if let Some(np) = self.network_policy_manifest(&format!("{id}-egress"), (K8S_LABEL_SANDBOX, id), &spec.network)
        {
            items.push(np);
        }
        items.push(self.pod_manifest(spec, id));
        json!({ "apiVersion": "v1", "kind": "List", "items": items })
    }

    /// Pure: template + optional warm pool + template-wide egress policy.
    pub fn template_bundle(&self, template: &str, spec: &SandboxSpec, warm_replicas: u32) -> Value {
        let mut items = Vec::new();
        if let Some(np) =
            self.network_policy_manifest(&format!("{template}-egress"), (K8S_LABEL_TEMPLATE, template), &spec.network)
        {
            items.push(np);
        }
        items.push(self.template_manifest(template, spec));
        if warm_replicas > 0 {
            items.push(self.warm_pool_manifest(&format!("{template}-pool"), template, warm_replicas));
        }
        json!({ "apiVersion": "v1", "kind": "List", "items": items })
    }

    fn http_api(&self) -> Result<Option<K8sApiClient>> {
        match &self.cfg.transport {
            K8sTransport::Kubectl => Ok(None),
            K8sTransport::HttpApi { api_server, bearer_token_env, exec_wrapper } => {
                let endpoint = HttpEndpoint::parse(api_server)?;
                let token = match bearer_token_env {
                    Some(var) => Some(std::env::var(var).map_err(|_| {
                        SwarmError::Unsupported(format!("k8s bearer token env var `{var}` is not set"))
                    })?),
                    None => None,
                };
                Ok(Some(K8sApiClient { endpoint, token, has_exec_wrapper: exec_wrapper.is_some() }))
            }
        }
    }

    async fn k8s_api_request(
        &self,
        api: &K8sApiClient,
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
        let mut all_secrets = secrets.to_vec();
        if let Some(tok) = api.token.as_deref() {
            headers.push(("Authorization".into(), format!("Bearer {tok}")));
            all_secrets.push(tok.to_owned());
        }
        api.endpoint
            .request(method, path, &headers, payload.as_deref(), timeout_ms)
            .await
            .map_err(|e| redact_swarm_error(e, &all_secrets))
    }

    async fn http_delete_resources(&self, api: &K8sApiClient, id: &str, kind: LiveKind) -> Result<()> {
        let ns = &self.cfg.namespace;
        let paths: Vec<String> = match kind {
            LiveKind::Pod => vec![
                format!("/api/v1/namespaces/{ns}/pods/{id}"),
                format!("/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies/{id}-egress"),
            ],
            LiveKind::Sandbox => vec![
                format!("/apis/{}/namespaces/{ns}/sandboxes/{id}", self.cfg.sandbox_api_version),
                format!("/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies/{id}-egress"),
            ],
            LiveKind::Claim => {
                vec![format!("/apis/{}/namespaces/{ns}/sandboxclaims/{id}", self.cfg.extensions_api_version)]
            }
        };
        for p in paths {
            let (status, body) = self.k8s_api_request(api, "DELETE", &p, None, self.cfg.cli_timeout_ms, &[]).await?;
            if !(200..300).contains(&status) && status != 404 {
                return Err(redact_swarm_error(
                    SwarmError::Sandbox(format!(
                        "k8s API DELETE {p} failed (HTTP {status}): {}",
                        String::from_utf8_lossy(&body).trim()
                    )),
                    &[],
                ));
            }
        }
        Ok(())
    }

    async fn http_wait_ready(&self, api: &K8sApiClient, path: &str) -> Result<()> {
        let secs = self.cfg.ready_timeout_s.max(1);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
        loop {
            let (status, body) = self.k8s_api_request(api, "GET", path, None, self.cfg.cli_timeout_ms, &[]).await?;
            if (200..300).contains(&status) {
                let doc: Value = serde_json::from_slice(&body)?;
                match pod_is_ready(&doc) {
                    Ok(true) => return Ok(()),
                    Ok(false) => {}
                    Err(reason) => {
                        return Err(SwarmError::Sandbox(format!("{path} failed readiness: {reason}")));
                    }
                }
            } else {
                return Err(SwarmError::Sandbox(format!(
                    "k8s API GET {path} failed (HTTP {status}): {}",
                    String::from_utf8_lossy(&body).trim()
                )));
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(SwarmError::Timeout(secs * 1000));
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    fn base_args(&self) -> Vec<String> {
        let mut a = Vec::new();
        if let Some(k) = &self.cfg.kubeconfig {
            a.extend(["--kubeconfig".into(), k.clone()]);
        }
        if let Some(c) = &self.cfg.context {
            a.extend(["--context".into(), c.clone()]);
        }
        a.extend(["-n".into(), self.cfg.namespace.clone()]);
        a
    }

    async fn kubectl(&self, args: Vec<String>, stdin: Option<Vec<u8>>, timeout: Duration) -> Result<ExecOutput> {
        let mut cmd = tokio::process::Command::new(&self.cfg.kubectl);
        cmd.args(self.base_args())
            .args(&args)
            .env_clear()
            .envs(&self.cfg.cli_env)
            .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .kill_on_drop(true);
        let mut child =
            cmd.spawn().map_err(|e| SwarmError::Sandbox(format!("failed to spawn `{}`: {e}", self.cfg.kubectl)))?;
        let mut child_guard = crate::process_utils::TrackedChildGuard::new(child.id());
        let mut pg_guard = crate::provider::ProcessGroupGuard::new(child.id());
        let io_and_wait = async {
            if let (Some(input), Some(mut pipe)) = (stdin, child.stdin.take()) {
                pipe.write_all(&input).await?;
                drop(pipe);
            }
            child.wait_with_output().await
        };
        let out = tokio::time::timeout(timeout, io_and_wait)
            .await
            .map_err(|_| SwarmError::Timeout(u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX)))??;
        child_guard.disarm();
        pg_guard.disarm();
        Ok(ExecOutput {
            exit_code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }

    async fn kubectl_ok(&self, args: Vec<String>, stdin: Option<Vec<u8>>) -> Result<String> {
        let what = args.first().cloned().unwrap_or_default();
        let out = self.kubectl(args, stdin, Duration::from_millis(self.cfg.cli_timeout_ms)).await?;
        if out.exit_code != 0 {
            return Err(redact_swarm_error(
                SwarmError::Sandbox(format!("kubectl {what} failed ({}): {}", out.exit_code, out.stderr.trim())),
                &collect_env_secrets(&self.cfg.cli_env),
            ));
        }
        Ok(out.stdout)
    }

    async fn apply(&self, doc: &Value) -> Result<()> {
        self.kubectl_ok(vec!["apply".into(), "-f".into(), "-".into()], Some(serde_json::to_vec(doc)?)).await.map(|_| ())
    }

    async fn wait_ready(&self, object: &str) -> Result<()> {
        let secs = self.cfg.ready_timeout_s.max(1);
        let args = vec!["wait".into(), "--for=condition=Ready".into(), object.into(), format!("--timeout={secs}s")];
        let out = self.kubectl(args, None, Duration::from_secs(secs + 10)).await?;
        if out.exit_code != 0 {
            return Err(SwarmError::Sandbox(format!("{object} not ready: {}", out.stderr.trim())));
        }
        Ok(())
    }

    async fn bound_pod(&self, claim: &str) -> Result<String> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(self.cfg.ready_timeout_s.max(1));
        loop {
            let raw = self
                .kubectl_ok(vec!["get".into(), format!("sandboxclaim/{claim}"), "-o".into(), "json".into()], None)
                .await?;
            if let Some(name) = claim_sandbox_name(&serde_json::from_str(&raw)?) {
                return Ok(name);
            }
            if tokio::time::Instant::now() > deadline {
                return Err(SwarmError::Timeout(self.cfg.ready_timeout_s * 1000));
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    /// Apply a template (+ warm pool) for claim mode.
    pub async fn ensure_template(&self, template: &str, spec: &SandboxSpec, warm_replicas: u32) -> Result<()> {
        if !is_dns_label(template) {
            return Err(SwarmError::InvalidRequest(format!("invalid template name `{template}`")));
        }
        self.apply(&self.template_bundle(template, spec, warm_replicas)).await
    }

    #[cfg(test)]
    fn delete_args(&self, id: &str, claim: bool) -> Vec<String> {
        self.delete_args_for(id, if claim { LiveKind::Claim } else { LiveKind::Sandbox })
    }

    fn delete_args_for(&self, id: &str, kind: LiveKind) -> Vec<String> {
        let mut a: Vec<String> = vec!["delete".into()];
        match kind {
            LiveKind::Claim => a.push(format!("sandboxclaim/{id}")),
            LiveKind::Sandbox => a.extend([format!("sandbox/{id}"), format!("networkpolicy/{id}-egress")]),
            LiveKind::Pod => a.extend([format!("pod/{id}"), format!("networkpolicy/{id}-egress")]),
        }
        a.extend(["--ignore-not-found".into(), "--wait=false".into()]);
        a
    }

    fn check_handle(&self, handle: &SandboxHandle) -> Result<()> {
        if handle.provider != "k8s" || !is_dns_label(&handle.id) {
            return Err(SwarmError::Sandbox(format!("handle `{}` does not belong to the k8s provider", handle.id)));
        }
        Ok(())
    }

    fn is_expired(&self, meta: &OwnedMeta, fallback_created_ms: Option<u64>, now: u64) -> bool {
        let ttl_s = meta.ttl_s.or(self.cfg.pod_ttl_s);
        let created = meta.created_at_ms.or(fallback_created_ms);
        match (ttl_s, created) {
            (Some(ttl_s), Some(created)) if ttl_s > 0 => now.saturating_sub(created) >= ttl_s.saturating_mul(1000),
            _ => false,
        }
    }
}

#[async_trait]
impl SandboxProvider for K8sAgentSandboxProvider {
    fn tier(&self) -> SandboxTier {
        if self.cfg.is_sandboxed_runtime() { SandboxTier::K8sSandbox } else { SandboxTier::Container }
    }

    fn name(&self) -> &str {
        "k8s"
    }

    async fn create(&self, spec: &SandboxSpec) -> Result<SandboxHandle> {
        check_min_tier(spec, self.tier())?;
        let id = spec.sandbox_id.clone().unwrap_or_else(|| format!("sbx-{}", uuid::Uuid::new_v4().simple()));
        if !is_dns_label(&id) {
            return Err(SwarmError::InvalidRequest(format!("sandbox id `{id}` must be a DNS-1123 label")));
        }
        let _ = self.validate_policy(spec)?;
        let env =
            baseline_env_with_policy(spec, &id, &self.cfg.home, &self.cfg.tmp, &self.cfg.path, &self.cfg.env_policy)?;
        let created_at_ms = now_ms();
        let kind = match &self.cfg.mode {
            K8sSandboxMode::Direct => LiveKind::Sandbox,
            K8sSandboxMode::Claim { .. } => LiveKind::Claim,
            K8sSandboxMode::Pod => LiveKind::Pod,
        };

        // Atomically reserve concurrency capacity before making cluster calls.
        {
            let mut live = self.live.lock();
            if live.contains_key(&id) {
                return Err(SwarmError::Sandbox(format!("sandbox `{id}` already exists")));
            }
            if let Some(cap) = self.cfg.max_concurrent_sandboxes {
                if live.len() >= cap {
                    return Err(SwarmError::NoCapacity(format!("k8s max concurrent sandboxes limit reached ({cap})")));
                }
            }
            live.insert(id.clone(), Live { kind, created_at_ms });
        }

        let created = async {
            if let Some(api) = self.http_api()? {
                let ns = &self.cfg.namespace;
                let secrets = collect_env_secrets(&spec.env);
                if matches!(kind, LiveKind::Pod | LiveKind::Sandbox) {
                    if let Some(np) =
                        self.network_policy_manifest(&format!("{id}-egress"), (K8S_LABEL_SANDBOX, &id), &spec.network)
                    {
                        let np_path = format!("/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies");
                        let (st, body) = self
                            .k8s_api_request(&api, "POST", &np_path, Some(&np), self.cfg.cli_timeout_ms, &secrets)
                            .await?;
                        if !(200..300).contains(&st) && st != 409 {
                            return Err(redact_swarm_error(
                                SwarmError::Sandbox(format!(
                                    "k8s API create NetworkPolicy failed (HTTP {st}): {}",
                                    String::from_utf8_lossy(&body).trim()
                                )),
                                &secrets,
                            ));
                        }
                    }
                }
                match &self.cfg.mode {
                    K8sSandboxMode::Pod => {
                        let pod_doc = self.pod_manifest(spec, &id);
                        let path = format!("/api/v1/namespaces/{ns}/pods");
                        let (st, body) = self
                            .k8s_api_request(&api, "POST", &path, Some(&pod_doc), self.cfg.cli_timeout_ms, &secrets)
                            .await?;
                        if !(200..300).contains(&st) {
                            let _ = self.http_delete_resources(&api, &id, LiveKind::Pod).await;
                            return Err(redact_swarm_error(
                                SwarmError::Sandbox(format!(
                                    "k8s API create Pod failed (HTTP {st}): {}",
                                    String::from_utf8_lossy(&body).trim()
                                )),
                                &secrets,
                            ));
                        }
                        if let Err(e) = self.http_wait_ready(&api, &format!("/api/v1/namespaces/{ns}/pods/{id}")).await
                        {
                            let _ = self.http_delete_resources(&api, &id, LiveKind::Pod).await;
                            return Err(e);
                        }
                        Ok::<_, SwarmError>(id.clone())
                    }
                    K8sSandboxMode::Direct => {
                        let doc = self.sandbox_manifest(spec, &id);
                        let path = format!("/apis/{}/namespaces/{ns}/sandboxes", self.cfg.sandbox_api_version);
                        let (st, body) = self
                            .k8s_api_request(&api, "POST", &path, Some(&doc), self.cfg.cli_timeout_ms, &secrets)
                            .await?;
                        if !(200..300).contains(&st) {
                            let _ = self.http_delete_resources(&api, &id, LiveKind::Sandbox).await;
                            return Err(redact_swarm_error(
                                SwarmError::Sandbox(format!(
                                    "k8s API create Sandbox failed (HTTP {st}): {}",
                                    String::from_utf8_lossy(&body).trim()
                                )),
                                &secrets,
                            ));
                        }
                        if let Err(e) = self.http_wait_ready(&api, &format!("{path}/{id}")).await {
                            let _ = self.http_delete_resources(&api, &id, LiveKind::Sandbox).await;
                            return Err(e);
                        }
                        Ok(id.clone())
                    }
                    K8sSandboxMode::Claim { template } => {
                        let doc = self.claim_manifest(spec, &id, template);
                        let path = format!("/apis/{}/namespaces/{ns}/sandboxclaims", self.cfg.extensions_api_version);
                        let (st, body) = self
                            .k8s_api_request(&api, "POST", &path, Some(&doc), self.cfg.cli_timeout_ms, &secrets)
                            .await?;
                        if !(200..300).contains(&st) {
                            return Err(redact_swarm_error(
                                SwarmError::Sandbox(format!(
                                    "k8s API create SandboxClaim failed (HTTP {st}): {}",
                                    String::from_utf8_lossy(&body).trim()
                                )),
                                &secrets,
                            ));
                        }
                        let secs = self.cfg.ready_timeout_s.max(1);
                        let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
                        let claim_path = format!("{path}/{id}");
                        let pod = loop {
                            let (gst, gbody) = self
                                .k8s_api_request(&api, "GET", &claim_path, None, self.cfg.cli_timeout_ms, &secrets)
                                .await?;
                            if !(200..300).contains(&gst) {
                                let _ = self.http_delete_resources(&api, &id, LiveKind::Claim).await;
                                return Err(SwarmError::Sandbox(format!("k8s API claim lookup failed (HTTP {gst})")));
                            }
                            if let Some(bound) = claim_sandbox_name(&serde_json::from_slice(&gbody)?) {
                                break bound;
                            }
                            if tokio::time::Instant::now() >= deadline {
                                let _ = self.http_delete_resources(&api, &id, LiveKind::Claim).await;
                                return Err(SwarmError::Timeout(secs * 1000));
                            }
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        };
                        if let Err(e) = self.http_wait_ready(&api, &format!("/api/v1/namespaces/{ns}/pods/{pod}")).await
                        {
                            let _ = self.http_delete_resources(&api, &id, LiveKind::Claim).await;
                            return Err(e);
                        }
                        Ok(pod)
                    }
                }
            } else {
                match &self.cfg.mode {
                    K8sSandboxMode::Pod => {
                        self.apply(&self.pod_bundle(spec, &id)).await?;
                        if let Err(e) = self.wait_ready(&format!("pod/{id}")).await {
                            let _ = self.kubectl_ok(self.delete_args_for(&id, LiveKind::Pod), None).await;
                            return Err(e);
                        }
                        Ok(id.clone())
                    }
                    K8sSandboxMode::Direct => {
                        self.apply(&self.direct_bundle(spec, &id)).await?;
                        if let Err(e) = self.wait_ready(&format!("sandbox/{id}")).await {
                            let _ = self.kubectl_ok(self.delete_args_for(&id, LiveKind::Sandbox), None).await;
                            return Err(e);
                        }
                        Ok(id.clone())
                    }
                    K8sSandboxMode::Claim { template } => {
                        self.apply(&self.claim_manifest(spec, &id, template)).await?;
                        let bound = async {
                            let pod = self.bound_pod(&id).await?;
                            self.wait_ready(&format!("pod/{pod}")).await?;
                            Ok::<_, SwarmError>(pod)
                        };
                        match bound.await {
                            Ok(pod) => Ok(pod),
                            Err(e) => {
                                let _ = self.kubectl_ok(self.delete_args_for(&id, LiveKind::Claim), None).await;
                                Err(e)
                            }
                        }
                    }
                }
            }
        }
        .await;

        let pod = match created {
            Ok(pod) => pod,
            Err(e) => {
                self.live.lock().remove(&id);
                return Err(e);
            }
        };

        Ok(SandboxHandle {
            id,
            tier: self.tier(),
            provider: "k8s".into(),
            root: PathBuf::new(),
            home: PathBuf::from(&self.cfg.home),
            tmp: PathBuf::from(&self.cfg.tmp),
            workdir: PathBuf::from(&self.cfg.workdir),
            env,
            native_id: Some(pod),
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
        let pod = handle.native_id.clone().unwrap_or_else(|| handle.id.clone());
        let cwd = spec.cwd.unwrap_or_else(|| handle.workdir.clone()).to_string_lossy().into_owned();

        if let K8sTransport::HttpApi { api_server, exec_wrapper: Some(wrapper), .. } = &self.cfg.transport {
            let mut vars = BTreeMap::new();
            vars.insert("id", handle.id.clone());
            vars.insert("native_id", pod);
            vars.insert("namespace", self.cfg.namespace.clone());
            vars.insert("cwd", cwd.clone());
            vars.insert("workdir", handle.workdir.to_string_lossy().into_owned());
            vars.insert("home", handle.home.to_string_lossy().into_owned());
            vars.insert("tmp", handle.tmp.to_string_lossy().into_owned());
            vars.insert("api_server", api_server.clone());
            let (argv_vec, stdin_env) = wrapper.render_exec_with_stdin(&vars, &env, &cwd, &spec.program, &spec.args);
            let mut argv = argv_vec.into_iter();
            let program =
                argv.next().ok_or_else(|| SwarmError::Unsupported("k8s exec_wrapper template is empty".into()))?;
            return Ok(ProcessSpec {
                program,
                args: argv.collect(),
                env: self.cfg.cli_env.clone(),
                guest_env_stdin: stdin_env,
                cwd: None,
            });
        }

        let mut args = self.base_args();
        args.extend(["exec".into(), "-i".into(), pod, "-c".into(), self.cfg.container_name.clone(), "--".into()]);
        args.extend(["env".into(), "-i".into()]);
        let mut stdin_env = BTreeMap::new();
        for (k, v) in env {
            if is_safe_argv_env(&k, &v) {
                args.push(format!("{k}={v}"));
            } else {
                stdin_env.insert(k, v);
            }
        }
        let script = if stdin_env.is_empty() { CD_EXEC } else { POSIX_ENV_EXEC };
        args.extend(["/bin/sh".into(), "-c".into(), script.into(), cwd, spec.program]);
        args.extend(spec.args);
        Ok(ProcessSpec {
            program: self.cfg.kubectl.clone(),
            args,
            env: self.cfg.cli_env.clone(),
            guest_env_stdin: stdin_env,
            cwd: None,
        })
    }

    async fn exec(&self, handle: &SandboxHandle, spec: ProcessSpec, timeout: Duration) -> Result<ExecOutput> {
        self.check_handle(handle)?;
        if let Some(api) = self.http_api()? {
            if !api.has_exec_wrapper {
                let mut extra = spec.env;
                for (k, v) in spec.guest_env_stdin {
                    extra.entry(k).or_insert(v);
                }
                let env = merged_env_with_policy(handle, extra, &self.cfg.env_policy)?;
                let secrets = collect_env_secrets(&env);
                let pod = handle.native_id.as_deref().unwrap_or(&handle.id);
                let cwd = spec.cwd.unwrap_or_else(|| handle.workdir.clone()).to_string_lossy().into_owned();
                let mut cmd = Vec::with_capacity(1 + spec.args.len());
                cmd.push(spec.program);
                cmd.extend(spec.args);
                let body = json!({
                    "container": self.cfg.container_name,
                    "cwd": cwd,
                    "env": env,
                    "command": cmd,
                });
                let path = format!("/api/v1/namespaces/{}/pods/{}/exec", self.cfg.namespace, percent_encode(pod));
                let timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(self.cfg.cli_timeout_ms).max(100);
                let (st, raw) = self.k8s_api_request(&api, "POST", &path, Some(&body), timeout_ms, &secrets).await?;
                if !(200..300).contains(&st) {
                    return Err(redact_swarm_error(
                        SwarmError::Sandbox(format!(
                            "k8s API pod exec failed (HTTP {st}): {}",
                            String::from_utf8_lossy(&raw).trim()
                        )),
                        &secrets,
                    ));
                }
                let out: ExecOutput = serde_json::from_slice(&raw)?;
                return Ok(out);
            }
        }
        let wrapped = self.wrap_process(handle, spec)?;
        run_captured(&wrapped, timeout).await
    }

    async fn reset_slot(&self, handle: &SandboxHandle) -> Result<()> {
        let wipe = ProcessSpec::new("/bin/sh").args([
            "-c".to_owned(),
            WIPE_SCRIPT.to_owned(),
            "sh".to_owned(),
            handle.home.to_string_lossy().into_owned(),
            handle.tmp.to_string_lossy().into_owned(),
            handle.workdir.to_string_lossy().into_owned(),
        ]);
        let out = self.exec(handle, wipe, Duration::from_millis(self.cfg.cli_timeout_ms)).await?;
        if out.exit_code != 0 {
            return Err(SwarmError::Sandbox(format!("reset failed ({}): {}", out.exit_code, out.stderr.trim())));
        }
        Ok(())
    }

    async fn destroy(&self, handle: &SandboxHandle) -> Result<()> {
        self.check_handle(handle)?;
        let default_kind = match &self.cfg.mode {
            K8sSandboxMode::Direct => LiveKind::Sandbox,
            K8sSandboxMode::Claim { .. } => LiveKind::Claim,
            K8sSandboxMode::Pod => LiveKind::Pod,
        };
        let kind = self.live.lock().get(&handle.id).map_or(default_kind, |l| l.kind);
        let res = if let Some(api) = self.http_api()? {
            self.http_delete_resources(&api, &handle.id, kind).await
        } else {
            self.kubectl_ok(self.delete_args_for(&handle.id, kind), None).await.map(|_| ())
        };
        self.live.lock().remove(&handle.id);
        res
    }

    async fn reap_orphans(&self) -> Result<usize> {
        let selector = format!("{K8S_LABEL_MANAGED}=true,{K8S_LABEL_OWNER_HOST}={}", self.host);
        let api = self.http_api()?;
        let raw = if let Some(api) = api.as_ref() {
            let ns = &self.cfg.namespace;
            let list_path = match &self.cfg.mode {
                K8sSandboxMode::Pod => {
                    format!("/api/v1/namespaces/{ns}/pods?labelSelector={}", percent_encode(&selector))
                }
                K8sSandboxMode::Direct => format!(
                    "/apis/{}/namespaces/{ns}/sandboxes?labelSelector={}",
                    self.cfg.sandbox_api_version,
                    percent_encode(&selector)
                ),
                K8sSandboxMode::Claim { .. } => format!(
                    "/apis/{}/namespaces/{ns}/sandboxclaims?labelSelector={}",
                    self.cfg.extensions_api_version,
                    percent_encode(&selector)
                ),
            };
            let (st, body) = self.k8s_api_request(api, "GET", &list_path, None, self.cfg.cli_timeout_ms, &[]).await?;
            if !(200..300).contains(&st) {
                return Err(SwarmError::Sandbox(format!(
                    "k8s API list failed (HTTP {st}): {}",
                    String::from_utf8_lossy(&body).trim()
                )));
            }
            String::from_utf8_lossy(&body).into_owned()
        } else {
            let resource = match &self.cfg.mode {
                K8sSandboxMode::Pod => "pods",
                _ => "sandboxes,sandboxclaims",
            };
            self.kubectl_ok(
                vec!["get".into(), resource.into(), "-l".into(), selector, "-o".into(), "json".into()],
                None,
            )
            .await?
        };
        let live = self.live.lock().clone();
        let me = std::process::id();
        let now = now_ms();
        let mut reaped = 0;
        for meta in parse_owned_meta(&raw)? {
            let obj = &meta.obj;
            if obj.owner_host != self.host || !is_dns_label(&obj.name) {
                continue;
            }
            let orphan = match obj.owner_pid {
                Some(pid) if pid == me => !live.contains_key(&obj.name),
                Some(pid) => !pid_alive(pid),
                None => true,
            };
            let expired = self.is_expired(&meta, live.get(&obj.name).map(|l| l.created_at_ms), now);
            if orphan || expired {
                let kind = match obj.kind.as_str() {
                    "sandboxclaim" => LiveKind::Claim,
                    "pod" => LiveKind::Pod,
                    _ => LiveKind::Sandbox,
                };
                let ok = if let Some(api) = api.as_ref() {
                    self.http_delete_resources(api, &obj.name, kind).await.is_ok()
                } else {
                    self.kubectl_ok(self.delete_args_for(&obj.name, kind), None).await.is_ok()
                };
                if ok {
                    if expired {
                        self.live.lock().remove(&obj.name);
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

    fn spec(network: NetworkMode) -> SandboxSpec {
        SandboxSpec {
            limits: ResourceLimits { memory_mb: 2048, cpu_millis: 1500, pids: 64 },
            network,
            tenant_id: Some("acme".into()),
            labels: BTreeMap::from([("team".into(), "x".into()), ("agent-swarm.io/sandbox".into(), "spoof".into())]),
            ..SandboxSpec::default()
        }
    }

    fn proxied() -> NetworkMode {
        NetworkMode::ProxyOnly { proxy_url: "http://sentinel.agent-swarm.svc:3128".into() }
    }

    #[test]
    fn sandbox_manifest_is_hardened() {
        let p = K8sAgentSandboxProvider::new(K8sConfig::default());
        let m = p.sandbox_manifest(&spec(NetworkMode::None), "sbx-1");
        assert_eq!(m["apiVersion"], "agents.x-k8s.io/v1alpha1");
        assert_eq!(m["kind"], "Sandbox");
        assert_eq!(m["metadata"]["labels"][K8S_LABEL_SANDBOX], "sbx-1");
        assert_eq!(m["metadata"]["labels"][K8S_LABEL_TENANT], "acme");
        assert_eq!(m["metadata"]["labels"]["team"], "x");
        let pod = &m["spec"]["podTemplate"]["spec"];
        assert_eq!(pod["runtimeClassName"], "gvisor");
        assert_eq!(pod["automountServiceAccountToken"], false);
        assert_eq!(pod["securityContext"]["runAsNonRoot"], true);
        assert_eq!(pod["securityContext"]["runAsUser"], 65534);
        let c = &pod["containers"][0];
        assert_eq!(c["securityContext"]["readOnlyRootFilesystem"], true);
        assert_eq!(c["securityContext"]["allowPrivilegeEscalation"], false);
        assert_eq!(c["securityContext"]["capabilities"]["drop"], json!(["ALL"]));
        assert_eq!(c["resources"]["limits"]["cpu"], "1500m");
        assert_eq!(c["resources"]["limits"]["memory"], "2048Mi");
        assert_eq!(pod["volumes"][0]["emptyDir"]["medium"], "Memory");
        let kata =
            K8sAgentSandboxProvider::new(K8sConfig { runtime_class: Some("kata".into()), ..K8sConfig::default() });
        assert_eq!(kata.pod_spec(&spec(NetworkMode::None))["runtimeClassName"], "kata");
    }

    #[test]
    fn extension_manifests_use_extension_api() {
        let p = K8sAgentSandboxProvider::new(K8sConfig::default());
        let t = p.template_manifest("coder", &spec(proxied()));
        assert_eq!(t["apiVersion"], "extensions.agents.x-k8s.io/v1alpha1");
        assert_eq!(t["kind"], "SandboxTemplate");
        assert_eq!(t["spec"]["podTemplate"]["metadata"]["labels"][K8S_LABEL_TEMPLATE], "coder");
        assert!(t["metadata"]["labels"].get(K8S_LABEL_OWNER_PID).is_none());
        let w = p.warm_pool_manifest("coder-pool", "coder", 3);
        assert_eq!((w["kind"].as_str(), w["spec"]["replicas"].as_u64()), (Some("SandboxWarmPool"), Some(3)));
        assert_eq!(w["spec"]["sandboxTemplateRef"]["name"], "coder");
        let c = p.claim_manifest(&spec(proxied()), "sbx-2", "coder");
        assert_eq!(c["kind"], "SandboxClaim");
        assert_eq!(c["apiVersion"], "extensions.agents.x-k8s.io/v1alpha1");
        assert_eq!(c["spec"]["sandboxTemplateRef"]["name"], "coder");
        let bundle = p.template_bundle("coder", &spec(proxied()), 2);
        let kinds: Vec<&str> =
            bundle["items"].as_array().unwrap().iter().map(|i| i["kind"].as_str().unwrap()).collect();
        assert_eq!(kinds, ["NetworkPolicy", "SandboxTemplate", "SandboxWarmPool"]);
    }

    #[test]
    fn network_policy_allows_only_proxy() {
        let cfg = K8sConfig {
            proxy: Some(K8sProxyTarget {
                pod_selector: BTreeMap::from([("app".into(), "sentinel".into())]),
                namespace_selector: BTreeMap::from([("name".into(), "agent-swarm".into())]),
                port: 3128,
                ..K8sProxyTarget::default()
            }),
            ..K8sConfig::default()
        };
        let p = K8sAgentSandboxProvider::new(cfg);
        let np = p.network_policy_manifest("x", (K8S_LABEL_SANDBOX, "sbx-1"), &proxied()).unwrap();
        assert_eq!(np["spec"]["policyTypes"], json!(["Ingress", "Egress"]));
        assert_eq!(np["spec"]["ingress"], json!([]));
        let rule = &np["spec"]["egress"][0];
        assert_eq!(rule["to"][0]["podSelector"]["matchLabels"]["app"], "sentinel");
        assert_eq!(rule["ports"][0]["port"], 3128);
        assert_eq!(np["spec"]["egress"].as_array().unwrap().len(), 1);
        let none = p.network_policy_manifest("x", (K8S_LABEL_SANDBOX, "sbx-1"), &NetworkMode::None).unwrap();
        assert_eq!(none["spec"]["egress"], json!([]));
        assert!(p.network_policy_manifest("x", (K8S_LABEL_SANDBOX, "s"), &NetworkMode::Host).is_none());
        let unconfigured = K8sAgentSandboxProvider::new(K8sConfig::default());
        let np = unconfigured.network_policy_manifest("x", (K8S_LABEL_SANDBOX, "s"), &proxied()).unwrap();
        assert_eq!(np["spec"]["egress"], json!([]), "proxy-only without a proxy target must deny all egress");
        let bundle = p.direct_bundle(&spec(proxied()), "sbx-1");
        assert_eq!(bundle["items"][0]["metadata"]["name"], "sbx-1-egress");
        assert_eq!(bundle["items"][1]["kind"], "Sandbox");
    }

    #[test]
    fn exec_wrapping_and_helpers() {
        let p = K8sAgentSandboxProvider::new(K8sConfig { context: Some("prod".into()), ..K8sConfig::default() });
        let handle = SandboxHandle {
            id: "sbx-1".into(),
            tier: SandboxTier::K8sSandbox,
            provider: "k8s".into(),
            root: PathBuf::new(),
            home: "/home/agent".into(),
            tmp: "/tmp".into(),
            workdir: "/workspace".into(),
            env: BTreeMap::from([("HOME".into(), "/home/agent".into())]),
            native_id: Some("pod-abc".into()),
            created_at_ms: 0,
        };
        let w = p
            .wrap_process(
                &handle,
                ProcessSpec::new("ls")
                    .arg("-la")
                    .env("HOME", "/root")
                    .env("A", "b")
                    .env("SECRET", "sk-canary-k8s-secret-01"),
            )
            .unwrap();
        assert_eq!(w.program, "kubectl");
        assert_eq!(w.args[..4], ["--context", "prod", "-n", "agent-swarm"]);
        assert_eq!(w.args[4..10], ["exec", "-i", "pod-abc", "-c", "agent", "--"]);
        assert!(w.args.contains(&"HOME=/home/agent".to_owned()));
        assert!(!w.args.contains(&"HOME=/root".to_owned()));
        assert!(!w.args.contains(&"A=b".to_owned()));
        assert!(!w.args.iter().any(|a| a.contains("sk-canary-k8s-secret-01")));
        assert_eq!(w.guest_env_stdin.get("A").map(String::as_str), Some("b"));
        assert_eq!(w.guest_env_stdin.get("SECRET").map(String::as_str), Some("sk-canary-k8s-secret-01"));
        assert!(!format!("{w:?}").contains("sk-canary-k8s-secret-01"));
        assert_eq!(w.args[w.args.len() - 3..], ["/workspace", "ls", "-la"]);
        assert_eq!(p.delete_args("sbx-1", true)[1], "sandboxclaim/sbx-1");
        assert_eq!(p.delete_args("sbx-1", false)[1..3], ["sandbox/sbx-1", "networkpolicy/sbx-1-egress"]);
        assert!(is_dns_label("sbx-1") && !is_dns_label("Sbx_1") && !is_dns_label("-x"));
        let claim = json!({ "status": { "sandbox": { "Name": "coder-xyz" } } });
        assert_eq!(claim_sandbox_name(&claim).as_deref(), Some("coder-xyz"));
        let rows = parse_owned_objects(
            r#"{"items":[{"kind":"SandboxClaim","metadata":{"name":"sbx-9","labels":{"agent-swarm.io/owner-pid":"77","agent-swarm.io/owner-host":"h"}}}]}"#,
        )
        .unwrap();
        assert_eq!(
            rows[0],
            K8sOwnedObject {
                kind: "sandboxclaim".into(),
                name: "sbx-9".into(),
                owner_pid: Some(77),
                owner_host: "h".into()
            }
        );
    }

    #[tokio::test]
    async fn create_rejects_bad_ids_and_tiers_without_kubectl() {
        let p =
            K8sAgentSandboxProvider::new(K8sConfig { kubectl: "/nonexistent/kubectl".into(), ..K8sConfig::default() });
        let bad = SandboxSpec { sandbox_id: Some("Bad_ID".into()), ..SandboxSpec::default() };
        assert!(matches!(p.create(&bad).await, Err(SwarmError::InvalidRequest(_))));
        assert!(matches!(p.create(&SandboxSpec::default()).await, Err(SwarmError::Sandbox(_))));
        assert_eq!(p.tier(), SandboxTier::K8sSandbox);
        // Plain runtime_class (None or runc) reports Container tier, not K8sSandbox.
        let plain = K8sAgentSandboxProvider::new(K8sConfig { runtime_class: None, ..K8sConfig::default() });
        assert_eq!(plain.tier(), SandboxTier::Container);
        let runc =
            K8sAgentSandboxProvider::new(K8sConfig { runtime_class: Some("runc".into()), ..K8sConfig::default() });
        assert_eq!(runc.tier(), SandboxTier::Container);
        // PodList without per-item kind still parses cleanly.
        let rows = parse_owned_objects(
            r#"{"apiVersion":"v1","kind":"PodList","items":[{"metadata":{"name":"sbx-7","labels":{"agent-swarm.io/owner-pid":"99","agent-swarm.io/owner-host":"h"}}}]}"#,
        )
        .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].kind, "pod");
        assert_eq!(rows[0].name, "sbx-7");
        // Running pod with Ready=False is NOT ready; Succeeded pod fails fast.
        assert_eq!(
            pod_is_ready(&json!({"status":{"phase":"Running","conditions":[{"type":"Ready","status":"False"}]}})),
            Ok(false)
        );
        assert!(pod_is_ready(&json!({"status":{"phase":"Succeeded"}})).is_err());
    }
}
