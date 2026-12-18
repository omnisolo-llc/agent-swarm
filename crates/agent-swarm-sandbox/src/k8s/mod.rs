//! Kubernetes agent-sandbox provider.
//!
//! Generates hardened `Pod`, `Sandbox`, `SandboxTemplate`, `SandboxWarmPool`,
//! and `SandboxClaim` manifests (plus an egress `NetworkPolicy`) via
//! [`k8s_openapi`] and drives them either through the `kubectl` CLI or directly
//! via the Kubernetes REST API using [`kube`] ([`K8sTransport::HttpApi`]).

mod api;
mod config;
mod manifests;
#[cfg(test)]
mod tests;

pub use config::{
    K8S_LABEL_CREATED_AT_MS, K8S_LABEL_MANAGED, K8S_LABEL_OWNER_HOST, K8S_LABEL_OWNER_PID, K8S_LABEL_SANDBOX,
    K8S_LABEL_TEMPLATE, K8S_LABEL_TENANT, K8S_LABEL_TTL_S, K8sConfig, K8sOwnedObject, K8sProxyTarget, K8sSandboxMode,
    K8sTransport, claim_sandbox_name, is_dns_label, parse_owned_objects,
};

use api::K8sApiClient;
#[cfg(test)]
use config::pod_is_ready;
use config::{CD_EXEC, Live, LiveKind, OwnedMeta, SYSTEM_NAMESPACES, parse_owned_meta};
use manifests::{
    build_network_policy, build_pod, claim_manifest_value, network_policy_value, pod_manifest_value, pod_spec_value,
    sandbox_manifest_value, template_manifest_value, warm_pool_manifest_value,
};

use crate::docker::{
    WIPE_SCRIPT, baseline_env_with_policy, check_min_tier, host_name, merged_env_with_policy, pid_alive,
};
use crate::env_guard::{redact_swarm_error, validate_image_allowlist};
use crate::provider::{ExecOutput, SandboxProvider};
use agent_swarm_core::{
    NetworkMode, POSIX_ENV_EXEC, ProcessSpec, Result, SandboxHandle, SandboxSpec, SandboxTier, SwarmError,
    collect_env_secrets, is_safe_argv_env, now_ms,
};
use async_trait::async_trait;
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::OnceLock;
use std::time::Duration;

/// Maximum K8s sandbox id length so `{id}-egress` fits the 63-char DNS-1123 limit.
const MAX_K8S_SANDBOX_ID_LEN: usize = 56;

/// Kubernetes agent-sandbox provider.
pub struct K8sAgentSandboxProvider {
    cfg: K8sConfig,
    host: String,
    live: Mutex<BTreeMap<String, Live>>,
    api_client: OnceLock<std::result::Result<Option<K8sApiClient>, String>>,
}

impl std::fmt::Debug for K8sAgentSandboxProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("K8sAgentSandboxProvider")
            .field("cfg", &self.cfg)
            .field("host", &self.host)
            .field("live_count", &self.live.lock().len())
            .finish()
    }
}

impl K8sAgentSandboxProvider {
    /// Create a provider.
    pub fn new(cfg: K8sConfig) -> Self {
        Self { cfg, host: host_name(), live: Mutex::new(BTreeMap::new()), api_client: OnceLock::new() }
    }

    fn api_client(&self) -> Result<Option<K8sApiClient>> {
        match self.api_client.get_or_init(|| K8sApiClient::connect(&self.cfg).map_err(|e| e.to_string())) {
            Ok(client) => Ok(client.clone()),
            Err(msg) => Err(SwarmError::Sandbox(msg.clone())),
        }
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
        if let Some(proxy) = &self.cfg.proxy {
            if let Some(cidr) = &proxy.cidr {
                let parsed: ipnet::IpNet = cidr
                    .trim()
                    .parse()
                    .map_err(|_| SwarmError::InvalidRequest(format!("invalid k8s proxy CIDR `{cidr}`")))?;
                if parsed.prefix_len() == 0 {
                    return Err(SwarmError::InvalidRequest(format!("k8s proxy CIDR `{cidr}` must not be /0")));
                }
            }
        }
        if (self.cfg.deny_system_namespaces || spec.multi_tenant) && matches!(spec.network, NetworkMode::Host) {
            return Err(SwarmError::InvalidRequest("host networking is disabled in hardened k8s sandbox mode".into()));
        }
        let image = spec.image.clone().unwrap_or_else(|| self.cfg.default_image.clone());
        validate_image_allowlist(&image, &self.cfg.default_image, &self.cfg.allowed_images)?;
        Ok(image)
    }

    /// Pure: hardened pod spec (zero persisted secrets, non-root, read-only rootfs).
    pub fn pod_spec(&self, spec: &SandboxSpec) -> Value {
        pod_spec_value(&self.cfg, spec)
    }

    /// Pure: a hardened core Kubernetes `v1/Pod` manifest for on-demand spawning.
    pub fn pod_manifest(&self, spec: &SandboxSpec, id: &str) -> Value {
        pod_manifest_value(&self.cfg, &self.host, spec, id)
    }

    /// Pure: a direct `Sandbox` object.
    pub fn sandbox_manifest(&self, spec: &SandboxSpec, id: &str) -> Value {
        sandbox_manifest_value(&self.cfg, &self.host, spec, id)
    }

    /// Pure: a `SandboxTemplate`.
    pub fn template_manifest(&self, name: &str, spec: &SandboxSpec) -> Value {
        template_manifest_value(&self.cfg, &self.host, name, spec)
    }

    /// Pure: a `SandboxWarmPool` keeping `replicas` sandboxes of `template` warm.
    pub fn warm_pool_manifest(&self, name: &str, template: &str, replicas: u32) -> Value {
        warm_pool_manifest_value(&self.cfg, name, template, replicas)
    }

    /// Pure: a `SandboxClaim` for `template`.
    pub fn claim_manifest(&self, spec: &SandboxSpec, id: &str, template: &str) -> Value {
        claim_manifest_value(&self.cfg, &self.host, spec, id, template)
    }

    /// Pure: default-deny `NetworkPolicy` allowing egress only to the proxy.
    /// Returns `None` for host networking (no restriction requested).
    pub fn network_policy_manifest(&self, name: &str, selector: (&str, &str), network: &NetworkMode) -> Option<Value> {
        network_policy_value(&self.cfg, name, selector, network)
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
        let child =
            cmd.spawn().map_err(|e| SwarmError::Sandbox(format!("failed to spawn `{}`: {e}", self.cfg.kubectl)))?;
        crate::provider::run_command_captured(child, stdin, timeout).await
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
        let out = self.kubectl(args, None, Duration::from_secs(secs.saturating_add(10))).await?;
        if out.exit_code != 0 {
            return Err(SwarmError::Sandbox(format!("{object} not ready: {}", out.stderr.trim())));
        }
        Ok(())
    }

    async fn bound_pod(&self, claim: &str) -> Result<String> {
        let secs = self.cfg.ready_timeout_s.max(1);
        let deadline = tokio::time::Instant::now().checked_add(Duration::from_secs(secs));
        loop {
            let raw = self
                .kubectl_ok(vec!["get".into(), format!("sandboxclaim/{claim}"), "-o".into(), "json".into()], None)
                .await?;
            if let Some(name) = claim_sandbox_name(&serde_json::from_str(&raw)?) {
                return Ok(name);
            }
            if deadline.is_some_and(|d| tokio::time::Instant::now() > d) {
                return Err(SwarmError::Timeout(secs.saturating_mul(1000)));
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

    async fn create_via_http(
        &self,
        api: &K8sApiClient,
        spec: &SandboxSpec,
        id: &str,
        kind: LiveKind,
    ) -> Result<String> {
        let secrets = collect_env_secrets(&spec.env);
        if matches!(kind, LiveKind::Pod | LiveKind::Sandbox) {
            if let Some(np) =
                build_network_policy(&self.cfg, &format!("{id}-egress"), (K8S_LABEL_SANDBOX, id), &spec.network)
            {
                api.create_network_policy(&np, &secrets).await?;
            }
        }
        match &self.cfg.mode {
            K8sSandboxMode::Pod => {
                let pod = build_pod(&self.cfg, &self.host, spec, id);
                if let Err(e) = api.create_pod(&pod, &secrets).await {
                    let _ = api.delete_resources(&self.cfg, id, LiveKind::Pod).await;
                    return Err(e);
                }
                if let Err(e) = api.wait_pod_ready(id, self.cfg.ready_timeout_s).await {
                    let _ = api.delete_resources(&self.cfg, id, LiveKind::Pod).await;
                    return Err(e);
                }
                Ok(id.to_owned())
            }
            K8sSandboxMode::Direct => {
                let doc = self.sandbox_manifest(spec, id);
                if let Err(e) =
                    api.create_dynamic(&self.cfg.sandbox_api_version, "Sandbox", "sandboxes", &doc, &secrets).await
                {
                    let _ = api.delete_resources(&self.cfg, id, LiveKind::Sandbox).await;
                    return Err(e);
                }
                if let Err(e) = api
                    .wait_dynamic_ready(
                        &self.cfg.sandbox_api_version,
                        "Sandbox",
                        "sandboxes",
                        id,
                        self.cfg.ready_timeout_s,
                    )
                    .await
                {
                    let _ = api.delete_resources(&self.cfg, id, LiveKind::Sandbox).await;
                    return Err(e);
                }
                Ok(id.to_owned())
            }
            K8sSandboxMode::Claim { template } => {
                let doc = self.claim_manifest(spec, id, template);
                api.create_dynamic(&self.cfg.extensions_api_version, "SandboxClaim", "sandboxclaims", &doc, &secrets)
                    .await?;
                let pod = match api
                    .wait_claim_bound(&self.cfg.extensions_api_version, id, self.cfg.ready_timeout_s, &secrets)
                    .await
                {
                    Ok(bound) => bound,
                    Err(e) => {
                        let _ = api.delete_resources(&self.cfg, id, LiveKind::Claim).await;
                        return Err(e);
                    }
                };
                if let Err(e) = api.wait_pod_ready(&pod, self.cfg.ready_timeout_s).await {
                    let _ = api.delete_resources(&self.cfg, id, LiveKind::Claim).await;
                    return Err(e);
                }
                Ok(pod)
            }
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
        if !is_dns_label(&id) || id.len() > MAX_K8S_SANDBOX_ID_LEN {
            return Err(SwarmError::InvalidRequest(format!(
                "sandbox id `{id}` must be a DNS-1123 label of at most {MAX_K8S_SANDBOX_ID_LEN} chars"
            )));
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
            if let Some(api) = self.api_client()? {
                self.create_via_http(&api, spec, &id, kind).await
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

        let pod = created?;
        live_guard.armed = false;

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
        if !is_dns_label(&pod) {
            return Err(SwarmError::InvalidRequest(format!("invalid k8s pod name `{pod}`")));
        }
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
        if let Some(api) = self.api_client()? {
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
                let timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(self.cfg.cli_timeout_ms).max(100);
                return api.exec_pod(pod, &body, timeout_ms, &secrets).await;
            }
        }
        let wrapped = self.wrap_process(handle, spec)?;
        crate::provider::run_captured(&wrapped, timeout).await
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
        let res = if let Some(api) = self.api_client()? {
            api.delete_resources(&self.cfg, &handle.id, kind).await
        } else {
            self.kubectl_ok(self.delete_args_for(&handle.id, kind), None).await.map(|_| ())
        };
        if res.is_ok() {
            self.live.lock().remove(&handle.id);
        }
        res
    }

    async fn reap_orphans(&self) -> Result<usize> {
        let selector = format!("{K8S_LABEL_MANAGED}=true,{K8S_LABEL_OWNER_HOST}={}", self.host);
        let api = self.api_client()?;
        let items = if let Some(api) = api.as_ref() {
            api.list_owned(&self.cfg, &selector).await?
        } else {
            let resource = match &self.cfg.mode {
                K8sSandboxMode::Pod => "pods",
                _ => "sandboxes,sandboxclaims",
            };
            let raw = self
                .kubectl_ok(
                    vec!["get".into(), resource.into(), "-l".into(), selector, "-o".into(), "json".into()],
                    None,
                )
                .await?;
            parse_owned_meta(&raw)?
        };
        let live = self.live.lock().clone();
        let me = std::process::id();
        let now = now_ms();
        let mut reaped = 0;
        for meta in items {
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
                    api.delete_resources(&self.cfg, &obj.name, kind).await.is_ok()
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
