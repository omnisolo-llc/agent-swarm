//! Kubernetes REST API adapter backed by [`kube`] and [`k8s_openapi`].

use super::config::{
    K8S_LABEL_CREATED_AT_MS, K8S_LABEL_OWNER_HOST, K8S_LABEL_OWNER_PID, K8S_LABEL_TTL_S, K8sConfig, K8sOwnedObject,
    K8sSandboxMode, K8sTransport, LiveKind, OwnedMeta, claim_sandbox_name, is_dns_label, pod_is_ready,
};
use crate::env_guard::redact_swarm_error;
use crate::http_client::{HttpEndpoint, MAX_RESPONSE_BYTES, join_encoded_path};
use crate::provider::ExecOutput;
use agent_swarm_core::{Result, SwarmError};
use http::header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue};
use http::{Request, Response, Uri};
use http_body_util::Limited;
use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::api::networking::v1::NetworkPolicy;
use kube::api::{Api, ApiResource, DeleteParams, DynamicObject, GroupVersionKind, ListParams, PostParams};
use kube::client::ClientBuilder;
use kube::{Client, Config};
use serde_json::Value;
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tower::{Layer, Service};

#[derive(Clone, Copy)]
struct ResponseLimitLayer {
    max_bytes: usize,
}

impl<S> Layer<S> for ResponseLimitLayer {
    type Service = ResponseLimitService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        ResponseLimitService { inner, max_bytes: self.max_bytes }
    }
}

#[derive(Clone)]
struct ResponseLimitService<S> {
    inner: S,
    max_bytes: usize,
}

impl<S, Req, B> Service<Req> for ResponseLimitService<S>
where
    S: Service<Req, Response = Response<B>>,
    S::Future: Send + 'static,
    B: Send + 'static,
{
    type Response = Response<Limited<B>>;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = std::result::Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<std::result::Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Req) -> Self::Future {
        let fut = self.inner.call(req);
        let max_bytes = self.max_bytes;
        Box::pin(async move { Ok(fut.await?.map(|body| Limited::new(body, max_bytes))) })
    }
}

fn build_kube_config(cfg: &K8sConfig, token: Option<&str>) -> Result<Config> {
    if !is_dns_label(&cfg.namespace) {
        return Err(SwarmError::InvalidRequest(format!("invalid k8s namespace `{}`", cfg.namespace)));
    }
    validate_k8s_api_version(&cfg.sandbox_api_version, "sandbox_api_version")?;
    validate_k8s_api_version(&cfg.extensions_api_version, "extensions_api_version")?;
    let K8sTransport::HttpApi { api_server, .. } = &cfg.transport else {
        return Err(SwarmError::Unsupported("k8s HTTP API transport is not configured".into()));
    };
    let (authority, base_path) = match HttpEndpoint::parse(api_server)? {
        HttpEndpoint::Tcp { authority, base_path } => (authority, base_path),
        HttpEndpoint::Unix { .. } => {
            return Err(SwarmError::Unsupported(format!(
                "k8s HTTP API endpoint `{api_server}` must use http:// or tcp://"
            )));
        }
    };
    let uri_str = format!("http://{authority}{base_path}");
    let uri: Uri = uri_str
        .parse()
        .map_err(|e| SwarmError::InvalidRequest(format!("invalid k8s api_server `{api_server}`: {e}")))?;
    let mut config = Config::new(uri);
    config.default_namespace = cfg.namespace.clone();
    config.connect_timeout = Some(Duration::from_millis(cfg.cli_timeout_ms));
    // Per-RPC `self.timed(timeout_ms, ...)` bounds every request (including `exec_pod` with
    // longer exec timeouts), so leave connector read/write timeouts unset.
    config.read_timeout = None;
    config.write_timeout = None;
    config.default_retry = false;
    if let Some(tok) = token {
        let mut hdr = HeaderValue::from_str(&format!("Bearer {tok}"))
            .map_err(|_| SwarmError::InvalidRequest("k8s bearer token contains invalid HTTP header bytes".into()))?;
        hdr.set_sensitive(true);
        config.headers.push((AUTHORIZATION, hdr));
    }
    Ok(config)
}

pub(super) fn validate_k8s_api_version(api_version: &str, label: &str) -> Result<()> {
    if api_version.is_empty()
        || api_version.contains("..")
        || api_version.contains(['?', '#', '\\', '%'])
        || api_version.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(SwarmError::InvalidRequest(format!("invalid k8s {label} `{api_version}`")));
    }
    let valid_token = |s: &str, allow_dot: bool| {
        !s.is_empty()
            && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || (allow_dot && b == b'.'))
            && !s.starts_with(['.', '-'])
            && !s.ends_with(['.', '-'])
    };
    match api_version.split_once('/') {
        Some((group, version)) => {
            if version.contains('/') || !valid_token(group, true) || !valid_token(version, false) {
                return Err(SwarmError::InvalidRequest(format!("invalid k8s {label} `{api_version}`")));
            }
        }
        None => {
            if !valid_token(api_version, false) {
                return Err(SwarmError::InvalidRequest(format!("invalid k8s {label} `{api_version}`")));
            }
        }
    }
    Ok(())
}

/// Connected `kube::Client` for `K8sTransport::HttpApi`.
#[derive(Clone)]
pub(super) struct K8sApiClient {
    client: Client,
    namespace: String,
    timeout_ms: u64,
    token: Option<String>,
    pub(super) has_exec_wrapper: bool,
}

impl K8sApiClient {
    pub(super) fn connect(cfg: &K8sConfig) -> Result<Option<Self>> {
        let K8sTransport::HttpApi { bearer_token_env, exec_wrapper, .. } = &cfg.transport else {
            return Ok(None);
        };
        let token = match bearer_token_env {
            Some(var) => Some(
                std::env::var(var)
                    .map_err(|_| SwarmError::Unsupported(format!("k8s bearer token env var `{var}` is not set")))?,
            ),
            None => None,
        };
        let config = build_kube_config(cfg, token.as_deref())?;
        let client = ClientBuilder::try_from(config)
            .map(|b| b.with_layer(&ResponseLimitLayer { max_bytes: MAX_RESPONSE_BYTES }).build())
            .map_err(|e| {
                let secrets: Vec<String> = token.iter().cloned().collect();
                redact_swarm_error(SwarmError::Sandbox(format!("failed to construct k8s client: {e}")), &secrets)
            })?;
        Ok(Some(Self {
            client,
            namespace: cfg.namespace.clone(),
            timeout_ms: cfg.cli_timeout_ms,
            token,
            has_exec_wrapper: exec_wrapper.is_some(),
        }))
    }

    #[cfg(test)]
    pub(super) fn connect_with_max_response_bytes(cfg: &K8sConfig, max_response_bytes: usize) -> Result<Self> {
        let config = build_kube_config(cfg, None)?;
        let client = ClientBuilder::try_from(config)
            .map(|b| b.with_layer(&ResponseLimitLayer { max_bytes: max_response_bytes }).build())
            .map_err(|e| SwarmError::Sandbox(format!("failed to construct k8s client: {e}")))?;
        Ok(Self {
            client,
            namespace: cfg.namespace.clone(),
            timeout_ms: cfg.cli_timeout_ms,
            token: None,
            has_exec_wrapper: false,
        })
    }

    fn all_secrets(&self, extra: &[String]) -> Vec<String> {
        let mut out = extra.to_vec();
        if let Some(tok) = self.token.as_deref() {
            out.push(tok.to_owned());
        }
        out
    }

    fn map_err(&self, err: kube::Error, context: &str, extra_secrets: &[String]) -> SwarmError {
        redact_swarm_error(SwarmError::Sandbox(format!("{context}: {err}")), &self.all_secrets(extra_secrets))
    }

    async fn timed<T>(
        &self,
        timeout_ms: u64,
        fut: impl std::future::Future<Output = std::result::Result<T, kube::Error>>,
    ) -> Result<std::result::Result<T, kube::Error>> {
        tokio::time::timeout(Duration::from_millis(timeout_ms), fut).await.map_err(|_| SwarmError::Timeout(timeout_ms))
    }

    fn dynamic_api(&self, api_version: &str, kind: &str, plural: &str) -> Api<DynamicObject> {
        let (group, version) = api_version.split_once('/').unwrap_or(("", api_version));
        let gvk = GroupVersionKind::gvk(group, version, kind);
        let ar = ApiResource::from_gvk_with_plural(&gvk, plural);
        Api::namespaced_with(self.client.clone(), &self.namespace, &ar)
    }

    pub(super) async fn create_network_policy(&self, np: &NetworkPolicy, secrets: &[String]) -> Result<()> {
        let api: Api<NetworkPolicy> = Api::namespaced(self.client.clone(), &self.namespace);
        match self.timed(self.timeout_ms, api.create(&PostParams::default(), np)).await? {
            Ok(_) => Ok(()),
            Err(e) if is_api_status(&e, 409) => {
                let name = np.metadata.name.as_deref().unwrap_or_default();
                let existing = self
                    .timed(self.timeout_ms, api.get(name))
                    .await?
                    .map_err(|ge| self.map_err(ge, "k8s API GET existing NetworkPolicy failed", secrets))?;
                if existing.spec == np.spec {
                    Ok(())
                } else {
                    Err(SwarmError::Sandbox(format!(
                        "existing NetworkPolicy `{name}` does not match expected egress policy"
                    )))
                }
            }
            Err(e) => Err(self.map_err(e, "k8s API create NetworkPolicy failed", secrets)),
        }
    }

    pub(super) async fn create_pod(&self, pod: &Pod, secrets: &[String]) -> Result<()> {
        let api: Api<Pod> = Api::namespaced(self.client.clone(), &self.namespace);
        self.timed(self.timeout_ms, api.create(&PostParams::default(), pod))
            .await?
            .map(|_| ())
            .map_err(|e| self.map_err(e, "k8s API create Pod failed", secrets))
    }

    pub(super) async fn create_dynamic(
        &self,
        api_version: &str,
        kind: &str,
        plural: &str,
        doc: &Value,
        secrets: &[String],
    ) -> Result<()> {
        let obj: DynamicObject = serde_json::from_value(doc.clone())?;
        let api = self.dynamic_api(api_version, kind, plural);
        self.timed(self.timeout_ms, api.create(&PostParams::default(), &obj))
            .await?
            .map(|_| ())
            .map_err(|e| self.map_err(e, &format!("k8s API create {kind} failed"), secrets))
    }

    pub(super) async fn delete_resources(&self, cfg: &K8sConfig, id: &str, kind: LiveKind) -> Result<()> {
        let dp = DeleteParams::default();
        match kind {
            LiveKind::Pod => {
                let pods: Api<Pod> = Api::namespaced(self.client.clone(), &self.namespace);
                let pod_res = self.delete_ignore_404(pods.delete(id, &dp), &format!("pod/{id}")).await;
                let nps: Api<NetworkPolicy> = Api::namespaced(self.client.clone(), &self.namespace);
                let np_res = self
                    .delete_ignore_404(nps.delete(&format!("{id}-egress"), &dp), &format!("networkpolicy/{id}-egress"))
                    .await;
                pod_res.and(np_res)
            }
            LiveKind::Sandbox => {
                let sbx = self.dynamic_api(&cfg.sandbox_api_version, "Sandbox", "sandboxes");
                let sbx_res = self.delete_ignore_404(sbx.delete(id, &dp), &format!("sandbox/{id}")).await;
                let nps: Api<NetworkPolicy> = Api::namespaced(self.client.clone(), &self.namespace);
                let np_res = self
                    .delete_ignore_404(nps.delete(&format!("{id}-egress"), &dp), &format!("networkpolicy/{id}-egress"))
                    .await;
                sbx_res.and(np_res)
            }
            LiveKind::Claim => {
                let claims = self.dynamic_api(&cfg.extensions_api_version, "SandboxClaim", "sandboxclaims");
                self.delete_ignore_404(claims.delete(id, &dp), &format!("sandboxclaim/{id}")).await
            }
        }
    }

    async fn delete_ignore_404<T>(
        &self,
        fut: impl std::future::Future<Output = std::result::Result<T, kube::Error>>,
        label: &str,
    ) -> Result<()> {
        match self.timed(self.timeout_ms, fut).await? {
            Ok(_) => Ok(()),
            Err(e) if is_api_status(&e, 404) => Ok(()),
            Err(e) => Err(self.map_err(e, &format!("k8s API DELETE {label} failed"), &[])),
        }
    }

    pub(super) async fn wait_pod_ready(&self, name: &str, ready_timeout_s: u64) -> Result<()> {
        let secs = ready_timeout_s.max(1);
        let deadline = tokio::time::Instant::now().checked_add(Duration::from_secs(secs));
        let api: Api<Pod> = Api::namespaced(self.client.clone(), &self.namespace);
        let mut backoff_ms = 25u64;
        loop {
            let pod = self
                .timed(self.timeout_ms, api.get(name))
                .await?
                .map_err(|e| self.map_err(e, &format!("k8s API GET pod/{name} failed"), &[]))?;
            match typed_pod_is_ready(&pod) {
                Ok(true) => return Ok(()),
                Ok(false) => {}
                Err(reason) => return Err(SwarmError::Sandbox(format!("pod/{name} failed readiness: {reason}"))),
            }
            if deadline.is_some_and(|d| tokio::time::Instant::now() >= d) {
                return Err(SwarmError::Timeout(secs.saturating_mul(1000)));
            }
            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
            backoff_ms = (backoff_ms.saturating_mul(2)).min(500);
        }
    }

    pub(super) async fn wait_dynamic_ready(
        &self,
        api_version: &str,
        kind: &str,
        plural: &str,
        name: &str,
        ready_timeout_s: u64,
    ) -> Result<()> {
        let secs = ready_timeout_s.max(1);
        let deadline = tokio::time::Instant::now().checked_add(Duration::from_secs(secs));
        let api = self.dynamic_api(api_version, kind, plural);
        let mut backoff_ms = 25u64;
        loop {
            let obj = self
                .timed(self.timeout_ms, api.get(name))
                .await?
                .map_err(|e| self.map_err(e, &format!("k8s API GET {plural}/{name} failed"), &[]))?;
            match pod_is_ready(&obj.data) {
                Ok(true) => return Ok(()),
                Ok(false) => {}
                Err(reason) => return Err(SwarmError::Sandbox(format!("{plural}/{name} failed readiness: {reason}"))),
            }
            if deadline.is_some_and(|d| tokio::time::Instant::now() >= d) {
                return Err(SwarmError::Timeout(secs.saturating_mul(1000)));
            }
            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
            backoff_ms = (backoff_ms.saturating_mul(2)).min(500);
        }
    }

    pub(super) async fn wait_claim_bound(
        &self,
        api_version: &str,
        name: &str,
        ready_timeout_s: u64,
        secrets: &[String],
    ) -> Result<String> {
        let secs = ready_timeout_s.max(1);
        let deadline = tokio::time::Instant::now().checked_add(Duration::from_secs(secs));
        let api = self.dynamic_api(api_version, "SandboxClaim", "sandboxclaims");
        let mut backoff_ms = 50u64;
        loop {
            let obj = self
                .timed(self.timeout_ms, api.get(name))
                .await?
                .map_err(|e| self.map_err(e, "k8s API claim lookup failed", secrets))?;
            if let Some(bound) = claim_sandbox_name(&obj.data) {
                return Ok(bound);
            }
            if deadline.is_some_and(|d| tokio::time::Instant::now() >= d) {
                return Err(SwarmError::Timeout(secs.saturating_mul(1000)));
            }
            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
            backoff_ms = (backoff_ms.saturating_mul(2)).min(1_000);
        }
    }

    pub(super) async fn exec_pod(
        &self,
        pod: &str,
        body: &Value,
        timeout_ms: u64,
        secrets: &[String],
    ) -> Result<ExecOutput> {
        if !is_dns_label(pod) {
            return Err(SwarmError::InvalidRequest(format!("invalid k8s pod name `{pod}`")));
        }
        let path = join_encoded_path("/api/v1/namespaces", &[&self.namespace, "pods", pod, "exec"])?;
        let payload = serde_json::to_vec(body)?;
        let req = Request::post(path)
            .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
            .body(payload)
            .map_err(|e| SwarmError::InvalidRequest(format!("failed to build k8s exec request: {e}")))?;
        self.timed(timeout_ms, self.client.request::<ExecOutput>(req))
            .await?
            .map_err(|e| self.map_err(e, "k8s API pod exec failed", secrets))
    }

    pub(super) async fn list_owned(&self, cfg: &K8sConfig, selector: &str) -> Result<Vec<OwnedMeta>> {
        let lp = ListParams::default().labels(selector);
        match &cfg.mode {
            K8sSandboxMode::Pod => {
                let api: Api<Pod> = Api::namespaced(self.client.clone(), &self.namespace);
                let list = self
                    .timed(self.timeout_ms, api.list(&lp))
                    .await?
                    .map_err(|e| self.map_err(e, "k8s API list failed", &[]))?;
                Ok(list
                    .items
                    .into_iter()
                    .filter_map(|p| owned_meta_from("pod", p.metadata.name?, p.metadata.labels.as_ref()))
                    .collect())
            }
            K8sSandboxMode::Direct => {
                let api = self.dynamic_api(&cfg.sandbox_api_version, "Sandbox", "sandboxes");
                let list = self
                    .timed(self.timeout_ms, api.list(&lp))
                    .await?
                    .map_err(|e| self.map_err(e, "k8s API list failed", &[]))?;
                Ok(list
                    .items
                    .into_iter()
                    .filter_map(|o| {
                        let kind = o
                            .types
                            .as_ref()
                            .filter(|t| !t.kind.is_empty())
                            .map_or_else(|| "sandbox".to_owned(), |t| t.kind.to_ascii_lowercase());
                        owned_meta_from(&kind, o.metadata.name?, o.metadata.labels.as_ref())
                    })
                    .collect())
            }
            K8sSandboxMode::Claim { .. } => {
                let api = self.dynamic_api(&cfg.extensions_api_version, "SandboxClaim", "sandboxclaims");
                let list = self
                    .timed(self.timeout_ms, api.list(&lp))
                    .await?
                    .map_err(|e| self.map_err(e, "k8s API list failed", &[]))?;
                Ok(list
                    .items
                    .into_iter()
                    .filter_map(|o| {
                        let kind = o
                            .types
                            .as_ref()
                            .filter(|t| !t.kind.is_empty())
                            .map_or_else(|| "sandboxclaim".to_owned(), |t| t.kind.to_ascii_lowercase());
                        owned_meta_from(&kind, o.metadata.name?, o.metadata.labels.as_ref())
                    })
                    .collect())
            }
        }
    }
}

fn owned_meta_from(kind: &str, name: String, labels: Option<&BTreeMap<String, String>>) -> Option<OwnedMeta> {
    let label = |k: &str| labels.and_then(|m| m.get(k)).cloned().unwrap_or_default();
    Some(OwnedMeta {
        obj: K8sOwnedObject {
            kind: kind.to_owned(),
            name,
            owner_pid: label(K8S_LABEL_OWNER_PID).parse().ok(),
            owner_host: label(K8S_LABEL_OWNER_HOST),
        },
        created_at_ms: label(K8S_LABEL_CREATED_AT_MS).parse().ok(),
        ttl_s: label(K8S_LABEL_TTL_S).parse().ok(),
    })
}

fn typed_pod_is_ready(pod: &Pod) -> std::result::Result<bool, String> {
    let Some(status) = pod.status.as_ref() else {
        return Ok(false);
    };
    let phase = status.phase.as_deref().unwrap_or("");
    if phase == "Failed" || phase == "Succeeded" {
        let reason = status.message.as_deref().or(status.reason.as_deref()).unwrap_or(if phase == "Succeeded" {
            "pod exited prematurely"
        } else {
            "pod failed"
        });
        return Err(reason.to_owned());
    }
    if let Some(conds) = status.conditions.as_deref().filter(|c| !c.is_empty()) {
        return Ok(conds.iter().any(|c| c.type_ == "Ready" && c.status == "True"));
    }
    Ok(phase == "Running")
}

fn is_api_status(err: &kube::Error, code: u16) -> bool {
    matches!(
        err,
        kube::Error::Api(s)
            if s.code == code
                || (code == 404 && s.reason.eq_ignore_ascii_case("NotFound"))
                || (code == 409 && s.reason.eq_ignore_ascii_case("AlreadyExists"))
    )
}
