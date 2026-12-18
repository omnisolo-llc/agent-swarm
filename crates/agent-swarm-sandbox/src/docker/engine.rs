//! Docker Engine API adapter backed by [`bollard`].

use super::config::{
    DockerConfig, DockerEngineExec, DockerTransport, LABEL_CREATED_AT_MS, LABEL_OWNER_HOST, LABEL_OWNER_PID,
    LABEL_SANDBOX, LABEL_TENANT, LABEL_TTL_MS, LabeledContainer, SOURCE_MOUNT, default_docker_api_version,
};
use crate::env_guard::redact_swarm_error;
use crate::http_client::{HttpEndpoint, MAX_RESPONSE_BYTES};
use crate::provider::ExecOutput;
use agent_swarm_core::{
    ReadOnlyMount, Result, SandboxSpec, SwarmError, WorkspaceIsolation, collect_env_secrets, now_ms,
};
use bollard::container::LogOutput;
use bollard::errors::Error as BollardError;
use bollard::exec::{CreateExecOptions, StartExecOptions, StartExecResults};
use bollard::models::{ContainerCreateBody, HostConfig, Mount, MountType};
use bollard::query_parameters::{
    CreateContainerOptionsBuilder, ListContainersOptionsBuilder, RemoveContainerOptionsBuilder,
    RestartContainerOptionsBuilder, StartContainerOptions,
};
use bollard::{ClientVersion, Docker};
use futures::StreamExt;
use std::collections::HashMap;
use std::time::Duration;

/// Connected `bollard` Docker Engine client paired with its default RPC timeout.
#[derive(Clone, Debug)]
pub(super) struct DockerEngineClient {
    docker: Docker,
    timeout_ms: u64,
}

impl DockerEngineClient {
    /// Connect using `cfg.transport` when `DockerTransport::EngineApi` is active.
    pub(super) fn connect(cfg: &DockerConfig) -> Result<Option<Self>> {
        let DockerTransport::EngineApi { endpoint, api_version } = &cfg.transport else {
            return Ok(None);
        };
        let raw = endpoint
            .clone()
            .or_else(|| cfg.cli_env.get("DOCKER_HOST").cloned())
            .or_else(|| std::env::var("DOCKER_HOST").ok().filter(|v| !v.is_empty()))
            .unwrap_or_else(|| "unix:///var/run/docker.sock".to_owned());
        Ok(Some(Self::connect_raw(&raw, api_version, cfg.cli_timeout_ms)?))
    }

    /// Connect directly to an explicit `http://`, `tcp://`, or `unix://` Docker Engine endpoint.
    pub(super) fn connect_raw(raw: &str, api_version: &str, timeout_ms: u64) -> Result<Self> {
        let ep = HttpEndpoint::parse(raw)?;
        let version = parse_api_version(api_version)?;
        let timeout_secs = timeout_ms.div_ceil(1000).max(1);
        let docker = match ep {
            HttpEndpoint::Unix { socket_path } => {
                let path_str = socket_path.to_string_lossy();
                Docker::connect_with_unix(&path_str, timeout_secs, &version).map_err(|e| {
                    SwarmError::Sandbox(format!("failed to connect to unix socket `{}`: {e}", socket_path.display()))
                })?
            }
            HttpEndpoint::Tcp { authority, base_path } => {
                if !base_path.is_empty() {
                    return Err(SwarmError::Unsupported(format!(
                        "docker engine HTTP endpoint `{raw}` does not support a URL base path `{base_path}`"
                    )));
                }
                let http_url = format!("http://{authority}");
                Docker::connect_with_http(&http_url, timeout_secs, &version)
                    .map_err(|e| SwarmError::Sandbox(format!("failed to connect to `{authority}`: {e}")))?
            }
        };
        Ok(Self { docker, timeout_ms })
    }

    async fn run_timed<T>(
        &self,
        timeout_ms: u64,
        secrets: &[String],
        fut: impl std::future::Future<Output = std::result::Result<T, BollardError>>,
        context: &str,
    ) -> Result<T> {
        let res = tokio::time::timeout(Duration::from_millis(timeout_ms), fut)
            .await
            .map_err(|_| SwarmError::Timeout(timeout_ms))?;
        res.map_err(|e| redact_swarm_error(SwarmError::Sandbox(format!("{context}: {e}")), secrets))
    }

    pub(super) async fn create_and_start(
        &self,
        id: &str,
        body: ContainerCreateBody,
        secrets: &[String],
    ) -> Result<String> {
        let opts = CreateContainerOptionsBuilder::default().name(id).build();
        let created = self
            .run_timed(
                self.timeout_ms,
                secrets,
                self.docker.create_container(Some(opts), body),
                "docker API container create failed",
            )
            .await?;
        let cid = if created.id.is_empty() { id.to_owned() } else { created.id };
        if let Err(e) = self
            .run_timed(
                self.timeout_ms,
                secrets,
                self.docker.start_container(&cid, None::<StartContainerOptions>),
                "docker API container start failed",
            )
            .await
        {
            let _ = self.remove(&cid).await;
            return Err(e);
        }
        Ok(cid)
    }

    pub(super) async fn remove(&self, id: &str) -> Result<()> {
        let opts = RemoveContainerOptionsBuilder::default().force(true).v(true).build();
        let res =
            tokio::time::timeout(Duration::from_millis(self.timeout_ms), self.docker.remove_container(id, Some(opts)))
                .await
                .map_err(|_| SwarmError::Timeout(self.timeout_ms))?;
        match res {
            Ok(()) | Err(BollardError::DockerResponseServerError { status_code: 404, .. }) => Ok(()),
            Err(e) => Err(redact_swarm_error(
                SwarmError::Sandbox(format!("docker API DELETE container `{id}` failed: {e}")),
                &[],
            )),
        }
    }

    pub(super) async fn restart(&self, id: &str) -> Result<()> {
        let opts = RestartContainerOptionsBuilder::default().t(1).build();
        self.run_timed(self.timeout_ms, &[], self.docker.restart_container(id, Some(opts)), "docker API restart failed")
            .await
    }

    pub(super) async fn pause(&self, id: &str) -> Result<()> {
        self.run_timed(self.timeout_ms, &[], self.docker.pause_container(id), "docker API pause failed").await
    }

    pub(super) async fn unpause(&self, id: &str) -> Result<()> {
        self.run_timed(self.timeout_ms, &[], self.docker.unpause_container(id), "docker API unpause failed").await
    }

    pub(super) async fn exec(&self, req: DockerEngineExec<'_>) -> Result<ExecOutput> {
        let DockerEngineExec { container_id, cmd, env, cwd, timeout } = req;
        let secrets = collect_env_secrets(env);
        let timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(self.timeout_ms).max(100);
        let mut docker = self.docker.clone();
        docker.set_timeout(Duration::from_secs(timeout_ms.div_ceil(1000).max(1)));
        let env_list: Vec<String> = env.iter().map(|(k, v)| format!("{k}={v}")).collect();
        let create_opts = CreateExecOptions {
            attach_stdin: Some(false),
            attach_stdout: Some(true),
            attach_stderr: Some(true),
            tty: Some(false),
            working_dir: Some(cwd.to_owned()),
            env: Some(env_list),
            cmd: Some(cmd),
            ..Default::default()
        };
        let created = self
            .run_timed(
                timeout_ms,
                &secrets,
                docker.create_exec(container_id, create_opts),
                "docker API exec create failed",
            )
            .await?;
        if created.id.is_empty() {
            return Err(SwarmError::Sandbox("docker API exec create missing Id".into()));
        }
        let exec_id = created.id;
        let start_opts = StartExecOptions { detach: false, tty: false, ..Default::default() };
        let started = self
            .run_timed(
                timeout_ms,
                &secrets,
                docker.start_exec(&exec_id, Some(start_opts)),
                "docker API exec start failed",
            )
            .await?;

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut truncated = false;
        if let StartExecResults::Attached { mut output, .. } = started {
            let drain = async {
                let mut total = 0usize;
                while let Some(chunk) = output.next().await {
                    let msg = chunk.map_err(|e| {
                        redact_swarm_error(SwarmError::Sandbox(format!("docker API exec stream failed: {e}")), &secrets)
                    })?;
                    let (target, bytes) = match msg {
                        LogOutput::StdErr { message } => (&mut stderr, message),
                        LogOutput::StdOut { message }
                        | LogOutput::StdIn { message }
                        | LogOutput::Console { message } => (&mut stdout, message),
                    };
                    let remaining = MAX_RESPONSE_BYTES.saturating_sub(total);
                    if remaining == 0 {
                        truncated = true;
                        continue;
                    }
                    let take = bytes.len().min(remaining);
                    target.extend_from_slice(&bytes[..take]);
                    total += take;
                    if take < bytes.len() {
                        truncated = true;
                    }
                }
                Ok::<_, SwarmError>(())
            };
            tokio::time::timeout(Duration::from_millis(timeout_ms), drain)
                .await
                .map_err(|_| SwarmError::Timeout(timeout_ms))??;
        }
        if truncated {
            stderr.extend_from_slice(b"\n...[output truncated]");
        }

        let inspect = self
            .run_timed(timeout_ms, &secrets, docker.inspect_exec(&exec_id), "docker API exec inspect failed")
            .await?;
        let exit_code = inspect
            .exit_code
            .and_then(|c| i32::try_from(c).ok())
            .ok_or_else(|| SwarmError::Sandbox("docker API exec inspect missing numeric ExitCode".into()))?;
        Ok(ExecOutput {
            exit_code,
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
        })
    }

    pub(super) async fn list_labeled(&self) -> Result<Vec<LabeledContainer>> {
        let mut filters: HashMap<&str, Vec<&str>> = HashMap::new();
        filters.insert("label", vec![LABEL_SANDBOX]);
        let opts = ListContainersOptionsBuilder::default().all(true).filters(&filters).build();
        let rows = self
            .run_timed(
                self.timeout_ms,
                &[],
                self.docker.list_containers(Some(opts)),
                "docker API list containers failed",
            )
            .await?;
        let mut out = Vec::new();
        for item in rows {
            let Some(cid) = item.id.filter(|s| !s.is_empty()) else { continue };
            let labels = item.labels;
            let label = |k: &str| labels.as_ref().and_then(|m| m.get(k)).cloned().unwrap_or_default();
            let sandbox_id = label(LABEL_SANDBOX);
            if sandbox_id.is_empty() {
                continue;
            }
            out.push(LabeledContainer {
                container_id: cid,
                sandbox_id,
                owner_pid: label(LABEL_OWNER_PID).parse().ok(),
                owner_host: label(LABEL_OWNER_HOST),
                created_at_ms: label(LABEL_CREATED_AT_MS).parse().ok(),
                ttl_ms: label(LABEL_TTL_MS).parse().ok(),
            });
        }
        Ok(out)
    }
}

/// Policy-validated inputs passed into [`build_create_spec`].
pub(super) struct ValidatedCreate {
    pub(super) image: String,
    pub(super) network: String,
    pub(super) ro_mounts: Vec<ReadOnlyMount>,
}

/// Build a typed `bollard` container creation spec enforcing every sandbox guardrail.
pub(super) fn build_create_spec(
    cfg: &DockerConfig,
    host: &str,
    tmpfs_opts: impl Fn(&str, bool) -> String,
    spec: &SandboxSpec,
    id: &str,
    validated: ValidatedCreate,
) -> ContainerCreateBody {
    let ValidatedCreate { image, network, ro_mounts } = validated;
    let created = now_ms();
    let mut labels = HashMap::new();
    for (k, v) in &spec.labels {
        if !k.starts_with("agent-swarm.") {
            labels.insert(k.clone(), v.clone());
        }
    }
    labels.insert(LABEL_SANDBOX.into(), id.to_owned());
    labels.insert(LABEL_OWNER_PID.into(), std::process::id().to_string());
    labels.insert(LABEL_OWNER_HOST.into(), host.to_owned());
    labels.insert(LABEL_CREATED_AT_MS.into(), created.to_string());
    if let Some(ttl) = cfg.container_ttl_ms {
        labels.insert(LABEL_TTL_MS.into(), ttl.to_string());
    }
    if let Some(t) = &spec.tenant_id {
        labels.insert(LABEL_TENANT.into(), t.clone());
    }

    let mut security_opt = vec!["no-new-privileges:true".to_owned()];
    if let Some(p) = &cfg.seccomp_profile {
        security_opt.push(format!("seccomp={p}"));
    }

    let mut tmpfs = HashMap::new();
    tmpfs.insert(cfg.tmp.clone(), tmpfs_opts("1777", false));
    tmpfs.insert(cfg.home.clone(), tmpfs_opts("0700", true));
    let mut mounts = Vec::new();
    let ro_bind = |source: String, target: String| Mount {
        typ: Some(MountType::BIND),
        source: Some(source),
        target: Some(target),
        read_only: Some(true),
        ..Default::default()
    };
    match (spec.workspace_mode, &spec.source_workspace) {
        (WorkspaceIsolation::SharedReadOnly, Some(src)) => {
            mounts.push(ro_bind(src.to_string_lossy().into_owned(), cfg.workdir.clone()));
        }
        (WorkspaceIsolation::EphemeralWorktree, Some(src)) => {
            tmpfs.insert(cfg.workdir.clone(), tmpfs_opts("0700", true));
            mounts.push(ro_bind(src.to_string_lossy().into_owned(), SOURCE_MOUNT.into()));
        }
        _ => {
            tmpfs.insert(cfg.workdir.clone(), tmpfs_opts("0700", true));
        }
    }
    for m in ro_mounts {
        mounts.push(ro_bind(m.host_path.to_string_lossy().into_owned(), m.guest_path));
    }

    let mem_bytes = i64::try_from(spec.limits.memory_mb.max(16).saturating_mul(1024 * 1024)).unwrap_or(i64::MAX);
    let nano_cpus = i64::try_from(spec.limits.cpu_millis.max(10).saturating_mul(1_000_000)).unwrap_or(i64::MAX);
    let pids_limit = i64::try_from(spec.limits.pids.max(16)).unwrap_or(i64::MAX);

    let host_config = HostConfig {
        init: Some(true),
        cap_drop: Some(vec!["ALL".into()]),
        security_opt: Some(security_opt),
        readonly_rootfs: Some(true),
        privileged: Some(false),
        pids_limit: Some(pids_limit),
        memory: Some(mem_bytes),
        memory_swap: Some(mem_bytes),
        nano_cpus: Some(nano_cpus),
        network_mode: Some(network),
        tmpfs: Some(tmpfs),
        mounts: Some(mounts),
        runtime: cfg.runtime.clone(),
        ..Default::default()
    };

    // Only safe non-secret baseline vars go in container create Env;
    // ephemeral AI keys are injected per-exec and never persisted on the container spec.
    let env = super::config::container_create_env(cfg, spec);

    ContainerCreateBody {
        hostname: Some("sandbox".into()),
        user: Some(cfg.user.clone()),
        working_dir: Some(cfg.workdir.clone()),
        image: Some(image),
        cmd: Some(cfg.keepalive.clone()),
        env: Some(env),
        labels: Some(labels),
        host_config: Some(host_config),
        ..Default::default()
    }
}

/// Interactive attached `exec` against a Docker Engine API endpoint (HTTP or
/// Unix socket), bridging the current process's stdin/stdout/stderr so images
/// without the `docker` CLI can run `DockerTransport::EngineApi` natively.
pub async fn exec_docker_stdio(
    endpoint: &str,
    api_version: &str,
    container: &str,
    cwd: &str,
    env: Vec<String>,
    cmd: Vec<String>,
) -> Result<i32> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    if container.is_empty() || container.starts_with('-') || container.chars().any(char::is_control) {
        return Err(SwarmError::InvalidRequest(format!("invalid container id `{container}`")));
    }
    if cmd.is_empty() {
        return Err(SwarmError::InvalidRequest("docker-exec requires a command".into()));
    }
    let client = DockerEngineClient::connect_raw(endpoint, api_version, 60_000)?;
    let create_opts = CreateExecOptions {
        attach_stdin: Some(true),
        attach_stdout: Some(true),
        attach_stderr: Some(true),
        tty: Some(false),
        working_dir: (!cwd.is_empty()).then(|| cwd.to_owned()),
        env: (!env.is_empty()).then_some(env),
        cmd: Some(cmd),
        ..Default::default()
    };
    let created = client
        .docker
        .create_exec(container, create_opts)
        .await
        .map_err(|e| SwarmError::Sandbox(format!("docker API exec create failed: {e}")))?;
    if created.id.is_empty() {
        return Err(SwarmError::Sandbox("docker API exec create missing Id".into()));
    }
    let exec_id = created.id;
    let started = client
        .docker
        .start_exec(&exec_id, Some(StartExecOptions { detach: false, tty: false, ..Default::default() }))
        .await
        .map_err(|e| SwarmError::Sandbox(format!("docker API exec start failed: {e}")))?;
    if let StartExecResults::Attached { mut output, mut input } = started {
        let stdin_task = tokio::spawn(async move {
            let mut stdin = tokio::io::stdin();
            let mut buf = [0u8; 8192];
            while let Ok(n) = stdin.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                if input.write_all(&buf[..n]).await.is_err() {
                    break;
                }
                let _ = input.flush().await;
            }
            let _ = input.shutdown().await;
        });
        let mut stdout = tokio::io::stdout();
        let mut stderr = tokio::io::stderr();
        while let Some(chunk) = output.next().await {
            let msg = chunk.map_err(|e| SwarmError::Sandbox(format!("docker API exec stream failed: {e}")))?;
            match msg {
                LogOutput::StdErr { message } => {
                    let _ = stderr.write_all(&message).await;
                    let _ = stderr.flush().await;
                }
                LogOutput::StdOut { message } | LogOutput::StdIn { message } | LogOutput::Console { message } => {
                    let _ = stdout.write_all(&message).await;
                    let _ = stdout.flush().await;
                }
            }
        }
        stdin_task.abort();
    }
    let inspect = client
        .docker
        .inspect_exec(&exec_id)
        .await
        .map_err(|e| SwarmError::Sandbox(format!("docker API exec inspect failed: {e}")))?;
    Ok(inspect.exit_code.and_then(|c| i32::try_from(c).ok()).unwrap_or(1))
}

pub(super) fn parse_api_version(raw: &str) -> Result<ClientVersion> {
    let trimmed = raw.trim().trim_matches('/');
    let effective = if trimmed.is_empty() { default_docker_api_version() } else { trimmed.to_owned() };
    let without_v = effective.strip_prefix('v').unwrap_or(&effective);
    let (maj_s, min_s) = without_v
        .split_once('.')
        .ok_or_else(|| SwarmError::InvalidRequest(format!("invalid docker api_version `{raw}`")))?;
    let major_version = maj_s
        .parse::<usize>()
        .map_err(|_| SwarmError::InvalidRequest(format!("invalid docker api_version `{raw}`")))?;
    let minor_version = min_s
        .parse::<usize>()
        .map_err(|_| SwarmError::InvalidRequest(format!("invalid docker api_version `{raw}`")))?;
    Ok(ClientVersion { major_version, minor_version })
}
