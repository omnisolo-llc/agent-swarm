//! Hardened OCI container provider driven either through the local container
//! CLI (`docker` / `podman`) or directly via the Docker Engine HTTP / Unix
//! socket API using [`bollard`] (compatible with restricted socket proxies
//! such as `DOCKER_HOST=http://docker-socket-proxy:2375`).
//!
//! Every sandbox container runs read-only with all capabilities dropped,
//! `no-new-privileges`, tmpfs `HOME`/`TMPDIR`, pids/memory/CPU ceilings, an
//! unprivileged `65534:65534` user, optional gVisor (`runsc`) runtime,
//! image allowlist enforcement, strict env scrubbing, TTL / orphan reaping,
//! max-concurrency cap, and no network unless an isolated proxy network
//! (e.g. `agent-llm-net`) is configured.

mod config;
mod engine;
#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use config::baseline_env;
pub use config::{
    DockerConfig, DockerResetMode, DockerTransport, LABEL_CREATED_AT_MS, LABEL_OWNER_HOST, LABEL_OWNER_PID,
    LABEL_SANDBOX, LABEL_TENANT, LABEL_TTL_MS, LabeledContainer, SOURCE_MOUNT, parse_ps_line,
};
pub(crate) use config::{
    WIPE_SCRIPT, baseline_env_with_policy, check_min_tier, container_create_env, host_name, merged_env_with_policy,
    pid_alive, validate_id,
};
pub use engine::exec_docker_stdio;

use config::{DockerEngineExec, Live, validate_positional};
use engine::{DockerEngineClient, ValidatedCreate, build_create_spec};

use crate::env_guard::{
    is_under_allowed_roots, redact_swarm_error, session_cleanup_roots_opts, session_scoped_handle_opts,
    validate_image_allowlist, validate_pinned_network, validate_read_only_mount,
};
use crate::provider::{ExecOutput, SandboxProvider, run_captured};
use agent_swarm_core::{
    NetworkMode, POSIX_ENV_EXEC, ProcessSpec, ReadOnlyMount, Result, SandboxHandle, SandboxSpec, SandboxTier,
    SwarmError, WorkspaceIsolation, collect_env_secrets, is_safe_argv_env, now_ms,
};
use async_trait::async_trait;
use parking_lot::Mutex;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

/// OCI container provider.
#[derive(Debug)]
pub struct DockerProvider {
    cfg: DockerConfig,
    host: String,
    live: Mutex<BTreeMap<String, Live>>,
    engine_client: OnceLock<std::result::Result<Option<DockerEngineClient>, String>>,
}

impl DockerProvider {
    /// Create a provider.
    pub fn new(cfg: DockerConfig) -> Self {
        Self { cfg, host: host_name(), live: Mutex::new(BTreeMap::new()), engine_client: OnceLock::new() }
    }

    fn engine_client(&self) -> Result<Option<DockerEngineClient>> {
        match self.engine_client.get_or_init(|| DockerEngineClient::connect(&self.cfg).map_err(|e| e.to_string())) {
            Ok(client) => Ok(client.clone()),
            Err(msg) => Err(SwarmError::Sandbox(msg.clone())),
        }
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
        if let Some(rt) = &self.cfg.runtime {
            validate_positional("runtime", rt)?;
        }
        if let Some(seccomp) = &self.cfg.seccomp_profile {
            let trimmed = seccomp.trim();
            if trimmed.is_empty()
                || trimmed.starts_with('-')
                || trimmed.contains(['\0', '\n', '\r', ','])
                || trimmed.chars().any(char::is_control)
                || ((self.cfg.deny_host_network || spec.multi_tenant) && trimmed.eq_ignore_ascii_case("unconfined"))
            {
                return Err(SwarmError::InvalidRequest(format!("invalid or forbidden seccomp profile `{seccomp}`")));
            }
        }
        if self.cfg.deny_host_network || spec.multi_tenant {
            let user = self.cfg.user.trim();
            if user.is_empty() || user.chars().any(|c| c.is_control() || c.is_ascii_whitespace()) {
                return Err(SwarmError::InvalidRequest("container user must be an explicit non-root uid:gid".into()));
            }
            let parts: Vec<&str> = user.split(':').collect();
            if parts.is_empty() || parts.len() > 2 {
                return Err(SwarmError::InvalidRequest("container user must be `uid` or `uid:gid`".into()));
            }
            let parse_nonzero_id = |part: &str| -> Result<u32> {
                let p = part.trim();
                if p.is_empty() || p.eq_ignore_ascii_case("root") {
                    return Err(SwarmError::InvalidRequest(
                        "root container user/group is forbidden in hardened mode".into(),
                    ));
                }
                if !p.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(SwarmError::InvalidRequest(format!(
                        "container user/group `{p}` must be a numeric non-zero uid/gid in hardened mode"
                    )));
                }
                let val = p
                    .parse::<u32>()
                    .map_err(|_| SwarmError::InvalidRequest(format!("invalid container uid/gid `{p}`")))?;
                if val == 0 {
                    return Err(SwarmError::InvalidRequest(
                        "root container user/group is forbidden in hardened mode".into(),
                    ));
                }
                Ok(val)
            };
            let _ = parse_nonzero_id(parts[0])?;
            if let Some(gid_part) = parts.get(1) {
                let _ = parse_nonzero_id(gid_part)?;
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

    /// Validated variant of [`Self::build_run_args`] enforcing `validate_create_policy`.
    pub fn try_build_run_args(&self, spec: &SandboxSpec, id: &str) -> Result<Vec<String>> {
        validate_id(id)?;
        let _ = self.validate_create_policy(spec)?;
        Ok(self.build_run_args(spec, id))
    }

    /// Pure: the full `run` argument vector (excluding the CLI binary) for `spec`.
    /// Callers executing the vector MUST invoke [`Self::try_build_run_args`] or
    /// `validate_create_policy` first (handled automatically by `create()`).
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
        for kv in container_create_env(c, spec) {
            a.extend(["--env".into(), kv]);
        }
        a.push(image);
        a.extend(c.keepalive.iter().cloned());
        a
    }

    fn build_engine_create_spec(&self, spec: &SandboxSpec, id: &str) -> Result<bollard::models::ContainerCreateBody> {
        let (image, network, ro_mounts) = self.validate_create_policy(spec)?;
        Ok(build_create_spec(
            &self.cfg,
            &self.host,
            |m, o| self.tmpfs_opts(m, o),
            spec,
            id,
            ValidatedCreate { image, network, ro_mounts },
        ))
    }

    /// Pure: hardened Docker Engine API `POST /{ver}/containers/create` JSON
    /// payload enforcing all security guardrails.
    pub fn build_engine_create_body(&self, spec: &SandboxSpec, id: &str) -> Result<Value> {
        Ok(serde_json::to_value(self.build_engine_create_spec(spec, id)?)?)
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

    fn exec_args(&self, id: &str, script: &str, args: &[&str]) -> Vec<String> {
        let mut a: Vec<String> =
            vec!["exec".into(), id.into(), "/bin/sh".into(), "-c".into(), script.into(), "sh".into()];
        a.extend(args.iter().map(|s| (*s).to_owned()));
        a
    }

    async fn populate_workspace(&self, id: &str) -> Result<()> {
        let script = "cp -a \"$1/.\" \"$2/\"";
        if let Some(client) = self.engine_client()? {
            let cmd = vec![
                "/bin/sh".into(),
                "-c".into(),
                script.into(),
                "sh".into(),
                SOURCE_MOUNT.into(),
                self.cfg.workdir.clone(),
            ];
            let empty_env = BTreeMap::new();
            let out = client
                .exec(DockerEngineExec {
                    container_id: id,
                    cmd,
                    env: &empty_env,
                    cwd: &self.cfg.workdir,
                    timeout: Duration::from_millis(self.cfg.cli_timeout_ms),
                })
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
    let has_parent = p.components().any(|c| matches!(c, Component::ParentDir));
    if !p.is_absolute()
        || p == Path::new("/")
        || has_parent
        || s.contains(',')
        || s.contains(':')
        || s.contains('=')
        || s.chars().any(char::is_control)
    {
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
            if let Some(client) = self.engine_client()? {
                let body = self.build_engine_create_spec(spec, &id)?;
                let secrets = collect_env_secrets(&spec.env);
                let cid = client.create_and_start(&id, body, &secrets).await?;
                if spec.workspace_mode == WorkspaceIsolation::EphemeralWorktree && has_source {
                    if let Err(e) = self.populate_workspace(&cid).await {
                        let _ = client.remove(&cid).await;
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

        Ok(SandboxHandle {
            id,
            tier: self.tier(),
            provider: "docker".into(),
            root: PathBuf::new(),
            home: PathBuf::from(&self.cfg.home),
            tmp: PathBuf::from(&self.cfg.tmp),
            workdir: PathBuf::from(&self.cfg.workdir),
            env,
            native_id: (!native.is_empty()).then_some(native),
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
        let mut stdin_env = BTreeMap::new();
        for (k, v) in &env {
            if is_safe_argv_env(k, v) {
                args.extend(["-e".into(), format!("{k}={v}")]);
            } else {
                // Never forward untrusted guest env vars onto the host CLI's
                // process environment; deliver them exclusively via stdin.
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
        out.guest_env_stdin = stdin_env;
        Ok(out)
    }

    async fn exec(&self, handle: &SandboxHandle, spec: ProcessSpec, timeout: Duration) -> Result<ExecOutput> {
        self.check_handle(handle)?;
        if let Some(client) = self.engine_client()? {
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
            return client.exec(DockerEngineExec { container_id: target, cmd, env: &env, cwd: &cwd, timeout }).await;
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
                if let Some(client) = self.engine_client()? {
                    client.restart(target).await?;
                } else {
                    self.run_cli(vec!["restart".into(), "-t".into(), "1".into(), handle.id.clone()]).await?;
                }
            }
            DockerResetMode::Exec => {
                let mut dirs =
                    vec![handle.home.to_string_lossy().into_owned(), handle.tmp.to_string_lossy().into_owned()];
                if !shared_ro {
                    dirs.push(handle.workdir.to_string_lossy().into_owned());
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
        if let Some(client) = self.engine_client()? {
            let target = handle.native_id.as_deref().unwrap_or(&handle.id);
            return client.pause(target).await;
        }
        self.run_cli(vec!["pause".into(), handle.id.clone()]).await.map(|_| ())
    }

    async fn resume(&self, handle: &SandboxHandle) -> Result<()> {
        self.check_handle(handle)?;
        if let Some(client) = self.engine_client()? {
            let target = handle.native_id.as_deref().unwrap_or(&handle.id);
            return client.unpause(target).await;
        }
        self.run_cli(vec!["unpause".into(), handle.id.clone()]).await.map(|_| ())
    }

    async fn destroy(&self, handle: &SandboxHandle) -> Result<()> {
        self.check_handle(handle)?;
        let res = if let Some(client) = self.engine_client()? {
            let target = handle.native_id.as_deref().unwrap_or(&handle.id);
            client.remove(target).await
        } else {
            self.run_cli(vec!["rm".into(), "-f".into(), "-v".into(), handle.id.clone()]).await.map(|_| ())
        };
        if res.is_ok() {
            self.live.lock().remove(&handle.id);
        }
        res
    }

    async fn reap_orphans(&self) -> Result<usize> {
        let client = self.engine_client()?;
        let rows = if let Some(c) = client.as_ref() {
            c.list_labeled().await?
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
                let removed = if let Some(c) = client.as_ref() {
                    c.remove(&row.container_id).await.is_ok()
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
