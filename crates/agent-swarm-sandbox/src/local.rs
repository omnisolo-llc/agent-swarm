//! Local process sandbox: scrubbed environment, isolated `0700` per-session
//! `HOME`/`TMPDIR`/`XDG_*`, optional bubblewrap wrapping, orphan reaping.

use crate::docker::{check_min_tier, pid_alive};
use crate::env_guard::{
    EnvPolicy, PROTECTED_KEYS, is_swarm_mcp_env_key, is_under_allowed_roots, session_cleanup_roots_opts,
    session_scoped_handle_opts,
};
use crate::process_utils::{copy_file_mode_0600_bounded, create_dir_mode_0700};
use crate::provider::SandboxProvider;
use agent_swarm_core::{
    NetworkMode, POSIX_ENV_EXEC, ProcessSpec, Result, SandboxHandle, SandboxSpec, SandboxTier, SwarmError,
    WorkspaceIsolation, is_safe_argv_env, now_ms,
};
use async_trait::async_trait;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

/// Marker file name (kept for public compatibility; stored under `base_dir/.meta/<id>.json`).
pub const SANDBOX_MARKER: &str = ".agent-swarm-sandbox.json";
const META_DIR: &str = ".meta";
const MAX_COPY_DEPTH: usize = 32;
const MAX_COPY_FILES: usize = 10_000;
const MAX_COPY_BYTES: u64 = 512 << 20;

/// Configuration of the local provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalProcessConfig {
    /// Directory under which per-sandbox roots are created.
    pub base_dir: PathBuf,
    /// `PATH` given to sandboxed processes.
    pub path: String,
    /// Wrap processes in bubblewrap (`OsSandbox` tier).
    pub use_bwrap: bool,
    /// Path of the bubblewrap binary.
    pub bwrap_path: String,
    /// Environment sanitization policy applied to sandbox and exec variables.
    #[serde(default)]
    pub env_policy: EnvPolicy,
    /// Refuse `source_workspace` outside `allowed_bind_roots`.
    #[serde(default)]
    pub deny_host_bind_mounts: bool,
    /// Allowed host directories when `deny_host_bind_mounts` is `true`.
    #[serde(default)]
    pub allowed_bind_roots: Vec<PathBuf>,
}

impl LocalProcessConfig {
    /// Config rooted at `base_dir`, without bubblewrap.
    pub fn new(base_dir: impl Into<PathBuf>) -> Self {
        Self {
            base_dir: base_dir.into(),
            path: "/usr/local/bin:/usr/bin:/bin".into(),
            use_bwrap: false,
            bwrap_path: "bwrap".into(),
            env_policy: EnvPolicy::default(),
            deny_host_bind_mounts: false,
            allowed_bind_roots: Vec::new(),
        }
    }

    /// Enable bubblewrap wrapping.
    #[must_use]
    pub fn with_bwrap(mut self, enabled: bool) -> Self {
        self.use_bwrap = enabled;
        self
    }

    /// Set the environment sanitization policy.
    #[must_use]
    pub fn with_env_policy(mut self, policy: EnvPolicy) -> Self {
        self.env_policy = policy;
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Marker {
    id: String,
    owner_pid: u32,
    created_at_ms: u64,
    workspace_mode: WorkspaceIsolation,
    source_workspace: Option<PathBuf>,
}

#[derive(Debug, Clone)]
struct LiveEntry {
    network: NetworkMode,
    workspace_mode: WorkspaceIsolation,
    source_workspace: Option<PathBuf>,
}

/// Local process provider.
#[derive(Debug)]
pub struct LocalProcessProvider {
    cfg: LocalProcessConfig,
    live: Mutex<HashMap<String, LiveEntry>>,
}

fn make_private_dir(path: &Path) -> Result<()> {
    create_dir_mode_0700(path)?;
    Ok(())
}

/// Verify no existing component between `anchor` and `target` (inclusive) is a symlink.
fn ensure_no_symlink_under(anchor: &Path, target: &Path) -> Result<()> {
    let rel =
        target.strip_prefix(anchor).map_err(|_| SwarmError::Sandbox("sandbox path escaped sandbox root".into()))?;
    let mut cur = anchor.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(SwarmError::Sandbox(format!("refusing to traverse symlink `{}`", cur.display())));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn wipe_dir_contents(anchor: &Path, path: &Path) -> Result<()> {
    ensure_no_symlink_under(anchor, path)?;
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return make_private_dir(path),
        Err(e) => return Err(e.into()),
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            return Err(SwarmError::Sandbox(format!("refusing to wipe non-directory/symlink `{}`", path.display())));
        }
        Ok(_) => {}
    }
    for entry in std::fs::read_dir(path)? {
        let entry = entry?;
        let p = entry.path();
        let ty = entry.file_type()?;
        if ty.is_symlink() || !ty.is_dir() {
            std::fs::remove_file(&p)?;
        } else {
            std::fs::remove_dir_all(&p)?;
        }
    }
    make_private_dir(path)
}

fn lexical_normalize_within_root(rel: &Path) -> Option<PathBuf> {
    use std::path::Component;
    let mut normalized = PathBuf::new();
    for comp in rel.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(part) => normalized.push(part),
            Component::ParentDir => {
                normalized.pop().then_some(())?;
            }
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(normalized)
}

struct CopyBudget {
    files: usize,
    bytes: u64,
}

fn copy_tree_checked(
    root_canon: &Path,
    src: &Path,
    dst: &Path,
    rel_dir: &Path,
    depth: usize,
    budget: &mut CopyBudget,
) -> Result<()> {
    if depth > MAX_COPY_DEPTH {
        return Err(SwarmError::Sandbox("ephemeral worktree exceeds maximum directory depth".into()));
    }
    make_private_dir(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let name = entry.file_name();
        let entry_path = entry.path();
        let to = dst.join(&name);
        if ty.is_dir() {
            copy_tree_checked(root_canon, &entry_path, &to, &rel_dir.join(&name), depth + 1, budget)?;
        } else if ty.is_file() {
            budget.files = budget.files.saturating_add(1);
            if budget.files > MAX_COPY_FILES {
                return Err(SwarmError::Sandbox("ephemeral worktree exceeds maximum file count".into()));
            }
            let remaining = MAX_COPY_BYTES.saturating_sub(budget.bytes);
            let copied = copy_file_mode_0600_bounded(&entry_path, &to, remaining)?;
            budget.bytes = budget.bytes.saturating_add(copied);
        } else if ty.is_symlink() {
            let target = std::fs::read_link(&entry_path)?;
            if target.is_absolute() {
                return Err(SwarmError::Sandbox(format!(
                    "absolute symlink `{}` is forbidden inside ephemeral worktree",
                    entry_path.display()
                )));
            }
            let joined_rel = rel_dir.join(&target);
            if lexical_normalize_within_root(&joined_rel).is_none() {
                return Err(SwarmError::Sandbox(format!("symlink `{}` escapes workspace root", entry_path.display())));
            }
            if let Ok(resolved) = std::fs::canonicalize(&entry_path) {
                if !resolved.starts_with(root_canon) {
                    return Err(SwarmError::Sandbox(format!(
                        "symlink `{}` resolves outside workspace root",
                        entry_path.display()
                    )));
                }
            }
            std::os::unix::fs::symlink(target, &to)?;
        }
    }
    Ok(())
}

fn copy_tree(root: &Path, src: &Path, dst: &Path) -> Result<()> {
    let root_canon = std::fs::canonicalize(src)?;
    let _ = root;
    let mut budget = CopyBudget { files: 0, bytes: 0 };
    copy_tree_checked(&root_canon, &root_canon, dst, Path::new(""), 0, &mut budget)
}

fn validate_id(id: &str) -> Result<()> {
    let ok = !id.is_empty() && id.len() <= 128 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if ok { Ok(()) } else { Err(SwarmError::InvalidRequest(format!("invalid sandbox id `{id}`"))) }
}

async fn run_blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| SwarmError::Sandbox(format!("sandbox filesystem worker failed: {e}")))?
}

impl LocalProcessProvider {
    /// Create a provider; the base and metadata directories are created with mode `0700`.
    pub fn new(cfg: LocalProcessConfig) -> Result<Self> {
        make_private_dir(&cfg.base_dir)?;
        make_private_dir(&cfg.base_dir.join(META_DIR))?;
        Ok(Self { cfg, live: Mutex::new(HashMap::new()) })
    }

    /// Provider configuration.
    pub fn config(&self) -> &LocalProcessConfig {
        &self.cfg
    }

    /// Number of sandboxes created by this provider and not yet destroyed.
    pub fn live_count(&self) -> usize {
        self.live.lock().len()
    }

    fn meta_path(base_dir: &Path, id: &str) -> PathBuf {
        base_dir.join(META_DIR).join(format!("{id}.json"))
    }

    fn layout(root: &Path) -> [PathBuf; 7] {
        [
            root.join("home"),
            root.join("tmp"),
            root.join("work"),
            root.join("xdg/config"),
            root.join("xdg/cache"),
            root.join("xdg/data"),
            root.join("xdg/state"),
        ]
    }

    fn check_handle(&self, handle: &SandboxHandle) -> Result<PathBuf> {
        if handle.provider != "local" {
            return Err(SwarmError::Sandbox(format!("handle `{}` does not belong to the local provider", handle.id)));
        }
        validate_id(&handle.id)?;
        let expected_root = self.cfg.base_dir.join(&handle.id);
        if expected_root != handle.root {
            return Err(SwarmError::Sandbox("handle root does not belong to this provider".into()));
        }
        Ok(expected_root)
    }

    fn write_marker(base_dir: &Path, marker: &Marker) -> Result<()> {
        let meta_dir = base_dir.join(META_DIR);
        make_private_dir(&meta_dir)?;
        let path = Self::meta_path(base_dir, &marker.id);
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&path)?;
            f.write_all(&serde_json::to_vec(marker)?)?;
        }
        #[cfg(not(unix))]
        std::fs::write(&path, serde_json::to_vec(marker)?)?;
        Ok(())
    }

    fn read_marker_file(path: &Path) -> Option<Marker> {
        let meta = std::fs::symlink_metadata(path).ok()?;
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 64 * 1024 {
            return None;
        }
        let raw = std::fs::read(path).ok()?;
        serde_json::from_slice(&raw).ok()
    }

    fn provision_workspace(root: &Path, mode: WorkspaceIsolation, source: Option<&Path>) -> Result<PathBuf> {
        let work = root.join("work");
        match (mode, source) {
            (WorkspaceIsolation::SharedReadOnly, Some(src)) => Ok(src.to_path_buf()),
            (WorkspaceIsolation::EphemeralWorktree, Some(src)) => {
                wipe_dir_contents(root, &work)?;
                copy_tree(root, src, &work)?;
                Ok(work)
            }
            _ => {
                wipe_dir_contents(root, &work)?;
                Ok(work)
            }
        }
    }

    fn bwrap_wrap(
        &self,
        handle: &SandboxHandle,
        spec: ProcessSpec,
        cwd: PathBuf,
        network: &NetworkMode,
        shared_ro: bool,
    ) -> Result<ProcessSpec> {
        let mut args: Vec<String> = vec![
            "--ro-bind".into(),
            "/".into(),
            "/".into(),
            "--dev".into(),
            "/dev".into(),
            "--proc".into(),
            "/proc".into(),
            "--tmpfs".into(),
            "/tmp".into(),
            "--tmpfs".into(),
            "/home".into(),
            "--tmpfs".into(),
            "/root".into(),
            "--tmpfs".into(),
            "/run".into(),
            "--tmpfs".into(),
            "/var/tmp".into(),
        ];
        // Mask `base_dir` (and `.meta` + sibling sandboxes) when outside the standard tmpfs masks.
        let masked_by_default =
            ["/tmp", "/home", "/root", "/run", "/var/tmp"].iter().any(|p| self.cfg.base_dir.starts_with(p));
        if !masked_by_default && self.cfg.base_dir != Path::new("/") {
            let base_s = self.cfg.base_dir.to_string_lossy().into_owned();
            args.extend(["--tmpfs".into(), base_s]);
        }
        // Bind only the session's subdirectories, never `handle.root` itself.
        for sub in ["home", "tmp", "xdg"] {
            let p = handle.root.join(sub).to_string_lossy().into_owned();
            args.extend(["--bind".into(), p.clone(), p]);
        }
        if shared_ro {
            let wd = handle.workdir.to_string_lossy().into_owned();
            args.extend(["--ro-bind".into(), wd.clone(), wd]);
        } else {
            let w = handle.root.join("work").to_string_lossy().into_owned();
            args.extend(["--bind".into(), w.clone(), w]);
        }
        args.extend([
            "--new-session".into(),
            "--cap-drop".into(),
            "ALL".into(),
            "--unshare-pid".into(),
            "--unshare-ipc".into(),
            "--unshare-uts".into(),
            "--unshare-cgroup".into(),
            "--clearenv".into(),
            "--die-with-parent".into(),
        ]);
        if !matches!(network, NetworkMode::Host) {
            args.push("--unshare-net".into());
        }
        // Never place untrusted guest env vars onto the host `bwrap` process env;
        // pass safe baseline vars via `--setenv` and everything else via stdin.
        let mut stdin_env = spec.guest_env_stdin;
        for (k, v) in spec.env {
            if is_safe_argv_env(&k, &v) {
                args.extend(["--setenv".into(), k, v]);
            } else {
                stdin_env.insert(k, v);
            }
        }
        let cwd_s = cwd.to_string_lossy().into_owned();
        args.extend(["--chdir".into(), cwd_s.clone(), "--".into()]);
        if stdin_env.is_empty() {
            args.push(spec.program);
            args.extend(spec.args);
        } else {
            args.extend(["/bin/sh".into(), "-c".into(), POSIX_ENV_EXEC.into(), cwd_s, spec.program]);
            args.extend(spec.args);
        }
        let mut host_env = BTreeMap::new();
        if !self.cfg.bwrap_path.contains('/') {
            host_env.insert("PATH".into(), "/usr/local/bin:/usr/bin:/bin".into());
        }
        Ok(ProcessSpec {
            program: self.cfg.bwrap_path.clone(),
            args,
            env: host_env,
            guest_env_stdin: stdin_env,
            cwd: Some(cwd),
        })
    }
}

#[async_trait]
impl SandboxProvider for LocalProcessProvider {
    fn tier(&self) -> SandboxTier {
        if self.cfg.use_bwrap { SandboxTier::OsSandbox } else { SandboxTier::LocalProcess }
    }

    fn name(&self) -> &str {
        "local"
    }

    async fn create(&self, spec: &SandboxSpec) -> Result<SandboxHandle> {
        check_min_tier(spec, self.tier())?;
        if self.cfg.use_bwrap && matches!(spec.network, NetworkMode::ProxyOnly { .. }) {
            return Err(SwarmError::Unsupported(
                "bubblewrap ProxyOnly mode cannot leave the host network namespace open; use NetworkMode::None or a container/microVM provider".into(),
            ));
        }
        let id = spec.sandbox_id.clone().unwrap_or_else(|| format!("sbx-{}", uuid::Uuid::new_v4().simple()));
        validate_id(&id)?;
        if let Some(src) = &spec.source_workspace {
            if self.cfg.deny_host_bind_mounts && !is_under_allowed_roots(src, &self.cfg.allowed_bind_roots) {
                return Err(SwarmError::InvalidRequest(format!(
                    "source workspace `{}` is outside allowed_bind_roots",
                    src.display()
                )));
            }
        }
        let mut env = self.cfg.env_policy.sanitize(&spec.env)?;
        env.retain(|k, _| !is_swarm_mcp_env_key(k) && !PROTECTED_KEYS.contains(&k.as_str()));

        let base_dir = self.cfg.base_dir.clone();
        let root = base_dir.join(&id);
        let id_clone = id.clone();
        let mode = spec.workspace_mode;
        let source = spec.source_workspace.clone();
        let created_at_ms = now_ms();
        let workdir = run_blocking(move || {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                std::fs::DirBuilder::new().mode(0o700).create(&root).map_err(|e| {
                    if e.kind() == std::io::ErrorKind::AlreadyExists {
                        SwarmError::Sandbox(format!("sandbox `{id_clone}` already exists"))
                    } else {
                        e.into()
                    }
                })?;
            }
            #[cfg(not(unix))]
            std::fs::create_dir(&root)?;
            let setup = (|| {
                for dir in Self::layout(&root) {
                    make_private_dir(&dir)?;
                }
                let wd = Self::provision_workspace(&root, mode, source.as_deref())?;
                let marker = Marker {
                    id: id_clone.clone(),
                    owner_pid: std::process::id(),
                    created_at_ms,
                    workspace_mode: mode,
                    source_workspace: source,
                };
                Self::write_marker(&base_dir, &marker)?;
                Ok::<_, SwarmError>(wd)
            })();
            if setup.is_err() {
                let _ = std::fs::remove_dir_all(&root);
                let _ = std::fs::remove_file(Self::meta_path(&base_dir, &id_clone));
            }
            setup
        })
        .await?;

        let root = self.cfg.base_dir.join(&id);
        let [home, tmp, _, cfg_dir, cache, data, state] = Self::layout(&root);
        let s = |p: &Path| p.to_string_lossy().into_owned();
        env.insert("PATH".into(), self.cfg.path.clone());
        env.insert("LANG".into(), "C.UTF-8".into());
        env.insert("HOME".into(), s(&home));
        env.insert("TMPDIR".into(), s(&tmp));
        env.insert("TMP".into(), s(&tmp));
        env.insert("TEMP".into(), s(&tmp));
        env.insert("XDG_CONFIG_HOME".into(), s(&cfg_dir));
        env.insert("XDG_CACHE_HOME".into(), s(&cache));
        env.insert("XDG_DATA_HOME".into(), s(&data));
        env.insert("XDG_STATE_HOME".into(), s(&state));
        env.insert("AGENT_SWARM_SANDBOX_ID".into(), id.clone());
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
        self.live.lock().insert(
            id.clone(),
            LiveEntry {
                network: spec.network.clone(),
                workspace_mode: spec.workspace_mode,
                source_workspace: spec.source_workspace.clone(),
            },
        );
        Ok(SandboxHandle {
            id,
            tier: self.tier(),
            provider: "local".into(),
            root,
            home,
            tmp,
            workdir,
            env,
            native_id: None,
            created_at_ms,
        })
    }

    fn wrap_process(&self, handle: &SandboxHandle, spec: ProcessSpec) -> Result<ProcessSpec> {
        let _ = self.check_handle(handle)?;
        let mut env = handle.env.clone();
        for (k, v) in self.cfg.env_policy.sanitize(&spec.env)? {
            if !PROTECTED_KEYS.contains(&k.as_str()) {
                env.insert(k, v);
            }
        }
        let guest_env_stdin: BTreeMap<String, String> = self
            .cfg
            .env_policy
            .sanitize(&spec.guest_env_stdin)?
            .into_iter()
            .filter(|(k, _)| !PROTECTED_KEYS.contains(&k.as_str()))
            .collect();
        let cwd = spec.cwd.unwrap_or_else(|| handle.workdir.clone());
        let inner =
            ProcessSpec { program: spec.program, args: spec.args, env, guest_env_stdin, cwd: Some(cwd.clone()) };
        if !self.cfg.use_bwrap {
            return Ok(inner);
        }
        let network = self
            .live
            .lock()
            .get(&handle.id)
            .map(|e| e.network.clone())
            .ok_or_else(|| SwarmError::Sandbox(format!("unknown or destroyed sandbox `{}`", handle.id)))?;
        if matches!(network, NetworkMode::ProxyOnly { .. }) {
            return Err(SwarmError::Unsupported(
                "bubblewrap ProxyOnly mode cannot leave the host network namespace open".into(),
            ));
        }
        let shared_ro = !handle.workdir.starts_with(&handle.root);
        self.bwrap_wrap(handle, inner, cwd, &network, shared_ro)
    }

    async fn reset_slot(&self, handle: &SandboxHandle) -> Result<()> {
        let root = self.check_handle(handle)?;
        let (mode, source) = if let Some(entry) = self.live.lock().get(&handle.id).cloned() {
            (entry.workspace_mode, entry.source_workspace)
        } else {
            let meta_path = Self::meta_path(&self.cfg.base_dir, &handle.id);
            let marker = Self::read_marker_file(&meta_path)
                .ok_or_else(|| SwarmError::Sandbox(format!("sandbox `{}` marker missing", handle.id)))?;
            (marker.workspace_mode, marker.source_workspace)
        };
        run_blocking(move || {
            let layout = Self::layout(&root);
            for (i, dir) in layout.iter().enumerate() {
                if i == 2 {
                    continue;
                }
                wipe_dir_contents(&root, dir)?;
            }
            Self::provision_workspace(&root, mode, source.as_deref())?;
            Ok(())
        })
        .await
    }

    async fn prepare_session(&self, handle: &SandboxHandle, session_id: &str) -> Result<SandboxHandle> {
        let root = self.check_handle(handle)?;
        let isolate_workdir = handle.workdir.starts_with(&root);
        let (scoped, dirs) = session_scoped_handle_opts(handle, session_id, isolate_workdir)?;
        let roots = session_cleanup_roots_opts(handle, session_id, isolate_workdir)?;
        run_blocking(move || {
            for r in roots {
                let p = Path::new(&r);
                ensure_no_symlink_under(&root, p)?;
                make_private_dir(p)?;
            }
            for dir in dirs {
                let p = Path::new(&dir);
                ensure_no_symlink_under(&root, p)?;
                make_private_dir(p)?;
            }
            Ok(())
        })
        .await?;
        Ok(scoped)
    }

    async fn cleanup_session(&self, handle: &SandboxHandle, session_id: &str) -> Result<()> {
        let root = self.check_handle(handle)?;
        let isolate_workdir = handle.workdir.starts_with(&root);
        let roots = session_cleanup_roots_opts(handle, session_id, isolate_workdir)?;
        run_blocking(move || {
            for r in roots {
                let p = Path::new(&r);
                ensure_no_symlink_under(&root, p)?;
                match std::fs::symlink_metadata(p) {
                    Ok(meta) if meta.is_dir() => std::fs::remove_dir_all(p)?,
                    Ok(_) => std::fs::remove_file(p)?,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
            }
            Ok(())
        })
        .await
    }

    async fn destroy(&self, handle: &SandboxHandle) -> Result<()> {
        let root = self.check_handle(handle)?;
        let meta_path = Self::meta_path(&self.cfg.base_dir, &handle.id);
        let id = handle.id.clone();
        run_blocking(move || {
            match std::fs::symlink_metadata(&root) {
                Ok(meta) if meta.is_dir() => std::fs::remove_dir_all(&root)?,
                Ok(_) => std::fs::remove_file(&root)?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
            let _ = std::fs::remove_file(&meta_path);
            Ok(())
        })
        .await?;
        self.live.lock().remove(&id);
        Ok(())
    }

    async fn reap_orphans(&self) -> Result<usize> {
        let live_ids: std::collections::HashSet<String> = self.live.lock().keys().cloned().collect();
        let base_dir = self.cfg.base_dir.clone();
        run_blocking(move || {
            let meta_dir = base_dir.join(META_DIR);
            let mut reaped = 0;
            let entries = match std::fs::read_dir(&meta_dir) {
                Ok(e) => e,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
                Err(e) => return Err(e.into()),
            };
            for entry in entries {
                let entry = entry?;
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("json") {
                    continue;
                }
                let Some(marker) = Self::read_marker_file(&path) else { continue };
                if validate_id(&marker.id).is_err() {
                    continue;
                }
                let ours = marker.owner_pid == std::process::id();
                let orphan = if ours { !live_ids.contains(&marker.id) } else { !pid_alive(marker.owner_pid) };
                if orphan {
                    let root = base_dir.join(&marker.id);
                    if let Ok(meta) = std::fs::symlink_metadata(&root) {
                        if meta.is_dir() {
                            std::fs::remove_dir_all(&root)?;
                        } else {
                            std::fs::remove_file(&root)?;
                        }
                    }
                    let _ = std::fs::remove_file(&path);
                    reaped += 1;
                }
            }
            Ok(reaped)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    fn spec() -> SandboxSpec {
        SandboxSpec::default()
    }

    #[tokio::test]
    async fn create_isolates_env_and_dirs() {
        let base = tempfile::tempdir().unwrap();
        let p = LocalProcessProvider::new(LocalProcessConfig::new(base.path())).unwrap();
        let h = p.create(&spec()).await.unwrap();
        assert_eq!(std::fs::metadata(&h.home).unwrap().permissions().mode() & 0o777, 0o700);
        let out = p
            .exec(
                &h,
                ProcessSpec::new("/bin/sh")
                    .args(["-c", "echo \"$HOME|$TMPDIR|${USER:-nouser}|${HOST_SECRET:-clean}\""])
                    .env("HOME", "/etc")
                    .env("HOST_SECRET_OK", "x"),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        let fields: Vec<&str> = out.stdout.trim().split('|').collect();
        assert_eq!(fields[0], h.home.to_string_lossy());
        assert_eq!(fields[1], h.tmp.to_string_lossy());
        assert_eq!(fields[2], "nouser");
        assert_eq!(fields[3], "clean");
        p.destroy(&h).await.unwrap();
        assert!(!h.root.exists());
        assert_eq!(p.live_count(), 0);
    }

    #[tokio::test]
    async fn reset_wipes_session_state() {
        let base = tempfile::tempdir().unwrap();
        let p = LocalProcessProvider::new(LocalProcessConfig::new(base.path())).unwrap();
        let h = p.create(&spec()).await.unwrap();
        std::fs::write(h.home.join("secret"), "x").unwrap();
        std::fs::create_dir_all(h.tmp.join("nested/dir")).unwrap();
        std::fs::write(h.workdir.join("scratch"), "y").unwrap();
        p.reset_slot(&h).await.unwrap();
        assert!(std::fs::read_dir(&h.home).unwrap().next().is_none());
        assert!(std::fs::read_dir(&h.tmp).unwrap().next().is_none());
        assert!(std::fs::read_dir(&h.workdir).unwrap().next().is_none());
        p.destroy(&h).await.unwrap();
    }

    #[tokio::test]
    async fn ephemeral_worktree_copies_and_reaper_removes_orphans() {
        let base = tempfile::tempdir().unwrap();
        let src = tempfile::tempdir().unwrap();
        std::fs::write(src.path().join("README"), "hello").unwrap();
        let p = LocalProcessProvider::new(LocalProcessConfig::new(base.path())).unwrap();
        let h = p
            .create(&SandboxSpec {
                source_workspace: Some(src.path().to_path_buf()),
                workspace_mode: WorkspaceIsolation::EphemeralWorktree,
                ..spec()
            })
            .await
            .unwrap();
        assert_eq!(std::fs::read_to_string(h.workdir.join("README")).unwrap(), "hello");
        std::fs::write(h.workdir.join("README"), "mutated").unwrap();
        p.reset_slot(&h).await.unwrap();
        assert_eq!(std::fs::read_to_string(h.workdir.join("README")).unwrap(), "hello");
        assert_eq!(std::fs::read_to_string(src.path().join("README")).unwrap(), "hello");

        // Simulate an orphan left by a dead owner.
        let orphan = base.path().join("sbx-orphan");
        std::fs::create_dir_all(&orphan).unwrap();
        let marker = Marker {
            id: "sbx-orphan".into(),
            owner_pid: u32::MAX - 1,
            created_at_ms: 0,
            workspace_mode: WorkspaceIsolation::CleanScratch,
            source_workspace: None,
        };
        LocalProcessProvider::write_marker(base.path(), &marker).unwrap();
        assert_eq!(p.reap_orphans().await.unwrap(), 1);
        assert!(!orphan.exists());
        assert!(h.root.exists());
        p.destroy(&h).await.unwrap();
    }

    #[tokio::test]
    async fn rejects_path_traversal_ids() {
        let base = tempfile::tempdir().unwrap();
        let p = LocalProcessProvider::new(LocalProcessConfig::new(base.path())).unwrap();
        let bad = SandboxSpec { sandbox_id: Some("../escape".into()), ..spec() };
        assert!(matches!(p.create(&bad).await, Err(SwarmError::InvalidRequest(_))));
    }

    #[tokio::test]
    async fn ephemeral_worktree_rejects_escaping_symlinks_but_allows_internal_symlinks() {
        let base = tempfile::tempdir().unwrap();
        let p = LocalProcessProvider::new(LocalProcessConfig::new(base.path())).unwrap();

        // Safe internal relative symlink succeeds and points inside the copied worktree.
        let safe_src = tempfile::tempdir().unwrap();
        std::fs::write(safe_src.path().join("README"), "inside").unwrap();
        std::fs::create_dir_all(safe_src.path().join("sub")).unwrap();
        std::os::unix::fs::symlink("../README", safe_src.path().join("sub/link")).unwrap();
        let h = p
            .create(&SandboxSpec {
                source_workspace: Some(safe_src.path().to_path_buf()),
                workspace_mode: WorkspaceIsolation::EphemeralWorktree,
                ..spec()
            })
            .await
            .unwrap();
        assert_eq!(std::fs::read_to_string(h.workdir.join("sub/link")).unwrap(), "inside");
        p.destroy(&h).await.unwrap();

        // Escaping relative symlink fails closed.
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret.txt"), "host-only").unwrap();
        let rel_escape = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink("../../../etc/hosts", rel_escape.path().join("bad")).unwrap();
        let err = p
            .create(&SandboxSpec {
                source_workspace: Some(rel_escape.path().to_path_buf()),
                workspace_mode: WorkspaceIsolation::EphemeralWorktree,
                ..spec()
            })
            .await
            .unwrap_err();
        assert!(matches!(err, SwarmError::Sandbox(_)));

        // Absolute symlink fails closed.
        let abs_escape = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path().join("secret.txt"), abs_escape.path().join("abs")).unwrap();
        let err = p
            .create(&SandboxSpec {
                source_workspace: Some(abs_escape.path().to_path_buf()),
                workspace_mode: WorkspaceIsolation::EphemeralWorktree,
                ..spec()
            })
            .await
            .unwrap_err();
        assert!(matches!(err, SwarmError::Sandbox(_)));
    }

    #[tokio::test]
    async fn enforces_min_tier_scrubs_internal_env_and_preserves_shared_ro_workspace() {
        let base = tempfile::tempdir().unwrap();
        let ro_repo = tempfile::tempdir().unwrap();
        std::fs::write(ro_repo.path().join("file.txt"), "keep").unwrap();
        let p = LocalProcessProvider::new(LocalProcessConfig::new(base.path())).unwrap();
        // Fail closed when a stronger tier is demanded.
        let strong = SandboxSpec { min_tier: SandboxTier::Container, ..spec() };
        assert!(matches!(p.create(&strong).await, Err(SwarmError::TierPolicyViolation { .. })));

        // Scrubs forbidden internal/gateway keys and preserves SharedReadOnly workspace on prepare/cleanup_session.
        let h = p
            .create(&SandboxSpec {
                source_workspace: Some(ro_repo.path().to_path_buf()),
                workspace_mode: WorkspaceIsolation::SharedReadOnly,
                env: BTreeMap::from([
                    ("CLOUD_SECRET_ACCESS_KEY".into(), "pk-strip".into()),
                    ("API_GATEWAY_TOKEN".into(), "tg-strip".into()),
                    ("SAFE_VAR".into(), "ok".into()),
                ]),
                ..spec()
            })
            .await
            .unwrap();
        assert!(!h.env.contains_key("CLOUD_SECRET_ACCESS_KEY"));
        assert!(!h.env.contains_key("API_GATEWAY_TOKEN"));
        assert_eq!(h.env.get("SAFE_VAR").map(String::as_str), Some("ok"));

        let wrapped = p
            .wrap_process(
                &h,
                ProcessSpec::new("env").env("INTERNAL_BACKEND_SECRET", "strip-me").env("SAFE_EXEC", "keep-me"),
            )
            .unwrap();
        assert!(!wrapped.env.contains_key("INTERNAL_BACKEND_SECRET"));
        assert_eq!(wrapped.env.get("SAFE_EXEC").map(String::as_str), Some("keep-me"));

        let scoped = p.prepare_session(&h, "ses_ro_1").await.unwrap();
        assert_eq!(scoped.workdir, ro_repo.path(), "SharedReadOnly workdir must not be relocated");
        assert!(!ro_repo.path().join(".sessions").exists(), "SharedReadOnly repo must never be mutated");
        assert!(scoped.home.exists());
        p.cleanup_session(&h, "ses_ro_1").await.unwrap();
        assert!(!scoped.home.exists());
        assert!(ro_repo.path().join("file.txt").exists());
        p.destroy(&h).await.unwrap();
    }

    #[tokio::test]
    async fn bwrap_hides_host_home_when_available() {
        if std::process::Command::new("bwrap").arg("--version").output().is_err() {
            return;
        }
        let base = tempfile::tempdir().unwrap();
        let p = LocalProcessProvider::new(LocalProcessConfig::new(base.path()).with_bwrap(true)).unwrap();
        assert_eq!(p.tier(), SandboxTier::OsSandbox);
        let h = p.create(&SandboxSpec { network: NetworkMode::None, ..spec() }).await.unwrap();
        let out = p
            .exec(
                &h,
                ProcessSpec::new("/bin/sh").args(["-c", "touch \"$HOME/ok\" && ls /home | wc -l"]),
                Duration::from_secs(10),
            )
            .await
            .unwrap();
        if out.exit_code == 0 {
            assert!(h.home.join("ok").exists());
        }
        p.destroy(&h).await.unwrap();
    }
}
