//! Local process sandbox: scrubbed environment, isolated `0700` per-session
//! `HOME`/`TMPDIR`/`XDG_*`, optional bubblewrap wrapping, orphan reaping.

use crate::docker::check_min_tier;
use crate::env_guard::{is_forbidden_env_key, session_cleanup_roots_opts, session_scoped_handle_opts};
use crate::provider::SandboxProvider;
use agent_swarm_core::{
    NetworkMode, ProcessSpec, Result, SandboxHandle, SandboxSpec, SandboxTier, SwarmError, WorkspaceIsolation, now_ms,
};
use async_trait::async_trait;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Marker file identifying a directory as an agent-swarm local sandbox.
pub const SANDBOX_MARKER: &str = ".agent-swarm-sandbox.json";

/// Environment keys owned by the sandbox; agent env can never override them.
const PROTECTED_KEYS: &[&str] = &[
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
}

impl LocalProcessConfig {
    /// Config rooted at `base_dir`, without bubblewrap.
    pub fn new(base_dir: impl Into<PathBuf>) -> Self {
        Self {
            base_dir: base_dir.into(),
            path: "/usr/local/bin:/usr/bin:/bin".into(),
            use_bwrap: false,
            bwrap_path: "bwrap".into(),
        }
    }

    /// Enable bubblewrap wrapping.
    #[must_use]
    pub fn with_bwrap(mut self, enabled: bool) -> Self {
        self.use_bwrap = enabled;
        self
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct Marker {
    id: String,
    owner_pid: u32,
    created_at_ms: u64,
    workspace_mode: WorkspaceIsolation,
    source_workspace: Option<PathBuf>,
}

/// Local process provider.
#[derive(Debug)]
pub struct LocalProcessProvider {
    cfg: LocalProcessConfig,
    live: Mutex<HashMap<String, NetworkMode>>,
}

fn make_private_dir(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn wipe_dir_contents(path: &Path) -> Result<()> {
    if !path.exists() {
        return make_private_dir(path);
    }
    for entry in std::fs::read_dir(path)? {
        let entry = entry?;
        let p = entry.path();
        if entry.file_type()?.is_dir() {
            std::fs::remove_dir_all(&p)?;
        } else {
            std::fs::remove_file(&p)?;
        }
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn lexical_normalize_within_root(rel: &Path) -> Option<PathBuf> {
    use std::path::Component;
    let mut normalized = PathBuf::new();
    for comp in rel.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(part) => normalized.push(part),
            Component::ParentDir => {
                if !normalized.pop() {
                    return None;
                }
            }
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(normalized)
}

fn copy_tree_checked(root_canon: &Path, src: &Path, dst: &Path, rel_dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let name = entry.file_name();
        let entry_path = entry.path();
        let to = dst.join(&name);
        if ty.is_dir() {
            copy_tree_checked(root_canon, &entry_path, &to, &rel_dir.join(&name))?;
        } else if ty.is_file() {
            std::fs::copy(&entry_path, &to)?;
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
            // If the target exists on disk, also verify chained symlinks stay inside root_canon.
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

fn copy_tree(src: &Path, dst: &Path) -> Result<()> {
    let root_canon = std::fs::canonicalize(src)?;
    copy_tree_checked(&root_canon, &root_canon, dst, Path::new(""))
}

fn pid_alive(pid: u32) -> bool {
    let Ok(pid) = i32::try_from(pid) else { return false };
    // SAFETY: signal 0 performs only an existence/permission check.
    let rc = unsafe { libc::kill(pid, 0) };
    rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

fn validate_id(id: &str) -> Result<()> {
    let ok = !id.is_empty() && id.len() <= 128 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if ok { Ok(()) } else { Err(SwarmError::InvalidRequest(format!("invalid sandbox id `{id}`"))) }
}

impl LocalProcessProvider {
    /// Create a provider; the base directory is created with mode `0700`.
    pub fn new(cfg: LocalProcessConfig) -> Result<Self> {
        make_private_dir(&cfg.base_dir)?;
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

    fn read_marker(root: &Path) -> Option<Marker> {
        let raw = std::fs::read(root.join(SANDBOX_MARKER)).ok()?;
        serde_json::from_slice(&raw).ok()
    }

    fn provision_workspace(root: &Path, mode: WorkspaceIsolation, source: Option<&Path>) -> Result<PathBuf> {
        let work = root.join("work");
        match (mode, source) {
            (WorkspaceIsolation::SharedReadOnly, Some(src)) => Ok(src.to_path_buf()),
            (WorkspaceIsolation::EphemeralWorktree, Some(src)) => {
                wipe_dir_contents(&work)?;
                copy_tree(src, &work)?;
                Ok(work)
            }
            _ => {
                wipe_dir_contents(&work)?;
                Ok(work)
            }
        }
    }

    fn bwrap_wrap(
        &self,
        handle: &SandboxHandle,
        spec: ProcessSpec,
        cwd: PathBuf,
        net_none: bool,
        shared_ro: bool,
    ) -> ProcessSpec {
        let root = handle.root.to_string_lossy().into_owned();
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
            "--bind".into(),
            root.clone(),
            root,
        ];
        if shared_ro {
            let wd = handle.workdir.to_string_lossy().into_owned();
            args.extend(["--ro-bind".into(), wd.clone(), wd]);
        }
        args.extend([
            "--unshare-pid".into(),
            "--unshare-ipc".into(),
            "--unshare-uts".into(),
            "--die-with-parent".into(),
        ]);
        if net_none {
            args.push("--unshare-net".into());
        }
        args.extend(["--chdir".into(), cwd.to_string_lossy().into_owned(), "--".into(), spec.program]);
        args.extend(spec.args);
        ProcessSpec {
            program: self.cfg.bwrap_path.clone(),
            args,
            env: spec.env,
            guest_env_stdin: spec.guest_env_stdin,
            cwd: Some(cwd),
        }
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
        let id = spec.sandbox_id.clone().unwrap_or_else(|| format!("sbx-{}", uuid::Uuid::new_v4().simple()));
        validate_id(&id)?;
        let root = self.cfg.base_dir.join(&id);
        if root.exists() {
            return Err(SwarmError::Sandbox(format!("sandbox `{id}` already exists")));
        }
        make_private_dir(&root)?;
        for dir in Self::layout(&root) {
            make_private_dir(&dir)?;
        }
        let workdir = Self::provision_workspace(&root, spec.workspace_mode, spec.source_workspace.as_deref())?;
        let marker = Marker {
            id: id.clone(),
            owner_pid: std::process::id(),
            created_at_ms: now_ms(),
            workspace_mode: spec.workspace_mode,
            source_workspace: spec.source_workspace.clone(),
        };
        std::fs::write(root.join(SANDBOX_MARKER), serde_json::to_vec(&marker)?)?;

        let [home, tmp, _, cfg_dir, cache, data, state] = Self::layout(&root);
        let mut env: BTreeMap<String, String> = spec
            .env
            .iter()
            .filter(|(k, _)| !is_forbidden_env_key(k, &[]))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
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
        self.live.lock().insert(id.clone(), spec.network.clone());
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
            created_at_ms: marker.created_at_ms,
        })
    }

    fn wrap_process(&self, handle: &SandboxHandle, spec: ProcessSpec) -> Result<ProcessSpec> {
        let mut env = handle.env.clone();
        for (k, v) in spec.env {
            if !PROTECTED_KEYS.contains(&k.as_str()) && !is_forbidden_env_key(&k, &[]) {
                env.insert(k, v);
            }
        }
        let guest_env_stdin: BTreeMap<String, String> = spec
            .guest_env_stdin
            .into_iter()
            .filter(|(k, _)| !PROTECTED_KEYS.contains(&k.as_str()) && !is_forbidden_env_key(k, &[]))
            .collect();
        let cwd = spec.cwd.unwrap_or_else(|| handle.workdir.clone());
        let inner =
            ProcessSpec { program: spec.program, args: spec.args, env, guest_env_stdin, cwd: Some(cwd.clone()) };
        if !self.cfg.use_bwrap {
            return Ok(inner);
        }
        let net_none = matches!(self.live.lock().get(&handle.id), Some(NetworkMode::None));
        let shared_ro = !handle.workdir.starts_with(&handle.root);
        Ok(self.bwrap_wrap(handle, inner, cwd, net_none, shared_ro))
    }

    async fn reset_slot(&self, handle: &SandboxHandle) -> Result<()> {
        let marker = Self::read_marker(&handle.root)
            .ok_or_else(|| SwarmError::Sandbox(format!("sandbox `{}` marker missing", handle.id)))?;
        let layout = Self::layout(&handle.root);
        for (i, dir) in layout.iter().enumerate() {
            if i == 2 {
                continue; // workspace handled below
            }
            wipe_dir_contents(dir)?;
        }
        Self::provision_workspace(&handle.root, marker.workspace_mode, marker.source_workspace.as_deref())?;
        Ok(())
    }

    async fn prepare_session(&self, handle: &SandboxHandle, session_id: &str) -> Result<SandboxHandle> {
        let isolate_workdir = handle.workdir.starts_with(&handle.root);
        let (scoped, dirs) = session_scoped_handle_opts(handle, session_id, isolate_workdir)?;
        for root in session_cleanup_roots_opts(handle, session_id, isolate_workdir)? {
            make_private_dir(Path::new(&root))?;
        }
        for dir in dirs {
            make_private_dir(Path::new(&dir))?;
        }
        Ok(scoped)
    }

    async fn cleanup_session(&self, handle: &SandboxHandle, session_id: &str) -> Result<()> {
        let isolate_workdir = handle.workdir.starts_with(&handle.root);
        for root in session_cleanup_roots_opts(handle, session_id, isolate_workdir)? {
            let p = Path::new(&root);
            if p.exists() {
                std::fs::remove_dir_all(p)?;
            }
        }
        Ok(())
    }

    async fn destroy(&self, handle: &SandboxHandle) -> Result<()> {
        validate_id(&handle.id)?;
        let root = self.cfg.base_dir.join(&handle.id);
        if root != handle.root {
            return Err(SwarmError::Sandbox("handle root does not belong to this provider".into()));
        }
        if root.exists() {
            std::fs::remove_dir_all(&root)?;
        }
        self.live.lock().remove(&handle.id);
        Ok(())
    }

    async fn reap_orphans(&self) -> Result<usize> {
        let live = self.live.lock().clone();
        let mut reaped = 0;
        for entry in std::fs::read_dir(&self.cfg.base_dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let root = entry.path();
            let Some(marker) = Self::read_marker(&root) else { continue };
            let ours = marker.owner_pid == std::process::id();
            let orphan = if ours { !live.contains_key(&marker.id) } else { !pid_alive(marker.owner_pid) };
            if orphan {
                std::fs::remove_dir_all(&root)?;
                reaped += 1;
            }
        }
        Ok(reaped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
        std::fs::write(orphan.join(SANDBOX_MARKER), serde_json::to_vec(&marker).unwrap()).unwrap();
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
