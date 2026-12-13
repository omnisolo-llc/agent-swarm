//! Parallel git/jj worktree batch slot manager with mandatory dirty-worktree
//! safety guards, reusing [`crate::worktree`] path and include validation.

use crate::error::{Result, SwarmError};
use crate::time::now_ms;
use crate::worktree::{
    ProvisionedWorktree, WorktreeConfig, resolve_worktree_path, sanitize_worktree_component,
    validate_worktree_include_path,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use uuid::Uuid;

/// Allowed total parallel worktree slot bounds across all repositories (`1..=50`).
pub const MIN_TOTAL_SLOTS: usize = 1;
pub const MAX_TOTAL_SLOTS: usize = 50;
/// Allowed concurrent worktree slot bounds per single repository (`1..=4`).
pub const MIN_SLOTS_PER_REPO: usize = 1;
pub const MAX_SLOTS_PER_REPO: usize = 4;

/// Supported VCS workspace backends.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorktreeBackend {
    #[default]
    Git,
    Jj,
}

/// Bounded batch-provisioning configuration for [`WorktreeBatchManager`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorktreeBatchConfig {
    pub max_total_slots: usize,
    pub max_slots_per_repo: usize,
    pub backend: WorktreeBackend,
    pub worktree: WorktreeConfig,
}

impl Default for WorktreeBatchConfig {
    fn default() -> Self {
        Self {
            max_total_slots: 16,
            max_slots_per_repo: MAX_SLOTS_PER_REPO,
            backend: WorktreeBackend::Git,
            worktree: WorktreeConfig::default(),
        }
    }
}

impl WorktreeBatchConfig {
    /// Validate slot bounds (`1..=50` total, `1..=4` per repo) and include paths.
    pub fn validate(&self) -> Result<()> {
        if !(MIN_TOTAL_SLOTS..=MAX_TOTAL_SLOTS).contains(&self.max_total_slots) {
            return Err(SwarmError::InvalidRequest(format!("max_total_slots out of range: {}", self.max_total_slots)));
        }
        if !(MIN_SLOTS_PER_REPO..=MAX_SLOTS_PER_REPO).contains(&self.max_slots_per_repo) {
            return Err(SwarmError::InvalidRequest(format!(
                "max_slots_per_repo out of range: {}",
                self.max_slots_per_repo
            )));
        }
        for inc in &self.worktree.include_patterns {
            validate_worktree_include_path(inc)?;
        }
        Ok(())
    }
}

/// Request to allocate one isolated worktree slot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorktreeSlotRequest {
    pub repo_root: PathBuf,
    pub session_id: String,
    pub base_ref: Option<String>,
    pub branch_name: Option<String>,
}

/// Live allocated worktree slot tracked by [`WorktreeBatchManager`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorktreeSlot {
    pub slot_id: String,
    pub repo_root: PathBuf,
    pub backend: WorktreeBackend,
    pub workspace_name: String,
    pub provisioned: ProvisionedWorktree,
}

/// Release policy enforcing the mandatory dirty-worktree safety guard.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ReleasePolicy {
    /// Refuse to remove any worktree with uncommitted or untracked changes.
    #[default]
    SafeOnly,
    /// Explicit operator override permitting removal of a dirty worktree.
    ForceOverride { reason: String },
}

/// Outcome of inspecting a worktree for uncommitted or untracked files.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirtyStatus {
    pub is_dirty: bool,
    pub summary: String,
}

/// Parse `git status --porcelain` output into a [`DirtyStatus`].
#[must_use]
pub fn parse_git_porcelain_dirty(stdout: &str) -> DirtyStatus {
    let lines: Vec<&str> = stdout.lines().filter(|l| !l.trim().is_empty()).collect();
    DirtyStatus { is_dirty: !lines.is_empty(), summary: lines.join("\n") }
}

/// Parse `jj --no-pager st` output into a [`DirtyStatus`] (fail-closed).
#[must_use]
pub fn parse_jj_status_dirty(stdout: &str) -> DirtyStatus {
    if stdout.contains("The working copy has no changes.") && !stdout.contains("Working copy changes:") {
        return DirtyStatus { is_dirty: false, summary: String::new() };
    }
    let summary = stdout.lines().map(str::trim_end).filter(|l| !l.is_empty()).take(20).collect::<Vec<_>>().join("\n");
    DirtyStatus { is_dirty: true, summary }
}

#[derive(Default)]
struct BatchState {
    slots: HashMap<String, WorktreeSlot>,
    reserved: HashMap<String, PathBuf>,
}

/// Parallel worktree slot manager supporting `git worktree` and `jj workspace`.
pub struct WorktreeBatchManager {
    config: WorktreeBatchConfig,
    state: Mutex<BatchState>,
}

impl std::fmt::Debug for WorktreeBatchManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorktreeBatchManager").field("config", &self.config).finish_non_exhaustive()
    }
}

impl WorktreeBatchManager {
    /// Create a new manager after validating `config`.
    pub fn new(config: WorktreeBatchConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self { config, state: Mutex::new(BatchState::default()) })
    }

    #[must_use]
    pub fn config(&self) -> &WorktreeBatchConfig {
        &self.config
    }

    #[must_use]
    pub fn active_slot_count(&self) -> usize {
        self.state.lock().expect("worktree batch lock").slots.len()
    }

    #[must_use]
    pub fn active_slots_for_repo(&self, repo_root: &Path) -> usize {
        let key = canonical_or_raw(repo_root);
        self.state.lock().expect("worktree batch lock").slots.values().filter(|s| s.repo_root == key).count()
    }

    #[must_use]
    pub fn list_slots(&self) -> Vec<WorktreeSlot> {
        self.state.lock().expect("worktree batch lock").slots.values().cloned().collect()
    }

    /// Provision one isolated worktree slot while enforcing total and per-repo caps.
    pub fn acquire_slot(&self, req: WorktreeSlotRequest) -> Result<WorktreeSlot> {
        if !req.repo_root.is_dir() {
            return Err(SwarmError::InvalidRequest(format!("repo root does not exist: {}", req.repo_root.display())));
        }
        let repo_root = canonical_or_raw(&req.repo_root);
        let worktree_path = resolve_worktree_path(&repo_root, &req.session_id, &self.config.worktree)?;
        let slug = sanitize_worktree_component(&req.session_id);
        let slot_id = format!("wt_{}", Uuid::new_v4().simple());
        let branch_name = req.branch_name.unwrap_or_else(|| format!("swarm/{slug}"));
        let base_ref = req.base_ref.unwrap_or_else(|| match self.config.backend {
            WorktreeBackend::Git => "HEAD".to_owned(),
            WorktreeBackend::Jj => "@".to_owned(),
        });
        let includes: Vec<PathBuf> = self
            .config
            .worktree
            .include_patterns
            .iter()
            .map(|p| validate_worktree_include_path(p))
            .collect::<Result<_>>()?;

        let mut st = self.state.lock().expect("worktree batch lock");
        if st.slots.len() + st.reserved.len() >= self.config.max_total_slots {
            return Err(SwarmError::NoCapacity(format!("reached max_total_slots ({})", self.config.max_total_slots)));
        }
        let repo_used = st.slots.values().filter(|s| s.repo_root == repo_root).count()
            + st.reserved.values().filter(|p| **p == repo_root).count();
        if repo_used >= self.config.max_slots_per_repo {
            return Err(SwarmError::NoCapacity(format!(
                "reached max_slots_per_repo ({})",
                self.config.max_slots_per_repo
            )));
        }
        st.reserved.insert(slot_id.clone(), repo_root.clone());
        drop(st);

        let res = (|| -> Result<WorktreeSlot> {
            if let Some(parent) = worktree_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let wt_str = worktree_path.to_string_lossy().into_owned();
            match self.config.backend {
                WorktreeBackend::Git => {
                    run_cmd(&repo_root, "git", &["worktree", "add", "-b", &branch_name, &wt_str, &base_ref])?;
                }
                WorktreeBackend::Jj => {
                    run_cmd(&repo_root, "jj", &["--no-pager", "workspace", "add", "--name", &slug, &wt_str])?;
                }
            }
            let mut copied_includes = Vec::new();
            for rel in &includes {
                let src = repo_root.join(rel);
                if src.is_file() {
                    let dst = worktree_path.join(rel);
                    if let Some(parent) = dst.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    fs::copy(&src, &dst)?;
                    copied_includes.push(rel.to_string_lossy().replace('\\', "/"));
                }
            }
            Ok(WorktreeSlot {
                slot_id: slot_id.clone(),
                repo_root: repo_root.clone(),
                backend: self.config.backend,
                workspace_name: slug,
                provisioned: ProvisionedWorktree {
                    session_id: req.session_id,
                    worktree_path,
                    branch_name,
                    base_ref,
                    created_at_epoch_ms: now_ms(),
                    copied_includes,
                },
            })
        })();

        let mut st = self.state.lock().expect("worktree batch lock");
        st.reserved.remove(&slot_id);
        res.inspect(|slot| {
            st.slots.insert(slot.slot_id.clone(), slot.clone());
        })
    }

    /// Provision a batch of worktree slots; rolls back newly created slots if any fails.
    pub fn acquire_batch(&self, requests: Vec<WorktreeSlotRequest>) -> Result<Vec<WorktreeSlot>> {
        let mut acquired = Vec::with_capacity(requests.len());
        for req in requests {
            match self.acquire_slot(req) {
                Ok(slot) => acquired.push(slot),
                Err(err) => {
                    for slot in acquired.drain(..) {
                        let _ = self.release_slot(&slot.slot_id, ReleasePolicy::SafeOnly);
                    }
                    return Err(err);
                }
            }
        }
        Ok(acquired)
    }

    /// Inspect whether `slot` has uncommitted or untracked changes.
    pub fn inspect_dirty_status(&self, slot: &WorktreeSlot) -> Result<DirtyStatus> {
        let path = &slot.provisioned.worktree_path;
        match slot.backend {
            WorktreeBackend::Git => Ok(parse_git_porcelain_dirty(&run_cmd(path, "git", &["status", "--porcelain"])?)),
            WorktreeBackend::Jj => Ok(parse_jj_status_dirty(&run_cmd(path, "jj", &["--no-pager", "st"])?)),
        }
    }

    /// Unlink and remove a provisioned worktree slot with mandatory dirty guard.
    pub fn release_slot(&self, slot_id: &str, policy: ReleasePolicy) -> Result<()> {
        let slot = self
            .state
            .lock()
            .expect("worktree batch lock")
            .slots
            .get(slot_id)
            .cloned()
            .ok_or_else(|| SwarmError::InvalidRequest(format!("unknown worktree slot: {slot_id}")))?;
        let dirty = self.inspect_dirty_status(&slot)?;
        let force = match &policy {
            ReleasePolicy::SafeOnly if dirty.is_dirty => {
                return Err(SwarmError::InvalidRequest(format!(
                    "refusing to remove dirty worktree `{}` ({}): {}",
                    slot.provisioned.worktree_path.display(),
                    slot.slot_id,
                    dirty.summary
                )));
            }
            ReleasePolicy::SafeOnly => false,
            ReleasePolicy::ForceOverride { reason } if reason.trim().is_empty() => {
                return Err(SwarmError::InvalidRequest("ForceOverride requires a non-empty reason".into()));
            }
            ReleasePolicy::ForceOverride { .. } => true,
        };

        match slot.backend {
            WorktreeBackend::Git => {
                let wt_str = slot.provisioned.worktree_path.to_string_lossy().into_owned();
                let args: &[&str] =
                    if force { &["worktree", "remove", "--force", &wt_str] } else { &["worktree", "remove", &wt_str] };
                run_cmd(&slot.repo_root, "git", args)?;
                let _ = run_cmd(&slot.repo_root, "git", &["worktree", "prune"]);
            }
            WorktreeBackend::Jj => {
                run_cmd(&slot.repo_root, "jj", &["--no-pager", "workspace", "forget", &slot.workspace_name])?;
                if slot.provisioned.worktree_path.exists() {
                    fs::remove_dir_all(&slot.provisioned.worktree_path)?;
                }
            }
        }
        self.state.lock().expect("worktree batch lock").slots.remove(slot_id);
        Ok(())
    }

    /// Release all tracked slots using `policy`, returning how many were removed.
    pub fn release_all(&self, policy: ReleasePolicy) -> Result<usize> {
        let ids: Vec<String> = self.state.lock().expect("worktree batch lock").slots.keys().cloned().collect();
        for id in &ids {
            self.release_slot(id, policy.clone())?;
        }
        Ok(ids.len())
    }
}

fn canonical_or_raw(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn run_cmd(cwd: &Path, program: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(program).current_dir(cwd).args(args).output().map_err(|e| {
        SwarmError::Io(std::io::Error::other(format!("failed to invoke `{program}` in `{}`: {e}", cwd.display())))
    })?;
    if !out.status.success() {
        let (err, so) = (String::from_utf8_lossy(&out.stderr), String::from_utf8_lossy(&out.stdout));
        let msg = if err.trim().is_empty() { so.trim() } else { err.trim() };
        return Err(SwarmError::Sandbox(format!("`{program} {}` failed ({}): {msg}", args.join(" "), out.status)));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::worktree::WorktreeLocationMode;

    fn init_git_repo(root: &Path) {
        fs::create_dir_all(root).unwrap();
        for args in [
            &["init", "-b", "main"][..],
            &["config", "user.name", "Swarm Test"],
            &["config", "user.email", "test@example.com"],
        ] {
            run_cmd(root, "git", args).unwrap();
        }
        fs::write(root.join(".gitignore"), "local.toml\n").unwrap();
        fs::write(root.join("README.md"), "hello\n").unwrap();
        run_cmd(root, "git", &["add", ".gitignore", "README.md"]).unwrap();
        run_cmd(root, "git", &["commit", "-m", "init"]).unwrap();
    }

    fn slot_req(repo_root: &Path, session_id: &str) -> WorktreeSlotRequest {
        WorktreeSlotRequest {
            repo_root: repo_root.into(),
            session_id: session_id.into(),
            base_ref: None,
            branch_name: None,
        }
    }

    #[test]
    fn validates_bounds_parsers_and_git_dirty_safety_guard() {
        for bad in [
            WorktreeBatchConfig { max_total_slots: 0, ..Default::default() },
            WorktreeBatchConfig { max_total_slots: 51, ..Default::default() },
            WorktreeBatchConfig { max_slots_per_repo: 0, ..Default::default() },
            WorktreeBatchConfig { max_slots_per_repo: 5, ..Default::default() },
        ] {
            assert!(bad.validate().is_err());
        }
        assert!(!parse_git_porcelain_dirty("").is_dirty && parse_git_porcelain_dirty("?? x\n").is_dirty);
        assert!(!parse_jj_status_dirty("The working copy has no changes.\n").is_dirty);
        assert!(parse_jj_status_dirty("Working copy changes:\nA file.rs\n").is_dirty);

        let tmp = tempfile::tempdir().unwrap();
        let (repo_a, repo_b) = (tmp.path().join("repo-a"), tmp.path().join("repo-b"));
        init_git_repo(&repo_a);
        init_git_repo(&repo_b);
        fs::write(repo_a.join("local.toml"), "mode = \"dev\"\n").unwrap();

        let mgr = WorktreeBatchManager::new(WorktreeBatchConfig {
            max_total_slots: 3,
            max_slots_per_repo: 2,
            backend: WorktreeBackend::Git,
            worktree: WorktreeConfig {
                location_mode: WorktreeLocationMode::DedicatedRoot,
                dedicated_root: Some(tmp.path().join("worktrees")),
                include_patterns: vec!["local.toml".into()],
                ..WorktreeConfig::default()
            },
        })
        .unwrap();

        let s1 = mgr.acquire_slot(slot_req(&repo_a, "job-1")).unwrap();
        assert!(s1.provisioned.worktree_path.join("local.toml").is_file());
        let s2 = mgr.acquire_slot(slot_req(&repo_a, "job-2")).unwrap();
        assert!(matches!(mgr.acquire_slot(slot_req(&repo_a, "job-3")), Err(SwarmError::NoCapacity(_))));

        let s3 = mgr.acquire_slot(slot_req(&repo_b, "job-b1")).unwrap();
        assert_eq!(mgr.active_slot_count(), 3);
        assert!(matches!(mgr.acquire_slot(slot_req(&repo_b, "job-b2")), Err(SwarmError::NoCapacity(_))));

        // Mandatory dirty-worktree safety guard blocks SafeOnly removal and preserves files.
        let dirty_file = s1.provisioned.worktree_path.join("uncommitted.txt");
        fs::write(&dirty_file, "important work\n").unwrap();
        assert!(matches!(mgr.release_slot(&s1.slot_id, ReleasePolicy::SafeOnly), Err(SwarmError::InvalidRequest(_))));
        assert!(dirty_file.is_file() && mgr.active_slot_count() == 3);
        assert!(matches!(
            mgr.release_slot(&s1.slot_id, ReleasePolicy::ForceOverride { reason: " ".into() }),
            Err(SwarmError::InvalidRequest(_))
        ));

        mgr.release_slot(&s1.slot_id, ReleasePolicy::ForceOverride { reason: "operator discard".into() }).unwrap();
        assert!(!s1.provisioned.worktree_path.exists());
        mgr.release_slot(&s2.slot_id, ReleasePolicy::SafeOnly).unwrap();
        mgr.release_slot(&s3.slot_id, ReleasePolicy::SafeOnly).unwrap();
        assert_eq!(mgr.active_slot_count(), 0);
    }
}
