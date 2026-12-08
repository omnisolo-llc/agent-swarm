//! Isolated git worktree path resolution and include-file safety validation.
//!
//! Pure, filesystem-independent planning logic shared across desktop agents,
//! orchestrators, and sandbox managers.

use crate::SwarmError;
use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};

/// Where isolated session worktrees are placed relative to the repository.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorktreeLocationMode {
    /// Sibling directory next to the repo (`../<repo>-wt-<session>`).
    #[default]
    Sibling,
    /// Hidden subdirectory inside the repo (`<repo>/.worktrees/<session>`).
    Subdirectory,
    /// Dedicated root directory configured by the caller.
    DedicatedRoot,
}

/// Optional git sparse-checkout strategy for large repositories.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SparseCheckoutMode {
    #[default]
    Disabled,
    Cone,
    NoCone,
}

/// Worktree provisioning configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorktreeConfig {
    /// Placement strategy.
    pub location_mode: WorktreeLocationMode,
    /// Base directory when `location_mode == WorktreeLocationMode::DedicatedRoot`.
    pub dedicated_root: Option<PathBuf>,
    /// Sparse checkout mode.
    pub sparse_mode: SparseCheckoutMode,
    /// Sparse checkout paths (used when `sparse_mode != Disabled`).
    #[serde(default)]
    pub sparse_paths: Vec<String>,
    /// Non-tracked workspace-relative files to copy into the new worktree.
    #[serde(default)]
    pub include_patterns: Vec<String>,
    /// Whether to clean up the worktree automatically when the session closes.
    #[serde(default = "default_true")]
    pub auto_cleanup_on_close: bool,
}

const fn default_true() -> bool {
    true
}

/// Record of a provisioned session worktree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvisionedWorktree {
    /// Session identifier owning this worktree.
    pub session_id: String,
    /// Absolute or normalized path to the provisioned worktree.
    pub worktree_path: PathBuf,
    /// Git branch checked out in the worktree.
    pub branch_name: String,
    /// Base commit/ref from which the worktree branched.
    pub base_ref: String,
    /// Creation timestamp (ms since Unix epoch).
    pub created_at_epoch_ms: u64,
    /// Workspace-relative non-sensitive files copied into the worktree.
    #[serde(default)]
    pub copied_includes: Vec<String>,
}

/// Sanitize a raw session id into a safe git branch / directory component.
#[must_use]
pub fn sanitize_worktree_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(64));
    let mut prev_dash = false;
    for ch in raw.trim().chars() {
        if out.len() >= 64 {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() { "session".to_owned() } else { out }
}

/// Resolve the target path for a new session worktree without touching disk.
pub fn resolve_worktree_path(repo_root: &Path, session_id: &str, cfg: &WorktreeConfig) -> Result<PathBuf, SwarmError> {
    if session_id.trim().is_empty() {
        return Err(SwarmError::InvalidRequest("session_id must not be empty".into()));
    }
    let slug = sanitize_worktree_component(session_id);
    match cfg.location_mode {
        WorktreeLocationMode::Sibling => {
            let parent = repo_root.parent().ok_or_else(|| {
                SwarmError::InvalidRequest(format!("repo root `{}` has no parent directory", repo_root.display()))
            })?;
            let repo_name = repo_root.file_name().and_then(|n| n.to_str()).filter(|n| !n.is_empty()).unwrap_or("repo");
            Ok(parent.join(format!("{repo_name}-wt-{slug}")))
        }
        WorktreeLocationMode::Subdirectory => Ok(repo_root.join(".worktrees").join(slug)),
        WorktreeLocationMode::DedicatedRoot => {
            let root = cfg.dedicated_root.as_ref().ok_or_else(|| {
                SwarmError::InvalidRequest("dedicated_root must be configured for DedicatedRoot mode".into())
            })?;
            Ok(root.join(slug))
        }
    }
}

/// Return `true` if `rel_path` targets sensitive credentials, private keys, or
/// `.git` internals that must never be copied via worktree include lists.
#[must_use]
pub fn is_sensitive_worktree_include(rel_path: &str) -> bool {
    let normalized = rel_path.replace('\\', "/");
    let lower = normalized.to_ascii_lowercase();
    for segment in lower.split('/') {
        if segment == ".git" || segment == ".ssh" || segment == ".aws" || segment == ".gnupg" {
            return true;
        }
        if segment == ".env"
            || (segment.starts_with(".env.") && !segment.ends_with(".example") && !segment.ends_with(".sample"))
        {
            return true;
        }
        if matches!(
            segment,
            "id_rsa"
                | "id_ed25519"
                | "id_ecdsa"
                | "id_dsa"
                | ".netrc"
                | ".npmrc"
                | ".pypirc"
                | "credentials"
                | "credentials.json"
                | "secrets.json"
                | "secrets.yaml"
                | "secrets.yml"
                | "service-account.json"
        ) {
            return true;
        }
        for ext in [".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".kdbx"] {
            if segment.ends_with(ext) {
                return true;
            }
        }
    }
    false
}

/// Validate a workspace-relative include path for copying into a fresh worktree.
///
/// Rejects empty paths, NUL bytes, absolute paths, `..` traversal components,
/// and sensitive credential/key paths ([`is_sensitive_worktree_include`]).
pub fn validate_worktree_include_path(rel_path: &str) -> Result<PathBuf, SwarmError> {
    let trimmed = rel_path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(SwarmError::InvalidRequest("invalid worktree include path".into()));
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return Err(SwarmError::InvalidRequest(format!("worktree include must be relative: `{trimmed}`")));
    }
    let path = Path::new(trimmed);
    let mut clean = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(SwarmError::InvalidRequest(format!(
                    "worktree include escapes workspace root: `{trimmed}`"
                )));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(SwarmError::InvalidRequest("worktree include path resolved empty".into()));
    }
    if is_sensitive_worktree_include(trimmed) {
        return Err(SwarmError::InvalidRequest(format!("worktree include rejected sensitive path: `{trimmed}`")));
    }
    Ok(clean)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_all_worktree_location_modes() {
        let repo = Path::new("/srv/repos/demo");
        let sibling = resolve_worktree_path(repo, "Session #42", &WorktreeConfig::default()).unwrap();
        assert_eq!(sibling, PathBuf::from("/srv/repos/demo-wt-session-42"));

        let sub = resolve_worktree_path(
            repo,
            "s-1",
            &WorktreeConfig { location_mode: WorktreeLocationMode::Subdirectory, ..WorktreeConfig::default() },
        )
        .unwrap();
        assert_eq!(sub, PathBuf::from("/srv/repos/demo/.worktrees/s-1"));

        let ded = resolve_worktree_path(
            repo,
            "s-1",
            &WorktreeConfig {
                location_mode: WorktreeLocationMode::DedicatedRoot,
                dedicated_root: Some(PathBuf::from("/var/tmp/wt")),
                ..WorktreeConfig::default()
            },
        )
        .unwrap();
        assert_eq!(ded, PathBuf::from("/var/tmp/wt/s-1"));
    }

    #[test]
    fn rejects_sensitive_and_escaping_includes() {
        for bad in [
            ".env",
            "config/.env.production",
            "certs/server.pem",
            "keys/id_ed25519",
            ".git/config",
            "../outside.txt",
            "/etc/passwd",
        ] {
            assert!(validate_worktree_include_path(bad).is_err(), "expected error for {bad}");
        }
        assert_eq!(validate_worktree_include_path(".env.example").unwrap(), PathBuf::from(".env.example"));
        assert_eq!(validate_worktree_include_path("config/local.toml").unwrap(), PathBuf::from("config/local.toml"));
    }
}
