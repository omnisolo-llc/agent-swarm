//! Sandbox provider trait, tier policy and process wrapping.

use agent_swarm_core::{
    ProcessSpec, ProcessWrapper, Result, SandboxHandle, SandboxSpec, SandboxTier, SwarmError, encode_guest_env_stdin,
};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

/// Captured output of a one-off command executed inside a sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecOutput {
    /// Exit code (`-1` when killed by a signal).
    pub exit_code: i32,
    /// Captured stdout (lossy UTF-8).
    pub stdout: String,
    /// Captured stderr (lossy UTF-8).
    pub stderr: String,
}

/// Sends `SIGKILL` to a process group when dropped unless disarmed.
pub(crate) struct ProcessGroupGuard {
    pgid: Option<i32>,
}

impl ProcessGroupGuard {
    pub(crate) fn new(pid: Option<u32>) -> Self {
        let pgid = pid.and_then(|p| i32::try_from(p).ok()).filter(|&g| g > 1);
        Self { pgid }
    }

    pub(crate) fn disarm(&mut self) {
        self.pgid = None;
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        if let Some(pgid) = self.pgid.take() {
            // SAFETY: `pgid > 1` prevents signalling init or the caller's own (0) process group.
            unsafe {
                libc::killpg(pgid, libc::SIGKILL);
            }
        }
    }
}

/// Run a host-side spec with a cleared environment and capture its output.
pub async fn run_captured(spec: &ProcessSpec, timeout: Duration) -> Result<ExecOutput> {
    let stdin_payload =
        if spec.guest_env_stdin.is_empty() { None } else { Some(encode_guest_env_stdin(&spec.guest_env_stdin)?) };
    let mut cmd = tokio::process::Command::new(&spec.program);
    cmd.args(&spec.args)
        .env_clear()
        .envs(&spec.env)
        .stdin(if stdin_payload.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true);
    if let Some(cwd) = &spec.cwd {
        cmd.current_dir(cwd);
    }
    let mut child = cmd.spawn().map_err(|e| SwarmError::Sandbox(format!("failed to spawn `{}`: {e}", spec.program)))?;
    let mut child_guard = crate::process_utils::TrackedChildGuard::new(child.id());
    let mut pg_guard = ProcessGroupGuard::new(child.id());
    let io_and_wait = async {
        if let (Some(payload), Some(mut pipe)) = (stdin_payload, child.stdin.take()) {
            let _ = pipe.write_all(&payload).await;
            let _ = pipe.shutdown().await;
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

/// A pluggable execution sandbox backend.
#[async_trait]
pub trait SandboxProvider: Send + Sync + std::fmt::Debug {
    /// Isolation tier delivered by this provider.
    fn tier(&self) -> SandboxTier;
    /// Provider name (`local`, `docker`, `microvm`, `k8s`, ...).
    fn name(&self) -> &str;
    /// Create a sandbox.
    async fn create(&self, spec: &SandboxSpec) -> Result<SandboxHandle>;
    /// Translate an in-sandbox process spec into the host-executable spec.
    ///
    /// Implementations MUST start from the sandbox baseline environment so no
    /// host variable leaks into the agent.
    fn wrap_process(&self, handle: &SandboxHandle, spec: ProcessSpec) -> Result<ProcessSpec>;
    /// Execute a one-off command inside the sandbox.
    async fn exec(&self, handle: &SandboxHandle, spec: ProcessSpec, timeout: Duration) -> Result<ExecOutput> {
        let wrapped = self.wrap_process(handle, spec)?;
        run_captured(&wrapped, timeout).await
    }
    /// Deterministically reset per-session state (`HOME`, `TMPDIR`, `XDG_*`,
    /// scratch workspace) so a warm slot can host a new session with zero
    /// context bleed.
    async fn reset_slot(&self, handle: &SandboxHandle) -> Result<()>;
    /// Provision an isolated per-session directory scope (`HOME`, `TMPDIR`,
    /// `XDG_*`, `workdir`) inside an existing shared sandbox so concurrent
    /// sessions can run inside one warm MicroVM/container without cross-contamination.
    async fn prepare_session(&self, handle: &SandboxHandle, session_id: &str) -> Result<SandboxHandle> {
        let (scoped, dirs) = crate::env_guard::session_scoped_handle(handle, session_id)?;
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
    /// Clean up the isolated per-session directories inside a shared sandbox
    /// when a session closes or is evicted.
    async fn cleanup_session(&self, handle: &SandboxHandle, session_id: &str) -> Result<()> {
        let roots = crate::env_guard::session_cleanup_roots(handle, session_id)?;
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
    /// Pause (freeze) the sandbox.
    async fn pause(&self, _handle: &SandboxHandle) -> Result<()> {
        Err(SwarmError::Unsupported(format!("{} provider does not support pause", self.name())))
    }
    /// Resume a paused sandbox.
    async fn resume(&self, _handle: &SandboxHandle) -> Result<()> {
        Err(SwarmError::Unsupported(format!("{} provider does not support resume", self.name())))
    }
    /// Destroy the sandbox and release all resources.
    async fn destroy(&self, handle: &SandboxHandle) -> Result<()>;
    /// Remove sandboxes left behind by dead owners; returns the number reaped.
    async fn reap_orphans(&self) -> Result<usize>;
}

/// Fail-closed isolation tier policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierPolicy {
    /// Minimum tier for multi-tenant work (never below `Container`).
    pub multi_tenant_min: SandboxTier,
    /// Minimum tier for single-tenant work.
    pub single_tenant_min: SandboxTier,
}

impl Default for TierPolicy {
    fn default() -> Self {
        Self { multi_tenant_min: SandboxTier::Container, single_tenant_min: SandboxTier::LocalProcess }
    }
}

impl TierPolicy {
    /// Effective minimum tier for a request.
    pub fn required(&self, requested: SandboxTier, multi_tenant: bool) -> SandboxTier {
        let floor =
            if multi_tenant { self.multi_tenant_min.max(SandboxTier::Container) } else { self.single_tenant_min };
        requested.max(floor)
    }

    /// Reject `offered` unless it meets the requirement.
    pub fn check(&self, requested: SandboxTier, multi_tenant: bool, offered: SandboxTier) -> Result<()> {
        let required = self.required(requested, multi_tenant);
        if offered >= required { Ok(()) } else { Err(SwarmError::TierPolicyViolation { required, offered }) }
    }
}

/// Adapts a `(provider, handle)` pair to the core [`ProcessWrapper`] trait.
#[derive(Debug, Clone)]
pub struct SandboxProcessWrapper {
    provider: Arc<dyn SandboxProvider>,
    handle: SandboxHandle,
}

impl SandboxProcessWrapper {
    /// Create a wrapper.
    pub fn new(provider: Arc<dyn SandboxProvider>, handle: SandboxHandle) -> Self {
        Self { provider, handle }
    }
}

impl ProcessWrapper for SandboxProcessWrapper {
    fn wrap(&self, spec: ProcessSpec) -> Result<ProcessSpec> {
        self.provider.wrap_process(&self.handle, spec)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier_policy_is_fail_closed() {
        let p = TierPolicy::default();
        assert!(p.check(SandboxTier::LocalProcess, false, SandboxTier::LocalProcess).is_ok());
        let err = p.check(SandboxTier::LocalProcess, true, SandboxTier::OsSandbox).unwrap_err();
        assert!(matches!(err, SwarmError::TierPolicyViolation { required: SandboxTier::Container, .. }));
        assert!(p.check(SandboxTier::LocalProcess, true, SandboxTier::MicroVm).is_ok());
        assert!(p.check(SandboxTier::MicroVm, false, SandboxTier::Container).is_err());
        // Misconfigured lower multi-tenant floor is clamped back to Container.
        let weak = TierPolicy { multi_tenant_min: SandboxTier::LocalProcess, ..TierPolicy::default() };
        assert_eq!(weak.required(SandboxTier::LocalProcess, true), SandboxTier::Container);
    }
}
