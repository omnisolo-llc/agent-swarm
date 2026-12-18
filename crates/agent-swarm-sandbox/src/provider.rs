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
#[derive(Debug)]
pub struct ProcessGroupGuard {
    pgid: Option<i32>,
}

impl ProcessGroupGuard {
    /// Guard the process group for `pid` (ignored when `None` or `<= 1`).
    pub fn new(pid: Option<u32>) -> Self {
        let pgid = pid.and_then(|p| i32::try_from(p).ok()).filter(|&g| g > 1);
        Self { pgid }
    }

    /// Disarm the guard once the process group has been reaped.
    pub fn disarm(&mut self) {
        self.pgid = None;
    }

    /// Guarded process group id, if armed.
    pub fn pgid(&self) -> Option<i32> {
        self.pgid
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

/// Read at most `limit` bytes from `reader`, returning `(bytes, truncated)`.
pub(crate) async fn read_pipe_bounded<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    limit: usize,
) -> std::io::Result<(Vec<u8>, bool)> {
    use tokio::io::AsyncReadExt;
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    let mut truncated = false;
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        let remaining = limit.saturating_sub(out.len());
        if remaining == 0 {
            truncated = true;
            continue;
        }
        let take = n.min(remaining);
        out.extend_from_slice(&buf[..take]);
        if take < n {
            truncated = true;
        }
    }
    Ok((out, truncated))
}

/// Collect bounded stdout/stderr (each capped at [`crate::http_client::MAX_RESPONSE_BYTES`]),
/// concurrently write optional `stdin_payload`, and wait for exit under `timeout`.
pub(crate) async fn run_command_captured(
    mut child: tokio::process::Child,
    stdin_payload: Option<Vec<u8>>,
    timeout: Duration,
) -> Result<ExecOutput> {
    let mut child_guard = crate::process_utils::TrackedChildGuard::new(child.id());
    let mut pg_guard = ProcessGroupGuard::new(child.id());
    let cap = crate::http_client::MAX_RESPONSE_BYTES;
    let stdin_pipe = child.stdin.take();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let io_and_wait = async {
        let write_fut = async move {
            if let (Some(payload), Some(mut pipe)) = (stdin_payload, stdin_pipe) {
                let _ = pipe.write_all(&payload).await;
                let _ = pipe.shutdown().await;
            }
        };
        let out_fut = async move {
            match stdout_pipe {
                Some(p) => read_pipe_bounded(p, cap).await,
                None => Ok((Vec::new(), false)),
            }
        };
        let err_fut = async move {
            match stderr_pipe {
                Some(p) => read_pipe_bounded(p, cap).await,
                None => Ok((Vec::new(), false)),
            }
        };
        let ((), out_res, err_res) = tokio::join!(write_fut, out_fut, err_fut);
        let (stdout, out_trunc) = out_res?;
        let (stderr, err_trunc) = err_res?;
        let status = child.wait().await?;
        Ok::<_, std::io::Error>((status, stdout, out_trunc, stderr, err_trunc))
    };
    let (status, stdout, out_trunc, stderr, err_trunc) = tokio::time::timeout(timeout, io_and_wait)
        .await
        .map_err(|_| SwarmError::Timeout(u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX)))??;
    child_guard.disarm();
    pg_guard.disarm();
    let mut stdout_str = String::from_utf8_lossy(&stdout).into_owned();
    let mut stderr_str = String::from_utf8_lossy(&stderr).into_owned();
    if out_trunc {
        stdout_str.push_str("\n...[output truncated]");
    }
    if err_trunc {
        stderr_str.push_str("\n...[stderr truncated]");
    }
    Ok(ExecOutput { exit_code: status.code().unwrap_or(-1), stdout: stdout_str, stderr: stderr_str })
}

/// Run a host-side spec with a cleared environment and capture its bounded output.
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
    let child = cmd.spawn().map_err(|e| SwarmError::Sandbox(format!("failed to spawn `{}`: {e}", spec.program)))?;
    run_command_captured(child, stdin_payload, timeout).await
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
