//! OpenCode CLI driver.
//!
//! OpenCode speaks the Agent Client Protocol over stdio when launched as
//! `opencode acp`, so this driver is a thin wrapper around
//! [`AcpV1Driver`] that reports [`HarnessKind::OpenCode`].

use crate::acp::{AcpV1Config, AcpV1Driver};
use crate::driver::{AgentHarnessDriver, ImportedSession, LiveSession, SessionContext};
use agent_swarm_core::{HarnessCapabilities, HarnessKind, Result, SessionCapsule};
use async_trait::async_trait;

/// Driver for OpenCode in ACP mode.
#[derive(Debug, Clone)]
pub struct OpenCodeDriver {
    inner: AcpV1Driver,
}

impl Default for OpenCodeDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl OpenCodeDriver {
    /// `opencode acp` resolved from the session `PATH`.
    pub fn new() -> Self {
        Self::with_config(Self::default_config())
    }

    /// Default command configuration (`opencode acp`).
    pub fn default_config() -> AcpV1Config {
        AcpV1Config::new("opencode", ["acp"]).with_name("opencode")
    }

    /// Custom command configuration (e.g. an absolute binary path).
    pub fn with_config(cfg: AcpV1Config) -> Self {
        Self { inner: AcpV1Driver::with_kind(cfg, HarnessKind::OpenCode) }
    }

    /// Configuration.
    pub fn config(&self) -> &AcpV1Config {
        self.inner.config()
    }
}

#[async_trait]
impl AgentHarnessDriver for OpenCodeDriver {
    fn kind(&self) -> HarnessKind {
        HarnessKind::OpenCode
    }

    fn capabilities(&self) -> HarnessCapabilities {
        self.inner.capabilities()
    }

    fn session_read_roots(&self, ctx: &SessionContext) -> Vec<String> {
        self.inner.session_read_roots(ctx)
    }

    fn allows_sandboxed_shell(&self, ctx: &SessionContext) -> bool {
        self.inner.allows_sandboxed_shell(ctx)
    }

    async fn start_session(&self, ctx: SessionContext) -> Result<Box<dyn LiveSession>> {
        self.inner.start_session(ctx).await
    }

    async fn resume_session(&self, ctx: SessionContext, native_handle: &str) -> Result<Box<dyn LiveSession>> {
        self.inner.resume_session(ctx, native_handle).await
    }

    async fn import_capsule(&self, ctx: SessionContext, capsule: &SessionCapsule) -> Result<ImportedSession> {
        self.inner.import_capsule(ctx, capsule).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_to_opencode_acp() {
        let d = OpenCodeDriver::default();
        assert_eq!(d.kind(), HarnessKind::OpenCode);
        assert_eq!(d.config().program, "opencode");
        assert_eq!(d.config().args, ["acp"]);
        assert!(d.capabilities().permission_requests);
    }
}
