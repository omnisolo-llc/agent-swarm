//! OpenCode / Goose ACP-wrapper wiring tests.

use agent_swarm_core::{HarnessKind, SessionId};
use agent_swarm_harnesses::{
    AcpV1Config, AcpV1Driver, AgentHarnessDriver, HarnessRegistry, OpenCodeDriver, SessionContext,
};
use std::sync::Arc;

const MOCK: &str = env!("CARGO_BIN_EXE_agent-swarm-mock-agent");

fn mock_config() -> AcpV1Config {
    AcpV1Config::new(MOCK, ["--protocol", "acp"])
}

#[tokio::test]
async fn opencode_reports_its_kind_and_speaks_acp() {
    let dir = tempfile::tempdir().unwrap();
    let driver = OpenCodeDriver::with_config(mock_config());
    assert_eq!(driver.kind(), HarnessKind::OpenCode);
    let ctx = SessionContext::new(SessionId::random(), dir.path());
    let mut s = driver.start_session(ctx.clone()).await.unwrap();
    assert_eq!(s.kind(), HarnessKind::OpenCode);
    assert_eq!(s.prompt("remember plum").await.unwrap().text, "stored");
    let handle = s.native_handle().unwrap();
    let capsule = s.export_capsule().await.unwrap();
    assert_eq!(capsule.source_harness, HarnessKind::OpenCode);
    s.close().await.unwrap();

    let mut resumed = driver.resume_session(ctx, &handle).await.unwrap();
    assert_eq!(resumed.kind(), HarnessKind::OpenCode);
    assert_eq!(resumed.prompt("recall").await.unwrap().text, "memory=plum");
    resumed.close().await.unwrap();
}

#[tokio::test]
async fn goose_wrapper_and_registry() {
    let dir = tempfile::tempdir().unwrap();
    let goose = AcpV1Driver::goose_with(mock_config());
    let mut s = goose.start_session(SessionContext::new(SessionId::random(), dir.path())).await.unwrap();
    assert_eq!(s.kind(), HarnessKind::Goose);
    assert_eq!(s.prompt("hello").await.unwrap().text, "echo: hello");
    s.close().await.unwrap();

    let registry = HarnessRegistry::new()
        .with(Arc::new(OpenCodeDriver::new()))
        .with(Arc::new(AcpV1Driver::goose()))
        .with(Arc::new(AcpV1Driver::new(mock_config())));
    assert_eq!(registry.kinds(), [HarnessKind::AcpV1, HarnessKind::OpenCode, HarnessKind::Goose]);
    assert!(registry.capabilities(&HarnessKind::OpenCode).unwrap().cooperative_cancel);
}
