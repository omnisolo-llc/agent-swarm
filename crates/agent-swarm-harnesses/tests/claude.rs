//! Claude Code driver integration tests against the deterministic mock agent.

use agent_swarm_core::{HarnessKind, SessionId, SwarmError, SwarmEventKind, Usage};
use agent_swarm_harnesses::{AgentHarnessDriver, ClaudeCodeConfig, ClaudeCodeDriver, SessionContext};
use serde_json::json;
use std::path::Path;
use std::time::Duration;

const MOCK: &str = env!("CARGO_BIN_EXE_agent-swarm-mock-agent");

fn driver() -> ClaudeCodeDriver {
    ClaudeCodeDriver::new(
        ClaudeCodeConfig::new(MOCK).with_args(["--protocol", "claude"]).with_cancel_grace(Duration::from_millis(200)),
    )
}

fn ctx(dir: &Path) -> SessionContext {
    SessionContext::new(SessionId::random(), dir).with_env("PATH", "/usr/bin:/bin")
}

const EXPECTED_USAGE: Usage =
    Usage { input_tokens: 48, output_tokens: 12, cached_input_tokens: 40, cost_micro_usd: 12_500 };

#[tokio::test]
async fn stream_json_parse_resume_and_cost() {
    let dir = tempfile::tempdir().unwrap();
    let d = driver();
    assert_eq!(d.kind(), HarnessKind::ClaudeCode);
    let mut s = d.start_session(ctx(dir.path())).await.unwrap();
    let mut rx = s.events();

    let first = s.prompt("remember kiwi").await.unwrap();
    assert_eq!(first.text, "stored");
    assert_eq!(first.stop_reason, "end_turn");
    assert_eq!(first.usage, EXPECTED_USAGE);
    let sid = s.native_handle().expect("session id from system/init");
    assert!(sid.starts_with("claude-session-"));

    let second = s.prompt("recall").await.unwrap();
    assert_eq!(second.text, "memory=kiwi");
    assert_eq!(s.native_handle().as_deref(), Some(sid.as_str()));

    let events: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
    let chunks: String = events
        .iter()
        .filter_map(|e| match e {
            SwarmEventKind::AgentMessageChunk { text } => Some(text.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(chunks, "storedmemory=kiwi");
    assert!(
        events.iter().any(|e| matches!(e, SwarmEventKind::AgentThoughtChunk { text } if text == "considering: recall"))
    );
    assert!(events.iter().any(|e| matches!(e, SwarmEventKind::ToolCall { id, title, status, .. } if id == "toolu_1" && title == "Read" && status == "in_progress")));
    assert!(events.iter().any(
        |e| matches!(e, SwarmEventKind::ToolCall { title, status, .. } if title == "Read" && status == "completed")
    ));
    assert!(
        events.iter().any(|e| matches!(e, SwarmEventKind::UsageUpdate { usage } if usage.cost_micro_usd == 12_500))
    );
    s.close().await.unwrap();

    let mut resumed = d.resume_session(ctx(dir.path()), &sid).await.unwrap();
    assert_eq!(resumed.prompt("history").await.unwrap().text, "prompts=remember kiwi|recall");
}

#[tokio::test]
async fn byok_env_is_forwarded_only_from_context() {
    let dir = tempfile::tempdir().unwrap();
    let mut without = driver().start_session(ctx(dir.path())).await.unwrap();
    assert_eq!(without.prompt("key").await.unwrap().text, "key=unset");
    let mut with =
        driver().start_session(ctx(dir.path()).with_env("ANTHROPIC_API_KEY", "sk-test-operator-key")).await.unwrap();
    assert_eq!(with.prompt("key").await.unwrap().text, "key=set");
}

#[tokio::test]
async fn errors_are_typed() {
    let dir = tempfile::tempdir().unwrap();
    let d = driver();
    let mut s = d.start_session(ctx(dir.path())).await.unwrap();
    assert!(matches!(s.prompt("error").await.unwrap_err(), SwarmError::Harness(m) if m == "simulated failure"));
    let mut missing = d.resume_session(ctx(dir.path()), "claude-session-missing").await.unwrap();
    assert!(
        matches!(missing.prompt("recall").await.unwrap_err(), SwarmError::Harness(m) if m.contains("No conversation found"))
    );
    assert_eq!(missing.native_handle().as_deref(), Some("claude-session-missing"));

    let broken = ClaudeCodeDriver::new(ClaudeCodeConfig::new(MOCK).with_args(["--protocol", "nope"]));
    let mut b = broken.start_session(ctx(dir.path())).await.unwrap();
    assert!(matches!(b.prompt("hi").await.unwrap_err(), SwarmError::Harness(m) if m.contains("without a result")));
}

#[tokio::test]
async fn mcp_config_and_cancel() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = ctx(dir.path());
    c.mcp_servers = vec![
        json!({ "name": "files", "command": "mcp-files", "args": [] }),
        json!({ "type": "sse", "name": "events", "url": "https://mcp.example/e" }),
    ];
    let mut s = driver().start_session(c).await.unwrap();
    assert_eq!(s.prompt("mcp").await.unwrap().text, "mcp=events,files");

    let token = s.cancel_token();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        token.cancel();
    });
    assert!(matches!(s.prompt("sleep").await.unwrap_err(), SwarmError::Cancelled));
    assert!(!s.cancel_token().is_cancelled());
}
