//! Codex CLI driver integration tests against the deterministic mock agent.

use agent_swarm_core::{HarnessKind, SessionId, SwarmError, SwarmEventKind, Usage};
use agent_swarm_harnesses::{AgentHarnessDriver, CodexConfig, CodexDriver, SessionContext};
use serde_json::json;
use std::path::Path;
use std::time::Duration;

const MOCK: &str = env!("CARGO_BIN_EXE_agent-swarm-mock-agent");

fn driver() -> CodexDriver {
    CodexDriver::new(
        CodexConfig::new(MOCK).with_args(["--protocol", "codex"]).with_cancel_grace(Duration::from_millis(200)),
    )
}

fn ctx(dir: &Path) -> SessionContext {
    SessionContext::new(SessionId::random(), dir).with_env("PATH", "/usr/bin:/bin")
}

#[tokio::test]
async fn resumes_by_thread_id_and_parses_usage() {
    let dir = tempfile::tempdir().unwrap();
    let d = driver();
    assert_eq!(d.kind(), HarnessKind::Codex);
    assert!(d.capabilities().native_resume);
    let mut s = d.start_session(ctx(dir.path())).await.unwrap();
    assert_eq!(s.native_handle(), None);
    let mut rx = s.events();

    let first = s.prompt("remember kiwi").await.unwrap();
    assert_eq!(first.text, "stored");
    let thread = s.native_handle().expect("thread id after first turn");
    assert!(thread.starts_with("codex-thread-"));
    assert_eq!(first.usage, Usage { input_tokens: 100, output_tokens: 6, cached_input_tokens: 0, cost_micro_usd: 0 });

    let second = s.prompt("recall").await.unwrap();
    assert_eq!(second.text, "memory=kiwi");
    assert_eq!(s.native_handle().as_deref(), Some(thread.as_str()), "thread id is stable across resumed turns");
    assert_eq!(
        second.usage,
        Usage { input_tokens: 200, output_tokens: 11, cached_input_tokens: 100, cost_micro_usd: 0 }
    );

    let events: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();
    assert!(events.iter().any(|e| matches!(e, SwarmEventKind::AgentMessageChunk { text } if text == "memory=kiwi")));
    assert!(
        events.iter().any(|e| matches!(e, SwarmEventKind::AgentThoughtChunk { text } if text == "considering: recall"))
    );
    assert!(events.iter().any(|e| matches!(e, SwarmEventKind::ToolCall { title, status, .. } if title == "cat notes.txt" && status == "completed")));
    assert!(events.iter().any(|e| matches!(e, SwarmEventKind::UsageUpdate { usage } if usage.input_tokens == 200)));
    s.close().await.unwrap();

    // A fresh session on "another worker" resumes the same thread natively.
    let mut resumed = d.resume_session(ctx(dir.path()), &thread).await.unwrap();
    assert_eq!(resumed.prompt("history").await.unwrap().text, "prompts=remember kiwi|recall");
}

#[tokio::test]
async fn failures_are_typed() {
    let dir = tempfile::tempdir().unwrap();
    let d = driver();
    let mut s = d.start_session(ctx(dir.path())).await.unwrap();
    assert!(matches!(s.prompt("fail").await.unwrap_err(), SwarmError::Harness(m) if m == "boom"));
    assert!(matches!(s.prompt("quota").await.unwrap_err(), SwarmError::QuotaExhausted { .. }));

    let mut missing = d.resume_session(ctx(dir.path()), "codex-thread-missing").await.unwrap();
    assert!(
        matches!(missing.prompt("recall").await.unwrap_err(), SwarmError::Harness(m) if m.contains("thread not found"))
    );
    assert!(matches!(d.resume_session(ctx(dir.path()), "").await.err().unwrap(), SwarmError::InvalidRequest(_)));
}

#[tokio::test]
async fn model_and_mcp_flags_are_forwarded() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = ctx(dir.path());
    c.model = Some("gpt-test".into());
    c.mcp_servers = vec![
        json!({ "name": "files", "command": "mcp-files", "args": ["--ro"], "env": [{ "name": "K", "value": "v" }] }),
    ];
    let mut s = driver().start_session(c).await.unwrap();
    assert_eq!(s.prompt("model").await.unwrap().text, "model=gpt-test");
    assert_eq!(
        s.prompt("mcp").await.unwrap().text,
        "mcp=mcp_servers.files.command,mcp_servers.files.args,mcp_servers.files.env"
    );

    let mut bad = ctx(dir.path());
    bad.mcp_servers = vec![json!({ "name": "has space", "command": "x" })];
    assert!(matches!(driver().start_session(bad).await.err().unwrap(), SwarmError::InvalidRequest(_)));
}

#[tokio::test]
async fn cancel_terminates_turn_process() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = driver().start_session(ctx(dir.path())).await.unwrap();
    let token = s.cancel_token();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        token.cancel();
    });
    let started = std::time::Instant::now();
    assert!(matches!(s.prompt("sleep").await.unwrap_err(), SwarmError::Cancelled));
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(!s.cancel_token().is_cancelled());
    assert_eq!(s.prompt("remember again").await.unwrap().text, "stored");
}

#[tokio::test]
async fn codex_turn_records_tool_calls_names_and_web_searches() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = driver().start_session(ctx(dir.path())).await.unwrap();
    let out = s.prompt("codex-tool-trace").await.unwrap();
    assert_eq!(out.tool_calls_count, 3);
    assert_eq!(out.web_searches_count, 1);
    assert_eq!(out.tool_names, vec!["command_execution", "web_search", "docs/lookup"]);
    s.close().await.unwrap();
}
