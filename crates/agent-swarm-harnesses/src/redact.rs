//! Secret extraction, event/error/capsule scrubbing, and MCP env-indirection helpers for harnesses.

use agent_swarm_core::{LossReport, SessionCapsule, SwarmError, SwarmEventKind, collect_env_secrets};
use agent_swarm_sandbox::LeakRedactor;
use serde_json::Value;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;

/// [`fmt::Debug`] adapter for `mcp_servers` JSON descriptors that omits env and header values.
pub struct RedactedMcpList<'a>(pub &'a [Value]);

impl fmt::Debug for RedactedMcpList<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut list = f.debug_list();
        for server in self.0 {
            let name = server.get("name").and_then(Value::as_str).unwrap_or("<unnamed>");
            let kind = server.get("type").and_then(Value::as_str).unwrap_or("stdio");
            list.entry(&format!("{kind}:{name}"));
        }
        list.finish()
    }
}

/// Extract all credential/header/env values from ACP-shaped `mcp_servers` descriptors.
pub fn collect_mcp_secrets(values: &[Value]) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_val = |v: &str| {
        if v.is_empty() {
            return;
        }
        out.push(v.to_owned());
        if let Some((scheme, rest)) = v.split_once(' ')
            && matches!(scheme.to_ascii_lowercase().as_str(), "bearer" | "basic" | "token")
        {
            let token = rest.trim();
            if !token.is_empty() {
                out.push(token.to_owned());
            }
        }
    };
    for server in values {
        for key in ["env", "headers"] {
            match server.get(key) {
                Some(Value::Array(items)) => {
                    for item in items {
                        if let Some(v) = item.get("value").and_then(Value::as_str) {
                            push_val(v);
                        }
                    }
                }
                Some(Value::Object(map)) => {
                    for v in map.values() {
                        if let Some(s) = v.as_str() {
                            push_val(s);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    out
}

/// Allocate a deterministic valid POSIX env variable name for an MCP secret value,
/// storing `(var, val)` in `env_out` and returning `var`.
pub(crate) fn allocate_mcp_env_var(
    env_out: &mut BTreeMap<String, String>,
    server_idx: usize,
    kind: &str,
    raw_key: &str,
    value: String,
) -> String {
    let mut san: String =
        raw_key.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' }).collect();
    if san.is_empty() {
        san.push_str("VAR");
    }
    let base = format!("SWARM_MCP_{server_idx}_{kind}_{san}");
    let mut candidate = base.clone();
    let mut n = 2usize;
    while env_out.contains_key(&candidate) {
        candidate = format!("{base}_{n}");
        n += 1;
    }
    env_out.insert(candidate.clone(), value);
    candidate
}

/// Collect exact secrets from harness/session env maps plus MCP descriptors on top of `base`.
pub fn extend_redactor<'a, I>(base: &LeakRedactor, envs: I, mcp_servers: &[Value]) -> LeakRedactor
where
    I: IntoIterator<Item = &'a BTreeMap<String, String>>,
{
    let mut secrets = collect_mcp_secrets(mcp_servers);
    for env in envs {
        secrets.extend(collect_env_secrets(env));
    }
    base.with_secrets(secrets)
}

/// Scrub secrets from any [`SwarmError`] message variant.
pub fn scrub_error(redactor: &LeakRedactor, err: SwarmError) -> SwarmError {
    match err {
        SwarmError::NoCapacity(m) => SwarmError::NoCapacity(redactor.redact_owned(m)),
        SwarmError::Harness(m) => SwarmError::Harness(redactor.redact_owned(m)),
        SwarmError::Protocol(m) => SwarmError::Protocol(redactor.redact_owned(m)),
        SwarmError::Sandbox(m) => SwarmError::Sandbox(redactor.redact_owned(m)),
        SwarmError::EgressBlocked(m) => SwarmError::EgressBlocked(redactor.redact_owned(m)),
        SwarmError::Unsupported(m) => SwarmError::Unsupported(redactor.redact_owned(m)),
        SwarmError::InvalidRequest(m) => SwarmError::InvalidRequest(redactor.redact_owned(m)),
        SwarmError::Io(e) => {
            let msg = e.to_string();
            match redactor.redact_cow(&msg) {
                Cow::Borrowed(_) => SwarmError::Io(e),
                Cow::Owned(red) => SwarmError::Io(std::io::Error::new(e.kind(), red)),
            }
        }
        SwarmError::Serde(e) => {
            let msg = e.to_string();
            match redactor.redact_cow(&msg) {
                Cow::Borrowed(_) => SwarmError::Serde(e),
                Cow::Owned(red) => SwarmError::Protocol(red),
            }
        }
        other => other,
    }
}

/// Scrub secrets from any [`SwarmEventKind`] payload before publishing or storing.
pub fn scrub_event_kind(redactor: &LeakRedactor, kind: SwarmEventKind) -> SwarmEventKind {
    match kind {
        SwarmEventKind::AgentMessageChunk { text } => {
            SwarmEventKind::AgentMessageChunk { text: redactor.redact_owned(text) }
        }
        SwarmEventKind::AgentThoughtChunk { text } => {
            SwarmEventKind::AgentThoughtChunk { text: redactor.redact_owned(text) }
        }
        SwarmEventKind::ToolCall { id, title, status, kind, target } => SwarmEventKind::ToolCall {
            id: redactor.redact_owned(id),
            title: redactor.redact_owned(title),
            status: redactor.redact_owned(status),
            kind: kind.map(|k| redactor.redact_owned(k)),
            target: target.map(|t| redactor.redact_owned(t)),
        },
        SwarmEventKind::PermissionDecision { tool, decision, tool_call_id } => SwarmEventKind::PermissionDecision {
            tool: redactor.redact_owned(tool),
            decision: redactor.redact_owned(decision),
            tool_call_id: tool_call_id.map(|id| redactor.redact_owned(id)),
        },
        SwarmEventKind::QuotaRotated { from_slot, to_slot, reason } => {
            SwarmEventKind::QuotaRotated { from_slot, to_slot, reason: redactor.redact_owned(reason) }
        }
        SwarmEventKind::HarnessFallback { from, to, reason } => {
            SwarmEventKind::HarnessFallback { from, to, reason: redactor.redact_owned(reason) }
        }
        SwarmEventKind::CapsuleImported { report } => SwarmEventKind::CapsuleImported {
            report: LossReport {
                notes: report.notes.into_iter().map(|n| redactor.redact_owned(n)).collect(),
                ..report
            },
        },
        SwarmEventKind::Log { level, message } => {
            SwarmEventKind::Log { level, message: redactor.redact_owned(message) }
        }
        SwarmEventKind::Finished { status, error } => {
            SwarmEventKind::Finished { status, error: error.map(|e| redactor.redact_owned(e)) }
        }
        other => other,
    }
}

/// Scrub secrets from every textual field of a [`SessionCapsule`].
pub fn scrub_capsule(redactor: &LeakRedactor, mut capsule: SessionCapsule) -> SessionCapsule {
    for turn in &mut capsule.turns {
        turn.content = redactor.redact_owned(std::mem::take(&mut turn.content));
    }
    if let Some(s) = capsule.summary.take() {
        capsule.summary = Some(redactor.redact_owned(s));
    }
    if let Some(h) = capsule.native_handle.take() {
        capsule.native_handle = Some(redactor.redact_owned(h));
    }
    if let Some(w) = capsule.workspace_ref.take() {
        capsule.workspace_ref = Some(redactor.redact_owned(w));
    }
    for v in capsule.metadata.values_mut() {
        *v = redactor.redact_owned(std::mem::take(v));
    }
    capsule
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AcpV1Config, CodexConfig, SessionContext, custom::CustomCliConfig};
    use agent_swarm_core::{CapsuleTurn, FenceToken, HarnessKind, SessionId, TaskStatus, TurnRole};
    use agent_swarm_sandbox::redact::REDACTED;
    use serde_json::json;

    #[test]
    fn harness_configs_and_context_redact_debug_and_skip_serialize() {
        let canary = "sk-canary-harness-cfg-secret-1234";
        let mut acp = AcpV1Config::new("goose", ["acp"]);
        acp.env.insert("API_KEY".into(), canary.into());
        let mut codex = CodexConfig::new("codex");
        codex.env.insert("OPENAI_API_KEY".into(), canary.into());
        let mut custom = CustomCliConfig::one_shot("c", "sh", vec![]);
        custom.env.insert("TOKEN".into(), canary.into());
        let mut ctx = SessionContext::new(SessionId::new("s1"), "/work").with_env("OPENAI_API_KEY", canary);
        ctx.mcp_servers =
            vec![json!({"name": "fs", "command": "mcp-fs", "env": [{"name": "MCP_KEY", "value": canary}]})];

        for rendered in [
            format!("{acp:?}"),
            serde_json::to_string(&acp).unwrap(),
            format!("{codex:?}"),
            serde_json::to_string(&codex).unwrap(),
            format!("{custom:?}"),
            serde_json::to_string(&custom).unwrap(),
            format!("{ctx:?}"),
        ] {
            assert!(!rendered.contains(canary), "secret leaked in: {rendered}");
        }
        let red = ctx.effective_redactor(Some(&acp.env));
        assert!(red.contains_leak(canary));
    }

    #[test]
    fn effective_redactor_skips_non_secret_config_env_while_redacting_secrets_and_patterns() {
        let profile_dir = "/var/lib/auth/slot-1/profile";
        let secret_val = "canary-real-secret-value-9988";
        let mut ctx = SessionContext::new(SessionId::new("s-nonsecret"), "/work")
            .with_env("AGENT_AUTH_DIR", profile_dir)
            .with_env("API_SECRET", secret_val)
            .with_env("ACCIDENTAL_TOKEN", "sk-canary-token-pattern-1234567890");
        ctx.non_secret_env_keys.insert("AGENT_AUTH_DIR".into());
        ctx.non_secret_env_keys.insert("ACCIDENTAL_TOKEN".into());

        let red = ctx.effective_redactor(None);
        assert_eq!(red.redact(profile_dir), profile_dir, "non-secret config_env path must not be redacted");
        assert_eq!(red.redact(secret_val), REDACTED, "secret env value must still be redacted");
        assert_eq!(
            red.redact("sk-canary-token-pattern-1234567890"),
            REDACTED,
            "default token regex patterns must still redact even if key is marked non-secret"
        );
    }

    #[test]
    fn scrubbers_redact_errors_events_and_capsules() {
        let canary = "canary-secret-token-xyz789";
        let red = LeakRedactor::new([canary]);

        let err = scrub_error(&red, SwarmError::Harness(format!("failed with {canary}")));
        assert_eq!(err.to_string(), format!("harness error: failed with {REDACTED}"));

        let log = scrub_event_kind(&red, SwarmEventKind::Log { level: "warn".into(), message: canary.into() });
        assert_eq!(log, SwarmEventKind::Log { level: "warn".into(), message: REDACTED.into() });

        let fin = scrub_event_kind(
            &red,
            SwarmEventKind::Finished { status: TaskStatus::Failed, error: Some(format!("err {canary}")) },
        );
        assert_eq!(
            fin,
            SwarmEventKind::Finished { status: TaskStatus::Failed, error: Some(format!("err {REDACTED}")) }
        );

        let mut cap = SessionCapsule::new(SessionId::new("s"), HarnessKind::Codex, FenceToken(1));
        cap.turns.push(CapsuleTurn { role: TurnRole::Assistant, content: format!("key={canary}") });
        cap.summary = Some(format!("sum={canary}"));
        cap.workspace_ref = Some(format!("ws={canary}"));
        cap.metadata.insert("note".into(), format!("meta={canary}"));
        let clean = scrub_capsule(&red, cap);
        let serialized = serde_json::to_string(&clean).unwrap();
        assert!(!serialized.contains(canary));
        assert!(serialized.contains(REDACTED));
    }
}
