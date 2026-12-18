//! Agent harness identity and capability descriptors.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;

/// Which agent or inference harness executes a task.
///
/// Serialized as a compact string: `acp_v1`, `codex`, `claude_code`,
/// `open_code`, `goose`, `direct_api`, or `custom:<name>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum HarnessKind {
    /// Any agent speaking Agent Client Protocol v1 (JSON-RPC 2.0 over stdio).
    AcpV1,
    /// Codex CLI (`codex exec --json` / `codex app-server`).
    Codex,
    /// Claude Code CLI (`claude -p --output-format stream-json`), BYOK only.
    ClaudeCode,
    /// OpenCode CLI (`opencode acp` / `opencode serve`).
    OpenCode,
    /// Goose CLI (ACP mode).
    Goose,
    /// Direct OpenAI-compatible HTTP API (`/v1/responses` & `/v1/chat/completions`).
    DirectApi,
    /// Operator-configured custom command template.
    Custom(String),
}

impl HarnessKind {
    /// Stable wire string.
    pub fn as_wire(&self) -> String {
        match self {
            HarnessKind::AcpV1 => "acp_v1".into(),
            HarnessKind::Codex => "codex".into(),
            HarnessKind::ClaudeCode => "claude_code".into(),
            HarnessKind::OpenCode => "open_code".into(),
            HarnessKind::Goose => "goose".into(),
            HarnessKind::DirectApi => "direct_api".into(),
            HarnessKind::Custom(name) => format!("custom:{name}"),
        }
    }
}

impl fmt::Display for HarnessKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.as_wire())
    }
}

impl FromStr for HarnessKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        match trimmed.to_ascii_lowercase().as_str() {
            "acp_v1" | "acp" | "acpv1" => Ok(HarnessKind::AcpV1),
            "codex" => Ok(HarnessKind::Codex),
            "claude_code" | "claude" | "claudecode" => Ok(HarnessKind::ClaudeCode),
            "open_code" | "opencode" => Ok(HarnessKind::OpenCode),
            "goose" => Ok(HarnessKind::Goose),
            "direct_api" | "direct-api" | "direct" | "openai_http" | "openai-http" | "openai" => {
                Ok(HarnessKind::DirectApi)
            }
            _ => {
                if let Some(name) = trimmed.strip_prefix("custom:") {
                    let name = name.trim();
                    if name.is_empty() {
                        return Err("custom harness name must not be empty".into());
                    }
                    Ok(HarnessKind::Custom(name.to_owned()))
                } else {
                    Err(format!("unknown harness kind `{trimmed}`"))
                }
            }
        }
    }
}

impl Serialize for HarnessKind {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.as_wire())
    }
}

impl<'de> Deserialize<'de> for HarnessKind {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

/// What a harness driver can do. Used by the load balancer's capability filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HarnessCapabilities {
    /// Emits incremental streaming chunks.
    pub streaming: bool,
    /// Supports resuming a native session by handle (e.g. `session/load`, `--resume`).
    pub native_resume: bool,
    /// Keeps one live process across multiple prompts (multi-turn in-process).
    pub persistent_process: bool,
    /// Supports cooperative in-band cancellation (e.g. `session/cancel`).
    pub cooperative_cancel: bool,
    /// Raises tool permission requests that a governance hook can answer.
    pub permission_requests: bool,
    /// Accepts MCP server configuration.
    pub mcp_servers: bool,
    /// Can import a capsule natively (history injection) instead of a prompt envelope.
    pub native_capsule_import: bool,
}

impl HarnessCapabilities {
    /// `true` when every capability flagged in `required` is also present in `self`.
    pub fn satisfies(&self, required: &HarnessCapabilities) -> bool {
        (!required.streaming || self.streaming)
            && (!required.native_resume || self.native_resume)
            && (!required.persistent_process || self.persistent_process)
            && (!required.cooperative_cancel || self.cooperative_cancel)
            && (!required.permission_requests || self.permission_requests)
            && (!required.mcp_servers || self.mcp_servers)
            && (!required.native_capsule_import || self.native_capsule_import)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn harness_kind_round_trips() {
        for k in [
            HarnessKind::AcpV1,
            HarnessKind::Codex,
            HarnessKind::ClaudeCode,
            HarnessKind::OpenCode,
            HarnessKind::Goose,
            HarnessKind::DirectApi,
            HarnessKind::Custom("echo".into()),
        ] {
            let json = serde_json::to_string(&k).unwrap();
            let back: HarnessKind = serde_json::from_str(&json).unwrap();
            assert_eq!(k, back);
        }
        assert_eq!("custom:echo".parse::<HarnessKind>().unwrap().as_wire(), "custom:echo");
        assert!("custom:".parse::<HarnessKind>().is_err());
        assert!("nope".parse::<HarnessKind>().is_err());
    }

    #[test]
    fn capabilities_satisfy() {
        let have = HarnessCapabilities { streaming: true, native_resume: true, ..Default::default() };
        let need = HarnessCapabilities { streaming: true, ..Default::default() };
        assert!(have.satisfies(&need));
        let need_mcp = HarnessCapabilities { mcp_servers: true, ..Default::default() };
        assert!(!have.satisfies(&need_mcp));
    }
}
