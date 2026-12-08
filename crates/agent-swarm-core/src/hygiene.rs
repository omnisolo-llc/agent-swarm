//! Session filename & identifier hygiene filters.
//!
//! Many coding-agent CLIs store settings, OAuth tokens, MCP registries, and
//! history indexes alongside session transcripts inside the same directory.
//! These helpers filter out known non-session configuration stems before
//! indexing or presenting session lists.

/// Default vendor-neutral configuration file stems that are never live sessions.
pub const DEFAULT_NON_SESSION_STEMS: &[&str] = &[
    "settings",
    "settings.local",
    "config",
    "preferences",
    "credentials",
    "auth",
    "oauth-token",
    "oauth-tokens",
    "mcp",
    "mcp-config",
    "mcp-servers",
    "profiles",
    "accounts",
    "state",
    "metadata",
    "manifest",
    "lock",
    "history-index",
    "models",
    "model-cache",
    "permissions",
    "hooks",
    "extensions",
];

/// Default harness prefixes stripped when inspecting composite session ids
/// (`"<harness>-<stem>"`).
pub const DEFAULT_HARNESS_PREFIXES: &[&str] = &["codex-", "claude-", "opencode-", "goose-", "acp-"];

fn strip_known_ext(raw: &str) -> &str {
    for ext in [".jsonl", ".json", ".toml", ".yaml", ".yml"] {
        if raw.len() >= ext.len() && raw.as_bytes()[raw.len() - ext.len()..].eq_ignore_ascii_case(ext.as_bytes()) {
            return &raw[..raw.len() - ext.len()];
        }
    }
    raw
}

/// Return `true` when `raw_stem` matches a known non-session config file stem.
#[must_use]
pub fn is_non_session_config_stem(raw_stem: &str) -> bool {
    is_non_session_config_stem_with_extra(raw_stem, &[])
}

/// Return `true` when `raw_stem` matches either [`DEFAULT_NON_SESSION_STEMS`]
/// or any caller-supplied `extra_stems`.
#[must_use]
pub fn is_non_session_config_stem_with_extra(raw_stem: &str, extra_stems: &[&str]) -> bool {
    let stem = strip_known_ext(raw_stem.trim());
    if stem.is_empty() {
        return true;
    }
    DEFAULT_NON_SESSION_STEMS.iter().any(|s| s.eq_ignore_ascii_case(stem))
        || extra_stems.iter().any(|s| s.eq_ignore_ascii_case(stem))
}

/// Return `true` when `session_id` (optionally prefixed with a harness prefix
/// from [`DEFAULT_HARNESS_PREFIXES`]) represents a non-session configuration file.
#[must_use]
pub fn is_non_session_config_id(session_id: &str) -> bool {
    is_non_session_config_id_with_extras(session_id, &[], &[])
}

/// Extended variant of [`is_non_session_config_id`] allowing callers to supply
/// additional harness prefixes and non-session stems.
#[must_use]
pub fn is_non_session_config_id_with_extras(session_id: &str, extra_prefixes: &[&str], extra_stems: &[&str]) -> bool {
    let trimmed = session_id.trim();
    if is_non_session_config_stem_with_extra(trimmed, extra_stems) {
        return true;
    }
    for prefix in DEFAULT_HARNESS_PREFIXES.iter().chain(extra_prefixes.iter()) {
        if trimmed.len() >= prefix.len()
            && trimmed.is_char_boundary(prefix.len())
            && trimmed.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
        {
            let rest = &trimmed[prefix.len()..];
            if is_non_session_config_stem_with_extra(rest, extra_stems) {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_known_config_stems_and_prefixed_ids() {
        assert!(is_non_session_config_stem("settings.json"));
        assert!(is_non_session_config_stem("MCP-Servers.JSON"));
        assert!(is_non_session_config_id("codex-credentials"));
        assert!(is_non_session_config_id("claude-settings.local"));
        assert!(!is_non_session_config_id("codex-0195a3f0-1234-7000-8000-abcdef123456"));
        assert!(!is_non_session_config_stem("session-abc123"));
    }

    #[test]
    fn supports_caller_supplied_extra_prefixes_and_stems() {
        assert!(is_non_session_config_id_with_extras("customcli-oauth-cache", &["customcli-"], &["oauth-cache"],));
        assert!(is_non_session_config_id_with_extras("CustomCLI-OAuth-Cache.YAML", &["customcli-"], &["oauth-cache"],));
        assert!(is_non_session_config_stem("Settings.Local.TOML"));
        assert!(!is_non_session_config_id_with_extras("customcli-thread-42", &["customcli-"], &["oauth-cache"],));
    }
}
