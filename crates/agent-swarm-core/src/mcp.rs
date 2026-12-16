//! Generic MCP server specifications, fail-closed URL/prefix guards,
//! permission policy modes, and environment placeholder expansion.

use crate::error::{Result, SwarmError};
use crate::redact::RedactedMap;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use url::Url;

/// Maximum number of distinct tool names retained in [`crate::TaskResult::tool_names`].
pub const MAX_RECORDED_TOOL_NAMES: usize = 64;

/// Governance mode governing ACP `session/request_permission` decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionMode {
    /// Grant every permission request once (`allow_once`), preserving existing default behavior.
    #[default]
    AllowOnce,
    /// Only approve read-only ACP kinds (`read`, `search`, `fetch`, `think`) and MCP tools;
    /// deny shell/execute/write/edit/delete/move/patch and unknown tools fail-closed.
    ReadOnlyAndMcp,
    /// Same fail-closed read-only + MCP governance as [`Self::ReadOnlyAndMcp`], plus
    /// file writes/edits/patches/deletes strictly contained inside the session's own
    /// isolated `workdir` (auto-wiped between runs). Shell/execute tools and any writes
    /// outside `workdir` (including `additional_dirs` and read-only subpaths) are denied.
    WorkdirWriteAndMcp,
}

/// Transport configuration for an [`McpServerSpec`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum McpTransportSpec {
    /// Operator-configured local stdio MCP process (never accepted from untrusted callers).
    Stdio {
        /// Program path or binary name.
        command: String,
        /// CLI arguments.
        #[serde(default)]
        args: Vec<String>,
        /// Environment variables (redacted in `Debug`).
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        env: BTreeMap<String, String>,
    },
    /// Streamable HTTP MCP endpoint.
    Http {
        /// Endpoint URL (`http://` or `https://`).
        url: String,
        /// Optional HTTP request headers (redacted in `Debug`).
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        headers: BTreeMap<String, String>,
    },
    /// Legacy SSE HTTP MCP endpoint.
    Sse {
        /// Endpoint URL (`http://` or `https://`).
        url: String,
        /// Optional HTTP request headers (redacted in `Debug`).
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        headers: BTreeMap<String, String>,
    },
}

impl fmt::Debug for McpTransportSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stdio { command, args, env } => f
                .debug_struct("Stdio")
                .field("command", command)
                .field("args", args)
                .field("env", &RedactedMap(env))
                .finish(),
            Self::Http { url, headers } => {
                f.debug_struct("Http").field("url", url).field("headers", &RedactedMap(headers)).finish()
            }
            Self::Sse { url, headers } => {
                f.debug_struct("Sse").field("url", url).field("headers", &RedactedMap(headers)).finish()
            }
        }
    }
}

/// Configured or caller-requested MCP server descriptor.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServerSpec {
    /// Unique identifier (`[A-Za-z0-9_-]+`).
    pub name: String,
    /// Server transport and endpoint/command configuration.
    pub transport: McpTransportSpec,
}

impl fmt::Debug for McpServerSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpServerSpec").field("name", &self.name).field("transport", &self.transport).finish()
    }
}

impl McpServerSpec {
    /// Serialize into the ACP JSON descriptor shape accepted by `session/new`,
    /// `AcpV1Driver::parse_mcp_servers`, and `CodexDriver`.
    #[must_use]
    pub fn to_acp_json(&self) -> Value {
        let pairs = |map: &BTreeMap<String, String>| -> Vec<Value> {
            map.iter().map(|(k, v)| json!({ "name": k, "value": v })).collect()
        };
        match &self.transport {
            McpTransportSpec::Stdio { command, args, env } => json!({
                "name": self.name,
                "command": command,
                "args": args,
                "env": pairs(env),
            }),
            McpTransportSpec::Http { url, headers } => json!({
                "type": "http",
                "name": self.name,
                "url": url,
                "headers": pairs(headers),
            }),
            McpTransportSpec::Sse { url, headers } => json!({
                "type": "sse",
                "name": self.name,
                "url": url,
                "headers": pairs(headers),
            }),
        }
    }

    /// Collect secret header and environment values held by this descriptor for leak redaction.
    #[must_use]
    pub fn secret_values(&self) -> Vec<String> {
        let map = match &self.transport {
            McpTransportSpec::Stdio { env, .. } => env,
            McpTransportSpec::Http { headers, .. } | McpTransportSpec::Sse { headers, .. } => headers,
        };
        let mut out = Vec::new();
        for v in map.values() {
            if v.is_empty() {
                continue;
            }
            out.push(v.clone());
            if let Some((scheme, rest)) = v.split_once(' ')
                && matches!(scheme.to_ascii_lowercase().as_str(), "bearer" | "basic" | "token")
            {
                let token = rest.trim();
                if !token.is_empty() {
                    out.push(token.to_owned());
                }
            }
        }
        out
    }
}

/// Validate an MCP server identifier (`[A-Za-z0-9_-]+`, non-empty).
pub fn validate_mcp_server_name(name: &str) -> Result<()> {
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
        return Err(SwarmError::InvalidRequest(format!(
            "invalid MCP server name `{name}`; expected non-empty [A-Za-z0-9_-]+"
        )));
    }
    Ok(())
}

fn validate_header_kv(server_name: &str, key: &str, val: &str) -> Result<()> {
    if key.is_empty() || key.bytes().any(|b| b.is_ascii_control() || b == b' ' || b == b':') {
        return Err(SwarmError::InvalidRequest(format!(
            "MCP server `{server_name}` contains invalid header/env name `{key}`"
        )));
    }
    if val.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
        return Err(SwarmError::InvalidRequest(format!(
            "MCP server `{server_name}` header/env `{key}` contains control bytes"
        )));
    }
    Ok(())
}

fn validate_caller_header_name(server_name: &str, key: &str) -> Result<()> {
    if matches!(
        key.to_ascii_lowercase().as_str(),
        "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "keep-alive"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "upgrade"
            | "accept-encoding"
    ) {
        return Err(SwarmError::InvalidRequest(format!(
            "caller MCP server `{server_name}` cannot set restricted HTTP header `{key}`"
        )));
    }
    Ok(())
}

/// Validate an HTTP(S) MCP server URL or allowlist prefix, failing closed against
/// non-HTTP schemes, embedded userinfo, fragments, control chars, and `..` traversal.
pub fn validate_mcp_url(raw: &str) -> Result<Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed != raw
        || trimmed.chars().any(|c| c.is_control() || c.is_ascii_whitespace())
        || trimmed.contains('\\')
        || trimmed.contains('#')
    {
        return Err(SwarmError::InvalidRequest("invalid MCP server URL syntax".into()));
    }
    let parsed = Url::parse(trimmed).map_err(|e| SwarmError::InvalidRequest(format!("malformed MCP URL: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(SwarmError::InvalidRequest(format!(
            "unsupported MCP URL scheme `{}` (expected http or https)",
            parsed.scheme()
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SwarmError::InvalidRequest("MCP URL must not contain embedded userinfo".into()));
    }
    let Some(host) = parsed.host_str() else {
        return Err(SwarmError::InvalidRequest("MCP URL missing host".into()));
    };
    if host.is_empty() {
        return Err(SwarmError::InvalidRequest("MCP URL has empty host".into()));
    }
    let after_scheme = trimmed.split_once("://").map_or("", |(_, r)| r);
    let authority_part = after_scheme.split(['/', '?']).next().unwrap_or("");
    if authority_part.contains('@') {
        return Err(SwarmError::InvalidRequest("MCP URL authority must not contain `@`".into()));
    }
    let raw_path = after_scheme.split_once('/').map_or("", |(_, p)| p.split('?').next().unwrap_or(p));
    for seg in raw_path.split('/') {
        let lower = seg.to_ascii_lowercase();
        if seg == ".." || lower.contains("%2e%2e") || lower == ".%2e" || lower == "%2e." {
            return Err(SwarmError::InvalidRequest("MCP URL path must not contain `..` traversal".into()));
        }
    }
    Ok(parsed)
}

/// Check whether `candidate` matches `prefix_raw` on exact scheme, host, effective
/// port, and segment-aligned path boundary.
pub fn mcp_url_matches_prefix(candidate: &Url, prefix_raw: &str) -> Result<bool> {
    let prefix = validate_mcp_url(prefix_raw)?;
    if candidate.scheme() != prefix.scheme() {
        return Ok(false);
    }
    if candidate.host_str() != prefix.host_str() {
        return Ok(false);
    }
    if candidate.port_or_known_default() != prefix.port_or_known_default() {
        return Ok(false);
    }
    let pref_path = prefix.path().trim_end_matches('/');
    let cand_path = candidate.path();
    let path_ok = if pref_path.is_empty() {
        cand_path.starts_with('/')
    } else {
        cand_path == pref_path || cand_path.starts_with(&format!("{pref_path}/"))
    };
    if !path_ok {
        return Ok(false);
    }
    if let Some(pq) = prefix.query() {
        if candidate.query() != Some(pq) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Expand `${ENV_VAR}` placeholders (`[A-Z_][A-Z0-9_]*`) from `lookup`, failing
/// closed when a referenced variable is missing or contains CR/LF/NUL.
pub fn expand_env_placeholders(raw: &str, lookup: &dyn Fn(&str) -> Option<String>) -> Result<String> {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' && bytes.get(i + 1) == Some(&b'{') {
            if let Some(rel_end) = raw[i + 2..].find('}') {
                let key = &raw[i + 2..i + 2 + rel_end];
                let valid = !key.is_empty()
                    && key
                        .bytes()
                        .enumerate()
                        .all(|(idx, b)| b == b'_' || b.is_ascii_uppercase() || (idx > 0 && b.is_ascii_digit()));
                if valid {
                    let val = lookup(key).ok_or_else(|| {
                        SwarmError::InvalidRequest(format!("unresolved MCP header env placeholder `${{{key}}}`"))
                    })?;
                    if val.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
                        return Err(SwarmError::InvalidRequest(format!(
                            "MCP env placeholder `${{{key}}}` contains forbidden control bytes"
                        )));
                    }
                    out.push_str(&val);
                    i += rel_end + 3;
                    continue;
                }
            }
        }
        let ch = raw[i..].chars().next().unwrap_or_default();
        out.push(ch);
        i += ch.len_utf8();
    }
    Ok(out)
}

/// Validate and expand operator-configured `defaults`, validate caller-supplied `caller`
/// MCP servers against `allowed_prefixes`, reject caller overrides/Stdio/duplicates,
/// and return the combined list in deterministic order (`defaults` then `caller`).
pub fn validate_and_merge_mcp_servers(
    defaults: &[McpServerSpec],
    caller: &[McpServerSpec],
    allowed_prefixes: &[String],
    lookup_env: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<McpServerSpec>> {
    let mut seen_names: BTreeSet<String> = BTreeSet::new();
    let mut merged = Vec::with_capacity(defaults.len() + caller.len());

    for spec in defaults {
        validate_mcp_server_name(&spec.name)?;
        let key_lower = spec.name.to_ascii_lowercase();
        if !seen_names.insert(key_lower) {
            return Err(SwarmError::InvalidRequest(format!("duplicate default MCP server `{}`", spec.name)));
        }
        let expanded = expand_default_spec(spec, lookup_env)?;
        merged.push(expanded);
    }

    if caller.is_empty() {
        return Ok(merged);
    }
    if allowed_prefixes.is_empty() {
        return Err(SwarmError::InvalidRequest(
            "caller-supplied mcp_servers rejected: allowed_mcp_url_prefixes is empty".into(),
        ));
    }

    for spec in caller {
        validate_mcp_server_name(&spec.name)?;
        let key_lower = spec.name.to_ascii_lowercase();
        if !seen_names.insert(key_lower) {
            return Err(SwarmError::InvalidRequest(format!(
                "caller MCP server `{}` conflicts with an existing or default MCP server name",
                spec.name
            )));
        }
        match &spec.transport {
            McpTransportSpec::Stdio { .. } => {
                return Err(SwarmError::InvalidRequest(format!(
                    "caller MCP server `{}` cannot use stdio transport",
                    spec.name
                )));
            }
            McpTransportSpec::Http { url, headers } | McpTransportSpec::Sse { url, headers } => {
                let parsed = validate_mcp_url(url)?;
                let mut matched = false;
                for prefix in allowed_prefixes {
                    if mcp_url_matches_prefix(&parsed, prefix)? {
                        matched = true;
                        break;
                    }
                }
                if !matched {
                    return Err(SwarmError::InvalidRequest(format!(
                        "caller MCP server `{}` URL `{url}` is not permitted by allowed_mcp_url_prefixes",
                        spec.name
                    )));
                }
                for (k, v) in headers {
                    validate_header_kv(&spec.name, k, v)?;
                    validate_caller_header_name(&spec.name, k)?;
                }
                merged.push(spec.clone());
            }
        }
    }

    Ok(merged)
}

fn expand_default_spec(spec: &McpServerSpec, lookup_env: &dyn Fn(&str) -> Option<String>) -> Result<McpServerSpec> {
    let transport = match &spec.transport {
        McpTransportSpec::Stdio { command, args, env } => {
            if command.trim().is_empty() || command.contains('\0') {
                return Err(SwarmError::InvalidRequest(format!(
                    "default MCP server `{}` has empty command",
                    spec.name
                )));
            }
            let mut out_env = BTreeMap::new();
            for (k, v) in env {
                let exp = expand_env_placeholders(v, lookup_env)?;
                validate_header_kv(&spec.name, k, &exp)?;
                out_env.insert(k.clone(), exp);
            }
            McpTransportSpec::Stdio { command: command.clone(), args: args.clone(), env: out_env }
        }
        McpTransportSpec::Http { url, headers } => {
            let _ = validate_mcp_url(url)?;
            let mut out_headers = BTreeMap::new();
            for (k, v) in headers {
                let exp = expand_env_placeholders(v, lookup_env)?;
                validate_header_kv(&spec.name, k, &exp)?;
                out_headers.insert(k.clone(), exp);
            }
            McpTransportSpec::Http { url: url.clone(), headers: out_headers }
        }
        McpTransportSpec::Sse { url, headers } => {
            let _ = validate_mcp_url(url)?;
            let mut out_headers = BTreeMap::new();
            for (k, v) in headers {
                let exp = expand_env_placeholders(v, lookup_env)?;
                validate_header_kv(&spec.name, k, &exp)?;
                out_headers.insert(k.clone(), exp);
            }
            McpTransportSpec::Sse { url: url.clone(), headers: out_headers }
        }
    };
    Ok(McpServerSpec { name: spec.name.clone(), transport })
}
