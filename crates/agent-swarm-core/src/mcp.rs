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

/// Runtime permission parameters rendered into an agent-facing instruction block
/// at session start so the agent knows its exact sandbox boundaries upfront.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PermissionInstructionContext {
    /// Session working directory as seen by the agent.
    pub workdir: String,
    /// Additional read-only directories/subpaths allowed for read/search tools.
    pub read_only_dirs: Vec<String>,
    /// Configured MCP server names authorized for this session.
    pub mcp_servers: Vec<String>,
    /// Whether the active driver enforces restricted modes via an OS-level
    /// filesystem sandbox (e.g. Codex `--sandbox read-only` / `workspace-write`)
    /// where sandboxed shell commands remain available, rather than per-tool ACP
    /// hooks that deny all shell execution.
    pub allow_sandboxed_shell: bool,
}

fn is_forbidden_web_v4(ip: std::net::Ipv4Addr) -> bool {
    let o = ip.octets();
    matches!(o, [0, ..] | [10, ..] | [127, ..] | [169, 254, ..] | [192, 0, 0, _] | [192, 168, ..] | [224..=255, ..])
        || (o[0] == 100 && (o[1] & 0xC0) == 64)
        || (o[0] == 172 && (o[1] & 0xF0) == 16)
        || (o[0] == 198 && (o[1] & 0xFE) == 18)
}

fn is_forbidden_web_ip(ip: std::net::IpAddr) -> bool {
    match ip.to_canonical() {
        std::net::IpAddr::V4(v4) => is_forbidden_web_v4(v4),
        std::net::IpAddr::V6(v6) => {
            let s = v6.segments();
            if v6.is_unspecified()
                || v6.is_loopback()
                || (s[0] & 0xFE00) == 0xFC00
                || (s[0] & 0xFFC0) == 0xFE80
                || (s[0] & 0xFFC0) == 0xFEC0
                || (s[0] & 0xFF00) == 0xFF00
            {
                return true;
            }
            let emb = |hi: u16, lo: u16| std::net::Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo));
            if (s[0] == 0x64 && s[1] == 0xFF9B && s[2..6].iter().all(|&x| x == 0)) || s[..6].iter().all(|&x| x == 0) {
                return is_forbidden_web_v4(emb(s[6], s[7]));
            }
            if s[0] == 0x2002 {
                return is_forbidden_web_v4(emb(s[1], s[2]));
            }
            false
        }
    }
}

fn is_forbidden_web_host(host: &str) -> bool {
    let bare = host.trim().trim_matches(['[', ']']).trim_end_matches('.').to_ascii_lowercase();
    if bare.is_empty() {
        return true;
    }
    if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
        return is_forbidden_web_ip(ip);
    }
    if bare == "localhost"
        || bare.ends_with(".localhost")
        || bare == "metadata"
        || bare == "instance-data"
        || bare.ends_with(".internal")
        || bare.ends_with(".local")
        || bare.ends_with(".localdomain")
        || bare.ends_with(".home.arpa")
        || bare.ends_with(".invalid")
    {
        return true;
    }
    // Reject single-label hosts (including integer/hex/octal IPv4 encodings).
    !bare.contains('.')
}

/// Validate a URL targeted by a built-in web-fetch / URL-reader tool.
///
/// Permits strictly `http://` and `https://` URLs with a non-empty public host
/// (rejecting loopback, private, link-local/IMDS, reserved IPs, metadata/internal
/// hostnames, and single-label hosts), zero embedded userinfo credentials
/// (`user:pass@`), zero whitespace/control chars, and zero shell metacharacters.
///
/// Callers performing network fetches must still enforce connect-time DNS/IP
/// validation against DNS rebinding.
#[must_use]
pub fn validate_web_fetch_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
        || trimmed.contains(['|', ';', '`', '<', '>', '\\', '$', '!', '\'', '"'])
        || trimmed.contains("&&")
    {
        return false;
    }
    // Permit single `&` strictly as a query-parameter separator after `?`.
    let before_query = trimmed.split_once('?').map_or(trimmed, |(left, _)| left);
    if before_query.contains('&') {
        return false;
    }
    let Ok(parsed) = Url::parse(trimmed) else {
        return false;
    };
    matches!(parsed.scheme(), "http" | "https")
        && parsed.port() != Some(0)
        && parsed.host_str().is_some_and(|h| !is_forbidden_web_host(h))
        && parsed.username().is_empty()
        && parsed.password().is_none()
}

fn sanitize_instruction_item(raw: &str) -> String {
    raw.chars().map(|c| if c.is_control() { ' ' } else { c }).collect::<String>().trim().to_owned()
}

fn normalize_instruction_path(raw: &str) -> String {
    let cleaned = sanitize_instruction_item(raw);
    if cleaned.len() > 1 {
        let stripped = cleaned.trim_end_matches('/');
        if stripped.is_empty() { "/".to_owned() } else { stripped.to_owned() }
    } else {
        cleaned
    }
}

fn dedup_instruction_items<'a>(
    items: impl IntoIterator<Item = &'a str>,
    exclude: Option<&str>,
    normalize_paths: bool,
) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for item in items {
        let cleaned = if normalize_paths { normalize_instruction_path(item) } else { sanitize_instruction_item(item) };
        if cleaned.is_empty() || exclude == Some(cleaned.as_str()) {
            continue;
        }
        if seen.insert(cleaned.clone()) {
            out.push(cleaned);
        }
    }
    out
}

impl PermissionMode {
    /// Canonical snake_case wire label of this permission mode.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AllowOnce => "allow_once",
            Self::ReadOnlyAndMcp => "read_only_and_mcp",
            Self::WorkdirWriteAndMcp => "workdir_write_and_mcp",
        }
    }

    /// Render clear, deterministic agent-facing runtime permission instructions
    /// describing allowed and denied tools, directories, and MCP servers under this mode.
    ///
    /// Returns `None` for permissive [`Self::AllowOnce`] so default unconstrained
    /// sessions receive caller prompts verbatim.
    #[must_use]
    pub fn render_instructions(self, ctx: &PermissionInstructionContext) -> Option<String> {
        let raw_wd = normalize_instruction_path(&ctx.workdir);
        let workdir = if raw_wd.is_empty() { ".".to_owned() } else { raw_wd };
        let read_only_dirs =
            dedup_instruction_items(ctx.read_only_dirs.iter().map(String::as_str), Some(&workdir), true);
        let mcp_servers = dedup_instruction_items(ctx.mcp_servers.iter().map(String::as_str), None, false);
        let mcp_summary = if mcp_servers.is_empty() {
            "none".to_owned()
        } else {
            mcp_servers.iter().map(|s| format!("`{s}`")).collect::<Vec<_>>().join(", ")
        };

        let mut lines = Vec::new();
        match self {
            Self::AllowOnce => return None,
            Self::ReadOnlyAndMcp => {
                lines.push("[agent-swarm runtime permissions]".to_owned());
                lines.push(format!("Permission mode: `{}` (enforced fail-closed by the runtime).", self.as_str()));
                lines.push(format!("Session working directory (read-only): `{workdir}`"));
                if !read_only_dirs.is_empty() {
                    let dirs = read_only_dirs.iter().map(|d| format!("`{d}`")).collect::<Vec<_>>().join(", ");
                    lines.push(format!("Additional read-only directories: {dirs}"));
                }
                lines.push(format!("Authorized MCP servers: {mcp_summary}"));
                lines.push("Allowed:".to_owned());
                lines.push(format!(
                    "- Read-only file and local search tools strictly inside `{workdir}`{}.",
                    if read_only_dirs.is_empty() {
                        String::new()
                    } else {
                        " and the additional read-only directories listed above".to_owned()
                    }
                ));
                if ctx.allow_sandboxed_shell {
                    lines.push(format!(
                        "- Read-only sandboxed commands enforced by the OS `read-only` sandbox inside `{workdir}`."
                    ));
                }
                lines.push(
                    "- Built-in web search and URL reader/fetch tools (`http://` / `https://` URLs only), when provided by your harness.".to_owned(),
                );
                lines.push("- Tools belonging to the authorized MCP servers listed above.".to_owned());
                lines.push("Denied (automatically rejected):".to_owned());
                lines.push(format!(
                    "- ALL file writes, edits, patches, moves, and deletes anywhere (including inside `{workdir}` and all read-only directories)."
                ));
                if !ctx.allow_sandboxed_shell {
                    lines.push(
                        "- ALL shell, terminal, and command execution tools (`bash`, `sh`, `run_command`, `execute`, `curl`, `wget`, etc.).".to_owned(),
                    );
                }
                lines.push(
                    "- Reading files outside the allowed directories above (including symlink escapes and credential/auth paths).".to_owned(),
                );
                if ctx.allow_sandboxed_shell {
                    lines.push(format!(
                        "Guidance: The OS `read-only` sandbox blocks all writes anywhere; use read-only inspection, web search, and authorized MCP tools within `{workdir}`."
                    ));
                } else {
                    lines.push(
                        "Guidance: Do not attempt shell commands or file writes; use the allowed read, web search/fetch, and MCP tools directly.".to_owned(),
                    );
                }
                lines.push("[end of runtime permissions]".to_owned());
            }
            Self::WorkdirWriteAndMcp => {
                lines.push("[agent-swarm runtime permissions]".to_owned());
                lines.push(format!("Permission mode: `{}` (enforced fail-closed by the runtime).", self.as_str()));
                lines.push(format!(
                    "Writable session scratch directory (`workdir`): `{workdir}` (isolated per session; automatically wiped between runs/sessions)."
                ));
                if !read_only_dirs.is_empty() {
                    let dirs = read_only_dirs.iter().map(|d| format!("`{d}`")).collect::<Vec<_>>().join(", ");
                    lines.push(format!("Additional read-only directories (NEVER writable): {dirs}"));
                }
                lines.push(format!("Authorized MCP servers: {mcp_summary}"));
                lines.push("Allowed:".to_owned());
                lines.push(format!(
                    "- Reading, writing, editing, patching, moving, and deleting files strictly inside `{workdir}` (use this ephemeral directory for temporary working files; do not delete `{workdir}` itself)."
                ));
                lines.push(format!(
                    "- Read-only file and local search tools inside `{workdir}`{}.",
                    if read_only_dirs.is_empty() {
                        String::new()
                    } else {
                        " and the additional read-only directories listed above".to_owned()
                    }
                ));
                if ctx.allow_sandboxed_shell {
                    lines.push(format!(
                        "- Sandboxed commands enforced by the OS `workspace-write` sandbox with writes restricted strictly to `{workdir}`."
                    ));
                }
                lines.push(
                    "- Built-in web search and URL reader/fetch tools (`http://` / `https://` URLs only), when provided by your harness.".to_owned(),
                );
                lines.push("- Tools belonging to the authorized MCP servers listed above.".to_owned());
                lines.push("Denied (automatically rejected):".to_owned());
                lines.push(format!(
                    "- ALL file writes, edits, patches, moves, or deletes outside `{workdir}` — including inside additional read-only directories, parent paths (`..`), symlinks resolving outside `{workdir}`, and credential/auth paths."
                ));
                if !ctx.allow_sandboxed_shell {
                    lines.push(
                        "- ALL shell, terminal, and command execution tools (`bash`, `sh`, `run_command`, `execute`, `curl`, `wget`, etc.).".to_owned(),
                    );
                }
                lines.push(format!(
                    "- Reading files outside `{workdir}`{}.",
                    if read_only_dirs.is_empty() {
                        String::new()
                    } else {
                        " and the additional read-only directories listed above".to_owned()
                    }
                ));
                if ctx.allow_sandboxed_shell {
                    lines.push(format!(
                        "Guidance: The OS `workspace-write` sandbox blocks writes outside `{workdir}`. Put any temporary scratch files strictly inside `{workdir}` and expect them to be wiped after the session ends."
                    ));
                } else {
                    lines.push(format!(
                        "Guidance: Do not attempt shell commands or writes outside `{workdir}`. Put any temporary scratch files strictly inside `{workdir}` and expect them to be wiped after the session ends."
                    ));
                }
                lines.push("[end of runtime permissions]".to_owned());
            }
        }
        Some(lines.join("\n"))
    }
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
        /// Environment variables (omitted on serialize and redacted in `Debug`).
        #[serde(default, skip_serializing)]
        env: BTreeMap<String, String>,
    },
    /// Streamable HTTP MCP endpoint.
    Http {
        /// Endpoint URL (`http://` or `https://`).
        url: String,
        /// Optional HTTP request headers (omitted on serialize and redacted in `Debug`).
        #[serde(default, skip_serializing)]
        headers: BTreeMap<String, String>,
    },
    /// Legacy SSE HTTP MCP endpoint.
    Sse {
        /// Endpoint URL (`http://` or `https://`).
        url: String,
        /// Optional HTTP request headers (omitted on serialize and redacted in `Debug`).
        #[serde(default, skip_serializing)]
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

fn validate_header_kv(server_name: &str, key: &str, val: &str, is_http_header: bool) -> Result<()> {
    if key.is_empty() || key.bytes().any(|b| b.is_ascii_control() || b == b' ' || b == b':') {
        return Err(SwarmError::InvalidRequest(format!(
            "MCP server `{server_name}` contains invalid header/env name `{key}`"
        )));
    }
    let bad_val = if is_http_header {
        val.bytes().any(|b| (b.is_ascii_control() && b != b'\t') || b == 0x7f || !b.is_ascii())
    } else {
        val.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0))
    };
    if bad_val {
        return Err(SwarmError::InvalidRequest(format!(
            "MCP server `{server_name}` header/env `{key}` contains invalid control bytes"
        )));
    }
    Ok(())
}

fn validate_caller_header_name(server_name: &str, key: &str) -> Result<()> {
    let lower = key.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "keep-alive"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "upgrade"
            | "accept-encoding"
            | "forwarded"
            | "x-real-ip"
    ) || lower.starts_with("x-forwarded-")
    {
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
                    validate_header_kv(&spec.name, k, v, true)?;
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
                validate_header_kv(&spec.name, k, &exp, false)?;
                out_env.insert(k.clone(), exp);
            }
            McpTransportSpec::Stdio { command: command.clone(), args: args.clone(), env: out_env }
        }
        McpTransportSpec::Http { url, headers } => {
            let _ = validate_mcp_url(url)?;
            let mut out_headers = BTreeMap::new();
            for (k, v) in headers {
                let exp = expand_env_placeholders(v, lookup_env)?;
                validate_header_kv(&spec.name, k, &exp, true)?;
                out_headers.insert(k.clone(), exp);
            }
            McpTransportSpec::Http { url: url.clone(), headers: out_headers }
        }
        McpTransportSpec::Sse { url, headers } => {
            let _ = validate_mcp_url(url)?;
            let mut out_headers = BTreeMap::new();
            for (k, v) in headers {
                let exp = expand_env_placeholders(v, lookup_env)?;
                validate_header_kv(&spec.name, k, &exp, true)?;
                out_headers.insert(k.clone(), exp);
            }
            McpTransportSpec::Sse { url: url.clone(), headers: out_headers }
        }
    };
    Ok(McpServerSpec { name: spec.name.clone(), transport })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permission_mode_as_str_matches_wire_names() {
        assert_eq!(PermissionMode::AllowOnce.as_str(), "allow_once");
        assert_eq!(PermissionMode::ReadOnlyAndMcp.as_str(), "read_only_and_mcp");
        assert_eq!(PermissionMode::WorkdirWriteAndMcp.as_str(), "workdir_write_and_mcp");
    }

    #[test]
    fn allow_once_renders_no_restriction_instructions() {
        let ctx = PermissionInstructionContext {
            workdir: "/var/lib/swarm/work".into(),
            read_only_dirs: vec!["/opt/skills".into()],
            mcp_servers: vec!["docs".into()],
            ..PermissionInstructionContext::default()
        };
        assert!(PermissionMode::AllowOnce.render_instructions(&ctx).is_none());
    }

    #[test]
    fn read_only_and_mcp_renders_clear_permissions_and_dedups() {
        let ctx = PermissionInstructionContext {
            workdir: "/var/lib/swarm/work/".into(),
            read_only_dirs: vec![
                "/var/lib/swarm/work".into(),
                "/var/lib/swarm/work/".into(),
                "/opt/skills/".into(),
                "/opt/skills".into(),
                "  /opt/ref\nignored  ".into(),
            ],
            mcp_servers: vec!["docs".into(), "docs".into(), "catalog".into()],
            ..PermissionInstructionContext::default()
        };
        let rendered = PermissionMode::ReadOnlyAndMcp.render_instructions(&ctx).expect("must render");
        assert!(rendered.starts_with("[agent-swarm runtime permissions]\n"));
        assert!(rendered.ends_with("\n[end of runtime permissions]"));
        assert!(rendered.contains("Permission mode: `read_only_and_mcp`"));
        assert!(rendered.contains("Session working directory (read-only): `/var/lib/swarm/work`"));
        assert!(rendered.contains("Additional read-only directories: `/opt/skills`, `/opt/ref ignored`"));
        assert!(rendered.contains("Authorized MCP servers: `docs`, `catalog`"));
        assert!(rendered.contains("ALL file writes, edits, patches, moves, and deletes anywhere"));
        assert!(rendered.contains("ALL shell, terminal, and command execution tools"));
        assert!(rendered.contains("Built-in web search and URL reader/fetch tools"));
        assert!(!rendered.contains("`/opt/ref\nignored`"), "control chars must be sanitized");
    }

    #[test]
    fn workdir_write_and_mcp_renders_writable_scratch_and_denies_outside() {
        let ctx = PermissionInstructionContext {
            workdir: "/var/lib/swarm/sessions/s1/work".into(),
            read_only_dirs: vec!["/var/lib/swarm/sessions/s1/work/".into(), "/opt/skills".into()],
            mcp_servers: Vec::new(),
            ..PermissionInstructionContext::default()
        };
        let rendered = PermissionMode::WorkdirWriteAndMcp.render_instructions(&ctx).expect("must render");
        assert!(rendered.contains("Permission mode: `workdir_write_and_mcp`"));
        assert!(rendered.contains("Writable session scratch directory (`workdir`): `/var/lib/swarm/sessions/s1/work`"));
        assert!(rendered.contains("automatically wiped between runs/sessions"));
        assert!(rendered.contains("Additional read-only directories (NEVER writable): `/opt/skills`"));
        assert!(
            !rendered.contains("NEVER writable): `/var/lib/swarm/sessions/s1/work"),
            "trailing-slash workdir must not contradict writable scratch:\n{rendered}"
        );
        assert!(rendered.contains("Authorized MCP servers: none"));
        assert!(rendered.contains("strictly inside `/var/lib/swarm/sessions/s1/work`"));
        assert!(rendered.contains("outside `/var/lib/swarm/sessions/s1/work`"));
        assert!(rendered.contains("ALL shell, terminal, and command execution tools"));
        assert!(!rendered.contains("{workdir}"), "unexpanded placeholder leaked:\n{rendered}");
    }

    #[test]
    fn os_sandbox_mode_renders_accurate_sandboxed_shell_instructions() {
        let ctx = PermissionInstructionContext {
            workdir: "/var/lib/swarm/work".into(),
            read_only_dirs: Vec::new(),
            mcp_servers: vec!["docs".into()],
            allow_sandboxed_shell: true,
        };
        let ro = PermissionMode::ReadOnlyAndMcp.render_instructions(&ctx).expect("must render");
        assert!(ro.contains("OS `read-only` sandbox"));
        assert!(!ro.contains("ALL shell, terminal, and command execution tools"));
        let wd = PermissionMode::WorkdirWriteAndMcp.render_instructions(&ctx).expect("must render");
        assert!(wd.contains("OS `workspace-write` sandbox"));
        assert!(!wd.contains("ALL shell, terminal, and command execution tools"));
    }

    #[test]
    fn validate_web_fetch_url_accepts_safe_http_and_rejects_malformed_or_unsafe() {
        for good in [
            "https://example.com",
            "https://example.com/write/doc?a=1&b=2#sec",
            "http://docs.example.com:8080/edit/guide",
            "https://sub.example.com/path/(v1)/item",
        ] {
            assert!(validate_web_fetch_url(good), "expected valid URL: {good}");
        }
        for bad in [
            "",
            "   ",
            "https://",
            "https:///",
            "http:///",
            "file:///etc/passwd",
            "ftp://example.com/file",
            "data:text/plain,hello",
            "javascript:alert(1)",
            "https://user:pass@example.com/secret",
            "https://user@example.com/secret",
            "https://example.com/a|id",
            "https://example.com/a | cat /etc/passwd",
            "https://example.com/a;rm -rf /",
            "https://example.com/a>out",
            "https://example.com/a<in",
            "https://example.com/a$(id)",
            "https://example.com/a`id`",
            "https://example.com/a&&id",
            "https://example.com/a\nEvil",
            "https://example.com/a\u{0085}b",
            "https://[invalid",
        ] {
            assert!(!validate_web_fetch_url(bad), "expected rejected URL: {bad:?}");
        }
    }

    #[test]
    fn empty_workdir_falls_back_to_dot() {
        let ctx = PermissionInstructionContext::default();
        let rendered = PermissionMode::WorkdirWriteAndMcp.render_instructions(&ctx).expect("must render");
        assert!(rendered.contains("Writable session scratch directory (`workdir`): `.`"));
        assert!(!rendered.contains("Additional read-only directories"));
        assert!(!rendered.contains("{workdir}"), "unexpanded placeholder leaked:\n{rendered}");
    }
}
