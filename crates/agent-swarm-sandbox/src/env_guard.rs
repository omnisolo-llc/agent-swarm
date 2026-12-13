//! Shared environment sanitization, image allowlist, read-only mount
//! validation, error redaction, and per-session scoping helpers used across
//! container, Kubernetes, microVM, and local sandbox providers.

use crate::redact::LeakRedactor;
use agent_swarm_core::{ReadOnlyMount, Result, SandboxHandle, SwarmError, is_baseline_env_key, is_valid_posix_env_key};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// AI model provider environment keys allowed under [`EnvPolicy::ai_keys_only`].
pub const DEFAULT_AI_SECRET_ENV_KEYS: &[&str] = &[
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
    "OPENAI_ORG_ID",
    "OPENAI_PROJECT",
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_BASE_URL",
    "OPENROUTER_API_KEY",
    "XAI_API_KEY",
    "MISTRAL_API_KEY",
    "DEEPSEEK_API_KEY",
    "GROQ_API_KEY",
    "TOGETHER_API_KEY",
    "COHERE_API_KEY",
    "PERPLEXITY_API_KEY",
    "CODEX_API_KEY",
    "SWARM_SURROGATE_TOKEN",
    "LLM_API_KEY",
    "AI_API_KEY",
];

/// Environment key substrings unconditionally stripped from sandbox processes.
const FORBIDDEN_SUBSTRINGS: &[&str] = &["INTERNAL_BACKEND", "API_GATEWAY", "WORKER_GATEWAY"];

/// Environment key prefixes unconditionally stripped from sandbox processes.
const FORBIDDEN_PREFIXES: &[&str] = &[
    "CLOUD_SECRET_",
    "PROD_GATEWAY_",
    "INTERNAL_AUTH_",
    "SERVICE_ROUTER_",
    "AWS_SECRET",
    "AWS_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "DOCKER_HOST",
    "DOCKER_CERT",
    "DOCKER_TLS",
    "DOCKER_CONTEXT",
    "DOCKER_CONFIG",
    "KUBECONFIG",
    "KUBERNETES_SERVICE_",
    "KUBERNETES_PORT",
];

/// Environment sanitization policy applied before variables enter a sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct EnvPolicy {
    /// When `true`, only baseline sandbox keys, [`DEFAULT_AI_SECRET_ENV_KEYS`],
    /// and `allowed_extra_keys` may enter the sandbox; everything else
    /// (including arbitrary secrets, database URLs, and internal backend keys)
    /// is stripped unconditionally.
    pub ai_keys_only: bool,
    /// Additional non-forbidden environment variable names allowed when
    /// `ai_keys_only` is `true`.
    pub allowed_extra_keys: Vec<String>,
    /// Extra case-insensitive prefixes to unconditionally scrub in addition to
    /// the built-in internal/gateway/infrastructure deny list.
    pub blocked_prefixes: Vec<String>,
}

impl EnvPolicy {
    /// Strict AI-key-only policy for hardened on-demand sandboxes.
    pub fn ai_keys_only() -> Self {
        Self { ai_keys_only: true, allowed_extra_keys: Vec::new(), blocked_prefixes: Vec::new() }
    }

    /// Add an extra blocked prefix (case-insensitive).
    #[must_use]
    pub fn with_blocked_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.blocked_prefixes.push(prefix.into());
        self
    }

    /// Allow an extra non-forbidden environment key in `ai_keys_only` mode.
    #[must_use]
    pub fn with_allowed_key(mut self, key: impl Into<String>) -> Self {
        self.allowed_extra_keys.push(key.into());
        self
    }

    /// Whether `key` is unconditionally forbidden regardless of allowlists.
    pub fn is_forbidden(&self, key: &str) -> bool {
        is_forbidden_env_key(key, &self.blocked_prefixes)
    }

    /// Whether `key` is permitted into a sandbox by this policy.
    pub fn permits(&self, key: &str) -> bool {
        let forbidden = self.is_forbidden(key);
        if !crate::cedar_guard::check_default_secret(key, forbidden) {
            return false;
        }
        if !self.ai_keys_only {
            return true;
        }
        is_baseline_env_key(key)
            || DEFAULT_AI_SECRET_ENV_KEYS.contains(&key)
            || self.allowed_extra_keys.iter().any(|k| k == key)
    }

    /// Validate POSIX env key syntax and strip any disallowed or forbidden keys.
    pub fn sanitize(&self, input: &BTreeMap<String, String>) -> Result<BTreeMap<String, String>> {
        let mut out = BTreeMap::new();
        for (k, v) in input {
            if !is_valid_posix_env_key(k) {
                return Err(SwarmError::InvalidRequest(format!("invalid environment variable name `{k}`")));
            }
            if v.contains('\0') {
                return Err(SwarmError::InvalidRequest(format!("null byte not allowed in environment variable `{k}`")));
            }
            if self.permits(k) {
                out.insert(k.clone(), v.clone());
            }
        }
        Ok(out)
    }
}

/// Return `true` if `key` matches an unconditionally blocked internal backend,
/// API gateway, cloud IAM, Docker daemon, or Kubernetes credential pattern.
pub fn is_forbidden_env_key(key: &str, extra_blocked_prefixes: &[String]) -> bool {
    let upper = key.to_ascii_uppercase();
    if FORBIDDEN_SUBSTRINGS.iter().any(|s| upper.contains(s)) {
        return true;
    }
    if FORBIDDEN_PREFIXES.iter().any(|p| upper.starts_with(p)) {
        return true;
    }
    extra_blocked_prefixes.iter().filter(|p| !p.is_empty()).any(|p| upper.starts_with(&p.to_ascii_uppercase()))
}

/// Validate image name syntax (non-empty, not flag-like, no whitespace or control chars).
pub fn validate_image_syntax(image: &str) -> Result<()> {
    if image.is_empty() || image.starts_with('-') || image.chars().any(|c| c.is_control() || c.is_ascii_whitespace()) {
        return Err(SwarmError::InvalidRequest(format!("invalid image `{image}`")));
    }
    Ok(())
}

/// Validate an image name and check it against `allowed_images`.
///
/// When `allowed_images` is non-empty, `image` MUST match at least one entry
/// (exact match or trailing `*` prefix wildcard). When `allowed_images` is
/// empty, only the operator-configured `default_image` is permitted so caller
/// requests cannot supply arbitrary untrusted images.
pub fn validate_image_allowlist(image: &str, default_image: &str, allowed_images: &[String]) -> Result<()> {
    validate_image_syntax(image)?;
    let allowed = if allowed_images.is_empty() {
        image == default_image
    } else {
        allowed_images.iter().any(|pat| image_matches_pattern(image, pat))
    };
    if !allowed {
        return Err(SwarmError::InvalidRequest(format!(
            "container image `{image}` is not in the allowed_images allowlist"
        )));
    }
    Ok(())
}

/// Whether `image` matches an allowlist pattern (exact or trailing `*`).
pub fn image_matches_pattern(image: &str, pattern: &str) -> bool {
    let pat = pattern.trim();
    if pat.is_empty() {
        return false;
    }
    if let Some(prefix) = pat.strip_suffix('*') {
        !prefix.is_empty() && image.starts_with(prefix)
    } else {
        image == pat
    }
}

/// Reject Docker network names that point at host networking or sensitive
/// internal/gateway networks when pinned network enforcement is enabled.
pub fn validate_pinned_network(name: &str) -> Result<()> {
    if name.is_empty() || name.starts_with('-') || name.chars().any(|c| c.is_control() || c.is_ascii_whitespace()) {
        return Err(SwarmError::InvalidRequest(format!("invalid container network `{name}`")));
    }
    let lower = name.to_ascii_lowercase();
    if lower == "host"
        || lower == "bridge"
        || lower.starts_with("container:")
        || lower.contains("internal-backend")
        || lower.contains("internal_backend")
        || lower.contains("api-gateway")
        || lower.contains("api_gateway")
        || lower.contains("worker-gateway")
        || lower.contains("worker_gateway")
        || lower.contains("service-router")
        || lower.contains("service_router")
    {
        return Err(SwarmError::InvalidRequest(format!("container network `{name}` is forbidden by isolation policy")));
    }
    Ok(())
}

/// Validate a read-only mount descriptor.
pub fn validate_read_only_mount(mount: &ReadOnlyMount) -> Result<()> {
    let host_str = mount.host_path.to_string_lossy();
    let has_parent_dir = mount.host_path.components().any(|c| matches!(c, std::path::Component::ParentDir));
    if !mount.host_path.is_absolute()
        || mount.host_path == Path::new("/")
        || has_parent_dir
        || host_str.is_empty()
        || host_str.contains(',')
        || host_str.contains(':')
        || host_str.contains('=')
        || host_str.chars().any(char::is_control)
    {
        return Err(SwarmError::InvalidRequest(format!("invalid read-only mount host path `{host_str}`")));
    }
    let guest = mount.guest_path.as_str();
    if !guest.starts_with('/')
        || guest == "/"
        || guest.contains("..")
        || guest.contains(',')
        || guest.contains(':')
        || guest.contains('=')
        || guest.chars().any(char::is_control)
    {
        return Err(SwarmError::InvalidRequest(format!("invalid read-only mount guest path `{guest}`")));
    }
    crate::cedar_guard::check_default_mount_path(&host_str)?;
    crate::cedar_guard::check_default_mount_path(guest)?;
    Ok(())
}

/// Check whether `path` is inside one of `allowed_roots`.
pub fn is_under_allowed_roots(path: &Path, allowed_roots: &[PathBuf]) -> bool {
    if allowed_roots.is_empty() {
        return false;
    }
    let Ok(canon) = std::fs::canonicalize(path) else {
        return false;
    };
    allowed_roots.iter().any(|root| std::fs::canonicalize(root).is_ok_and(|cr| canon.starts_with(cr)))
}

/// Validate a session identifier used to construct per-session isolated paths.
pub fn validate_session_id(session_id: &str) -> Result<()> {
    let ok = !session_id.is_empty()
        && session_id.len() <= 64
        && session_id.as_bytes()[0].is_ascii_alphanumeric()
        && session_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if ok { Ok(()) } else { Err(SwarmError::InvalidRequest(format!("invalid session id `{session_id}`"))) }
}

/// Derive a session-scoped [`SandboxHandle`] inside a shared warm sandbox,
/// returning the updated handle and the guest directories to create (`0700`).
pub fn session_scoped_handle(base: &SandboxHandle, session_id: &str) -> Result<(SandboxHandle, Vec<String>)> {
    session_scoped_handle_opts(base, session_id, true)
}

/// Derive a session-scoped [`SandboxHandle`] inside a shared warm sandbox,
/// optionally keeping `base.workdir` unchanged (e.g. for read-only shared
/// workspaces where creating `.sessions/` under `workdir` is forbidden).
pub fn session_scoped_handle_opts(
    base: &SandboxHandle,
    session_id: &str,
    isolate_workdir: bool,
) -> Result<(SandboxHandle, Vec<String>)> {
    validate_session_id(session_id)?;
    let home_base = base.home.to_string_lossy();
    let tmp_base = base.tmp.to_string_lossy();
    let work_base = base.workdir.to_string_lossy();

    let s_home = format!("{home_base}/.sessions/{session_id}/home");
    let s_tmp = format!("{tmp_base}/.sessions/{session_id}/tmp");
    let s_cfg = format!("{s_home}/.config");
    let s_cache = format!("{s_home}/.cache");
    let s_data = format!("{s_home}/.local/share");
    let s_state = format!("{s_home}/.local/state");

    let mut scoped = base.clone();
    scoped.home = PathBuf::from(&s_home);
    scoped.tmp = PathBuf::from(&s_tmp);
    let mut dirs = vec![s_home.clone(), s_tmp.clone()];
    if isolate_workdir {
        let s_work = format!("{work_base}/.sessions/{session_id}/work");
        scoped.workdir = PathBuf::from(&s_work);
        dirs.push(s_work);
    }
    dirs.extend([s_cfg.clone(), s_cache.clone(), s_data.clone(), s_state.clone()]);
    scoped.env.insert("HOME".into(), s_home);
    scoped.env.insert("TMPDIR".into(), s_tmp.clone());
    scoped.env.insert("TMP".into(), s_tmp.clone());
    scoped.env.insert("TEMP".into(), s_tmp);
    scoped.env.insert("XDG_CONFIG_HOME".into(), s_cfg);
    scoped.env.insert("XDG_CACHE_HOME".into(), s_cache);
    scoped.env.insert("XDG_DATA_HOME".into(), s_data);
    scoped.env.insert("XDG_STATE_HOME".into(), s_state);
    scoped.env.insert("AGENT_SWARM_SESSION_ID".into(), session_id.to_owned());

    Ok((scoped, dirs))
}

/// Return the session root directories inside a shared sandbox that should be
/// removed when `session_id` terminates.
pub fn session_cleanup_roots(base: &SandboxHandle, session_id: &str) -> Result<Vec<String>> {
    session_cleanup_roots_opts(base, session_id, true)
}

/// Return the session root directories inside a shared sandbox to remove,
/// skipping `base.workdir` when `isolate_workdir` is `false`.
pub fn session_cleanup_roots_opts(
    base: &SandboxHandle,
    session_id: &str,
    isolate_workdir: bool,
) -> Result<Vec<String>> {
    validate_session_id(session_id)?;
    let mut roots = vec![
        format!("{}/.sessions/{session_id}", base.home.to_string_lossy()),
        format!("{}/.sessions/{session_id}", base.tmp.to_string_lossy()),
    ];
    if isolate_workdir {
        roots.push(format!("{}/.sessions/{session_id}", base.workdir.to_string_lossy()));
    }
    Ok(roots)
}

/// Redact exact secrets and credential token patterns from a [`SwarmError`].
pub fn redact_swarm_error(err: SwarmError, secrets: &[String]) -> SwarmError {
    let redactor = LeakRedactor::new(secrets);
    match err {
        SwarmError::Sandbox(m) => SwarmError::Sandbox(redactor.redact(&m)),
        SwarmError::InvalidRequest(m) => SwarmError::InvalidRequest(redactor.redact(&m)),
        SwarmError::Unsupported(m) => SwarmError::Unsupported(redactor.redact(&m)),
        SwarmError::Protocol(m) => SwarmError::Protocol(redactor.redact(&m)),
        SwarmError::EgressBlocked(m) => SwarmError::EgressBlocked(redactor.redact(&m)),
        SwarmError::Harness(m) => SwarmError::Harness(redactor.redact(&m)),
        SwarmError::NoCapacity(m) => SwarmError::NoCapacity(redactor.redact(&m)),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_policy_strips_internal_gateway_and_non_ai_keys() {
        let mut raw = BTreeMap::new();
        raw.insert("OPENAI_API_KEY".into(), "sk-canary-1234567890abcdef".into());
        raw.insert("ANTHROPIC_API_KEY".into(), "sk-ant-canary-1234567890".into());
        raw.insert("CLOUD_SECRET_ACCESS_KEY".into(), "pk-live-1".into());
        raw.insert("CLOUD_SECRET_TOKEN".into(), "sk-live-2".into());
        raw.insert("MY_INTERNAL_BACKEND_TOKEN".into(), "ib-3".into());
        raw.insert("API_GATEWAY_URL".into(), "http://api-gateway:8080".into());
        raw.insert("API_GATEWAY_TOKEN".into(), "gw-4".into());
        raw.insert("DATABASE_URL".into(), "postgres://db/prod".into());
        raw.insert("DOCKER_HOST".into(), "tcp://127.0.0.1:2375".into());
        raw.insert("CUSTOM_FOO".into(), "bar".into());

        // Default policy still strips all internal/gateway/docker keys.
        let def = EnvPolicy::default().sanitize(&raw).unwrap();
        assert!(def.contains_key("OPENAI_API_KEY"));
        assert!(def.contains_key("CUSTOM_FOO"));
        for stripped in [
            "CLOUD_SECRET_ACCESS_KEY",
            "CLOUD_SECRET_TOKEN",
            "MY_INTERNAL_BACKEND_TOKEN",
            "API_GATEWAY_URL",
            "API_GATEWAY_TOKEN",
            "DOCKER_HOST",
        ] {
            assert!(!def.contains_key(stripped), "{stripped} must be stripped");
        }

        // Strict AI-key-only policy strips DATABASE_URL and arbitrary keys too.
        let strict = EnvPolicy::ai_keys_only().sanitize(&raw).unwrap();
        assert_eq!(strict.keys().cloned().collect::<Vec<_>>(), vec!["ANTHROPIC_API_KEY", "OPENAI_API_KEY"]);
    }

    #[test]
    fn image_allowlist_denies_untrusted_images() {
        assert!(validate_image_allowlist("debian:stable-slim", "debian:stable-slim", &[]).is_ok());
        assert!(validate_image_allowlist("evil/image:latest", "debian:stable-slim", &[]).is_err());
        let list = vec!["ghcr.io/example/agent-*".into(), "debian:stable-slim".into()];
        assert!(validate_image_allowlist("ghcr.io/example/agent-codex:1.0", "debian:stable-slim", &list).is_ok());
        assert!(validate_image_allowlist("ubuntu:latest", "debian:stable-slim", &list).is_err());
        assert!(validate_image_allowlist("-flag", "debian:stable-slim", &list).is_err());
    }

    #[test]
    fn pinned_network_blocks_sensitive_names() {
        assert!(validate_pinned_network("agent-llm-net").is_ok());
        assert!(validate_pinned_network("host").is_err());
        assert!(validate_pinned_network("bridge").is_err());
        assert!(validate_pinned_network("container:docker-socket-proxy").is_err());
        assert!(validate_pinned_network("api-gateway-net").is_err());
        assert!(validate_pinned_network("worker_gateway_net").is_err());
        assert!(validate_pinned_network("service-router-net").is_err());
        assert!(validate_pinned_network("internal-backend").is_err());
    }

    #[test]
    fn read_only_mount_rejects_root_and_parent_traversal() {
        assert!(
            validate_read_only_mount(&ReadOnlyMount { host_path: PathBuf::from("/"), guest_path: "/mnt/root".into() })
                .is_err()
        );
        assert!(
            validate_read_only_mount(&ReadOnlyMount {
                host_path: PathBuf::from("/skills/../etc/shadow"),
                guest_path: "/skills".into(),
            })
            .is_err()
        );
        assert!(
            validate_read_only_mount(&ReadOnlyMount {
                host_path: PathBuf::from("/opt/skills"),
                guest_path: "/skills".into(),
            })
            .is_ok()
        );
    }
}
