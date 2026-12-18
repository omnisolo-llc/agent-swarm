//! Fail-closed secret scanner preventing credentials from being persisted in
//! memory proposals, durable memory records, or knowledge documents.

use agent_swarm_core::{Result, SwarmError};
use agent_swarm_sandbox::LeakRedactor;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

/// Named credential detection rule (pattern + stable label).
struct GuardRule {
    name: &'static str,
    regex: Regex,
}

static NAMED_RULES: LazyLock<Vec<GuardRule>> = LazyLock::new(|| {
    let specs: &[(&str, &str)] = &[
        ("api_key", r"\bsk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_\-]{16,}"),
        ("github_token", r"\b(?:gh[pousr]_[A-Za-z0-9]{24,}|github_pat_[A-Za-z0-9_]{22,})"),
        ("aws_access_key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        ("slack_token", r"\bxox[abprs]-[A-Za-z0-9\-]{10,}"),
        ("jwt_token", r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*"),
        ("oauth_bearer_token", r"(?i)\b(?:bearer|oauth)\s+[A-Za-z0-9._~+/=\-]{8,}"),
        ("pem_private_key", r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
        (
            "credential_assignment",
            r#"(?i)\b(?:password|passwd|secret|client_secret|api_key|apikey|access_token|refresh_token|oauth_token|private_key)\s*[:=]\s*['"]?[^\s'"`,;]{6,}"#,
        ),
    ];
    specs
        .iter()
        .map(|(name, pat)| GuardRule { name, regex: Regex::new(pat).expect("secret guard regex compiles") })
        .collect()
});

/// A single secret detection finding (never includes the secret text itself).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretFinding {
    /// Stable rule identifier that triggered.
    pub rule: String,
    /// Byte length of the matched span (metadata only).
    pub match_len: usize,
}

/// Outcome of scanning one or more text fields for secrets.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretScanReport {
    /// Detected credential findings (empty when clean).
    pub findings: Vec<SecretFinding>,
}

impl SecretScanReport {
    /// Returns `true` when zero secrets were detected.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }

    /// Unique triggered rule names in stable order.
    #[must_use]
    pub fn rule_names(&self) -> Vec<&str> {
        let mut names = Vec::new();
        for f in &self.findings {
            if !names.contains(&f.rule.as_str()) {
                names.push(f.rule.as_str());
            }
        }
        names
    }
}

/// Fail-closed secret scanner combining `agent-swarm-sandbox`'s [`LeakRedactor`]
/// with assignment and token pattern guards.
#[derive(Debug, Clone)]
pub struct SecretGuard {
    redactor: LeakRedactor,
}

impl Default for SecretGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl SecretGuard {
    /// Construct a default guard covering all well-known token, PEM, OAuth, and
    /// credential-assignment patterns.
    #[must_use]
    pub fn new() -> Self {
        Self { redactor: LeakRedactor::default() }
    }

    /// Construct a guard that also detects exact caller-supplied secret values
    /// (including their Base64 and percent-encoded variants).
    #[must_use]
    pub fn with_exact_secrets<I, S>(secrets: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        Self { redactor: LeakRedactor::new_with_encoded_variants(secrets) }
    }

    /// Scan a single text field without mutating it.
    #[must_use]
    pub fn scan(&self, text: &str) -> SecretScanReport {
        let mut findings = Vec::new();
        for rule in NAMED_RULES.iter() {
            for m in rule.regex.find_iter(text) {
                findings.push(SecretFinding { rule: rule.name.to_owned(), match_len: m.len() });
            }
        }
        if self.redactor.contains_leak(text) {
            findings.push(SecretFinding { rule: "sandbox_redactor_match".to_owned(), match_len: 0 });
        }
        SecretScanReport { findings }
    }

    /// Scan multiple fields and merge all findings.
    #[must_use]
    pub fn scan_fields(&self, fields: &[&str]) -> SecretScanReport {
        let mut findings = Vec::new();
        for field in fields {
            findings.extend(self.scan(field).findings);
        }
        SecretScanReport { findings }
    }

    /// Fail closed with [`SwarmError::InvalidRequest`] if `text` contains any
    /// secret or credential pattern. Error messages never echo the secret.
    pub fn reject_if_secret(&self, text: &str) -> Result<()> {
        self.reject_fields(&[text])
    }

    /// Fail closed with [`SwarmError::InvalidRequest`] if any field contains a
    /// secret or credential pattern.
    pub fn reject_fields(&self, fields: &[&str]) -> Result<()> {
        let report = self.scan_fields(fields);
        if report.is_clean() {
            return Ok(());
        }
        let rules = report.rule_names().join(", ");
        Err(SwarmError::InvalidRequest(format!("memory persistence blocked by secret guard (matched rules: {rules})")))
    }

    /// Redact detected secrets using the underlying [`LeakRedactor`] plus
    /// all named credential, OAuth, and assignment-value rules.
    #[must_use]
    pub fn redact(&self, text: &str) -> String {
        let mut out = self.redactor.redact(text);
        for rule in NAMED_RULES.iter() {
            out = rule.regex.replace_all(&out, "[REDACTED]").into_owned();
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_api_keys_tokens_pems_and_assignments() {
        let guard = SecretGuard::new();
        let samples = [
            ("api_key", "key is sk-proj-canary0123456789abcdefghij"),
            ("api_key", "anthropic sk-ant-canary0123456789abcdefghij"),
            ("github_token", "token ghp_0123456789abcdefghij0123456789abcd"),
            ("github_token", "fine github_pat_0123456789abcdefghij_012345"),
            ("aws_access_key", "aws AKIA0123456789ABCDEF"),
            ("oauth_bearer_token", "Authorization: Bearer canary-oauth-token-012345"),
            ("pem_private_key", "-----BEGIN RSA PRIVATE KEY-----\nMIIE_canary\n-----END RSA PRIVATE KEY-----"),
            ("pem_private_key", "unterminated -----BEGIN PRIVATE KEY-----\nMIIE_canary"),
            ("credential_assignment", "db_config password=canary-pass-012345"),
            ("credential_assignment", "service secret=\"canary-secret-012345\""),
            ("credential_assignment", "api_key: canary-key-012345"),
        ];
        for (expected_rule, payload) in samples {
            let report = guard.scan(payload);
            assert!(
                report.findings.iter().any(|f| f.rule == expected_rule),
                "expected rule `{expected_rule}` for `{payload}`, got {:?}",
                report.findings
            );
            let err = guard.reject_if_secret(payload).unwrap_err();
            assert!(matches!(err, SwarmError::InvalidRequest(_)));
            assert!(!err.to_string().contains("canary"), "error message must never leak secret text: {err}");
        }
    }

    #[test]
    fn allows_clean_technical_memory_and_catches_exact_secrets() {
        let guard = SecretGuard::with_exact_secrets(["exact-canary-value-987654"]);
        assert!(guard.reject_if_secret("SQLite WAL mode improves concurrent read latency for FTS5 queries.").is_ok());
        assert!(guard.reject_if_secret("Prefer deterministic Rust algorithms for scoring.").is_ok());
        assert!(guard.reject_if_secret("leaked exact-canary-value-987654 here").is_err());
    }
}
