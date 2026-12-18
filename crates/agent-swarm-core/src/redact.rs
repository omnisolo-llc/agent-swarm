//! Dependency-free redaction, env classification, and safe guest env encoding helpers.

use crate::error::{Result, SwarmError};
use std::collections::BTreeMap;
use std::fmt;

/// Sentinel line marking the end of stdin-delivered environment variables.
pub const GUEST_ENV_END: &str = "__SWARM_ENV_END__";

/// Internal shell variable names reserved by [`POSIX_ENV_EXEC`].
pub const RESERVED_GUEST_ENV_KEYS: &[&str] = &["_ok", "_l", "_k", "_v"];

/// Return `true` if `key` is reserved for internal use by [`POSIX_ENV_EXEC`].
#[must_use]
pub fn is_reserved_guest_env_key(key: &str) -> bool {
    RESERVED_GUEST_ENV_KEYS.contains(&key)
}

/// POSIX `/bin/sh -c` preamble that reads `KEY=ESCAPED` lines from stdin until
/// [`GUEST_ENV_END`], exports them without exposing secret values on `argv`,
/// fails closed if the sentinel is absent or `$1` begins with `-`, cleans
/// temporary shell variables, `cd`s to `$0`, and `exec`s `"$@"`.
pub const POSIX_ENV_EXEC: &str = "unset _ok _l _k _v; _ok=0; while IFS= read -r _l; do if [ \"$_l\" = \"__SWARM_ENV_END__\" ]; then _ok=1; break; fi; _k=${_l%%=*}; case \"$_k\" in _ok|_l|_k|_v) continue ;; esac; _v=$(printf '%bx' \"${_l#*=}\"); _v=${_v%x}; export \"$_k=$_v\"; done; unset _l _k _v; [ \"$_ok\" = 1 ] && unset _ok && case \"${1:-}\" in \"\"|-*) exit 126 ;; esac && cd -- \"$0\" && exec \"$@\"";

/// [`fmt::Debug`] adapter for `BTreeMap<String, String>` that prints keys and
/// `<redacted>` placeholders while never exposing values.
pub struct RedactedMap<'a>(pub &'a BTreeMap<String, String>);

impl fmt::Debug for RedactedMap<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.0.keys().map(|k| (k, "<redacted>"))).finish()
    }
}

/// Mask a secret value for persisted diagnostic remnants, preserving at most
/// 1/4 of the character length (capped at 4 trailing characters, or `"***"` for
/// values of 4 characters or fewer).
pub fn mask_secret_remnant(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 4 {
        return "***".to_owned();
    }
    let keep = (chars.len() / 4).clamp(1, 4);
    let tail: String = chars[chars.len() - keep..].iter().collect();
    format!("***{tail}")
}

/// Return `true` for non-secret sandbox baseline / proxy configuration env keys.
pub fn is_baseline_env_key(key: &str) -> bool {
    matches!(
        key,
        "PATH"
            | "HOME"
            | "TMPDIR"
            | "TMP"
            | "TEMP"
            | "LANG"
            | "LC_ALL"
            | "TERM"
            | "NO_COLOR"
            | "CI"
            | "TZ"
            | "XDG_CONFIG_HOME"
            | "XDG_CACHE_HOME"
            | "XDG_DATA_HOME"
            | "XDG_STATE_HOME"
            | "XDG_RUNTIME_DIR"
            | "AGENT_SWARM_SANDBOX_ID"
            | "AGENT_SWARM_SESSION_ID"
            | "SWARM_AUTH_SLOT"
            | "HTTP_PROXY"
            | "HTTPS_PROXY"
            | "ALL_PROXY"
            | "NO_PROXY"
            | "http_proxy"
            | "https_proxy"
            | "all_proxy"
            | "no_proxy"
            | "SWARM_EGRESS_REQUIRE_PROXY"
            | "SWARM_EGRESS_PROXY"
            | "SWARM_EGRESS_BLOCKED_DOMAINS"
    )
}

/// Return `true` only when `key=value` is a safe baseline value to place on a
/// wrapper `argv` (never a secret, credentialed URL, newline, or NUL byte).
pub fn is_safe_argv_env(key: &str, value: &str) -> bool {
    is_baseline_env_key(key)
        && !value.contains('@')
        && !value.contains('\n')
        && !value.contains('\r')
        && !value.contains('\0')
}

/// Collect values from `env` whose keys are not known non-secret baseline keys.
pub fn collect_env_secrets(env: &BTreeMap<String, String>) -> Vec<String> {
    env.iter().filter(|(k, _)| !is_baseline_env_key(k)).map(|(_, v)| v.clone()).collect()
}

/// Validate a POSIX shell environment variable identifier (`[A-Za-z_][A-Za-z0-9_]*`).
pub fn is_valid_posix_env_key(key: &str) -> bool {
    let mut bytes = key.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_lowercase() || first.is_ascii_uppercase() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Encode environment variables for stdin delivery to [`POSIX_ENV_EXEC`].
pub fn encode_guest_env_stdin(vars: &BTreeMap<String, String>) -> Result<Vec<u8>> {
    let mut out = String::new();
    for (k, v) in vars {
        if !is_valid_posix_env_key(k) || is_reserved_guest_env_key(k) {
            return Err(SwarmError::InvalidRequest(format!("invalid or reserved environment variable name `{k}`")));
        }
        if v.contains('\0') {
            return Err(SwarmError::InvalidRequest(format!("null byte not allowed in environment variable `{k}`")));
        }
        out.push_str(k);
        out.push('=');
        for ch in v.chars() {
            match ch {
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                _ => out.push(ch),
            }
        }
        out.push('\n');
    }
    out.push_str(GUEST_ENV_END);
    out.push('\n');
    Ok(out.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::process::{Command, Stdio};

    #[test]
    fn mask_secret_remnant_keeps_at_most_quarter_tail() {
        assert_eq!(mask_secret_remnant(""), "");
        assert_eq!(mask_secret_remnant("ab"), "***");
        assert_eq!(mask_secret_remnant("abcd"), "***");
        assert_eq!(mask_secret_remnant("abcde"), "***e");
        assert_eq!(mask_secret_remnant("12345678"), "***78");
        assert_eq!(mask_secret_remnant("sk-canary-0123456789abcdef"), "***cdef");
        for sample in ["a", "abcd", "abcde", "1234567", "123456789012", "sk-very-long-secret-9999"] {
            let masked = mask_secret_remnant(sample);
            let tail_len = masked.strip_prefix("***").unwrap().chars().count();
            assert!(tail_len <= sample.chars().count() / 4, "sample `{sample}` leaked too much: `{masked}`");
        }
    }

    #[test]
    fn redacted_map_never_prints_values() {
        let map = BTreeMap::from([
            ("OPENAI_API_KEY".into(), "sk-canary-secret-1234567890".into()),
            ("OTHER".into(), "very-secret-value".into()),
        ]);
        let dbg = format!("{:?}", RedactedMap(&map));
        assert!(dbg.contains("OPENAI_API_KEY"));
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("sk-canary-secret-1234567890"));
        assert!(!dbg.contains("very-secret-value"));
    }

    #[test]
    fn posix_env_exec_roundtrips_arbitrary_secrets() {
        let temp = std::env::current_dir().unwrap();
        let vars = BTreeMap::from([
            ("PLAIN".into(), "sk-canary-123".into()),
            ("EMPTY".into(), String::new()),
            ("LEADING_DASH".into(), "-n -e -- %s %x".into()),
            ("QUOTES_DOLLAR".into(), "a'b\"c$HOME`id`$(whoami);\\t\\012\\c".into()),
            ("MULTILINE".into(), "line1\nline2\r\ntrailing\n".into()),
            ("SPACES".into(), "  leading and trailing  ".into()),
        ]);
        let encoded = encode_guest_env_stdin(&vars).unwrap();
        let mut child = Command::new("/bin/sh")
            .args([
                "-c",
                POSIX_ENV_EXEC,
                temp.to_str().unwrap(),
                "/bin/sh",
                "-c",
                "printf '%s|%s|%s|%s|%s|%s' \"$PLAIN\" \"$EMPTY\" \"$LEADING_DASH\" \"$QUOTES_DOLLAR\" \"$MULTILINE\" \"$SPACES\"",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&encoded).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
        let expected = format!(
            "{}|{}|{}|{}|{}|{}",
            vars["PLAIN"],
            vars["EMPTY"],
            vars["LEADING_DASH"],
            vars["QUOTES_DOLLAR"],
            vars["MULTILINE"],
            vars["SPACES"]
        );
        assert_eq!(String::from_utf8(out.stdout).unwrap(), expected);
    }

    #[test]
    fn posix_env_exec_fails_closed_without_sentinel() {
        let mut child = Command::new("/bin/sh")
            .args(["-c", POSIX_ENV_EXEC, ".", "/bin/sh", "-c", "echo SHOULD_NOT_RUN"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(b"A=b\n").unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(!out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    }
}
