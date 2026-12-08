//! Leak redaction: exact secrets, token patterns and chunk-split secrets.

use agent_swarm_sandbox::redact::{LeakRedactor, REDACTED, StreamingLeakRedactor};

const EXACT: &str = "my-exact-secret-value";
const AWS: &str = "AKIAIOSFODNN7EXAMPLE";
const GH: &str = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
const JWT: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZ2VudCJ9.c2lnbmF0dXJlLXZhbHVl";
const PEM: &str =
    "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\nQUJDREVGRw==\n-----END OPENSSH PRIVATE KEY-----";

fn transcript() -> String {
    format!(
        "user: here is {EXACT}\nassistant: exporting AWS={AWS} and token {GH}\n\
         curl -H 'Authorization: Bearer sk-live-0123456789abcdefghij' -H 'x: {JWT}'\n{PEM}\nslack xoxb-123456789012-abcdefABCDEF done ünïcødé ✓"
    )
}

#[test]
fn whole_string_redaction_covers_exact_and_patterns() {
    let r = LeakRedactor::new([EXACT]);
    let out = r.redact(&transcript());
    for secret in [EXACT, AWS, GH, JWT, "sk-live-0123456789abcdefghij", "b3BlbnNzaC1rZXktdjEAAAAA", "xoxb-123456789012"]
    {
        assert!(!out.contains(secret), "{secret} leaked: {out}");
    }
    assert!(out.contains("Authorization: Bearer [REDACTED]"));
    assert!(out.ends_with("done ünïcødé ✓"));
    assert!(out.contains(REDACTED));
}

#[test]
fn exact_only_ignores_patterns_and_short_values() {
    let r = LeakRedactor::exact_only(["abc", EXACT]);
    assert_eq!(r.redact(&format!("abc {EXACT} {AWS}")), format!("abc {REDACTED} {AWS}"));
}

#[test]
fn streaming_matches_whole_string_for_every_chunk_size() {
    let input = transcript();
    let expected = LeakRedactor::new([EXACT]).redact(&input);
    let chars: Vec<char> = input.chars().collect();
    for size in 1..=48 {
        let mut s = StreamingLeakRedactor::new([EXACT]).with_holdback(64);
        let mut out = String::new();
        for chunk in chars.chunks(size) {
            out.push_str(&s.push(&chunk.iter().collect::<String>()));
        }
        out.push_str(&s.finish());
        assert_eq!(out, expected, "chunk size {size}");
    }
}

#[test]
fn streaming_secret_split_exactly_at_boundary() {
    let mut s = StreamingLeakRedactor::new([EXACT]).with_holdback(1);
    let (a, b) = EXACT.split_at(7);
    let mut out = s.push(&format!("before {a}"));
    assert!(!out.contains(a), "partial secret must be held back: {out:?}");
    out.push_str(&s.push(&format!("{b} after")));
    out.push_str(&s.finish());
    assert_eq!(out, format!("before {REDACTED} after"));
}

#[test]
fn streaming_emits_promptly_when_no_secret_is_pending() {
    let mut s = StreamingLeakRedactor::new([EXACT]).with_holdback(64);
    let long = "x".repeat(100);
    let out = s.push(&long);
    assert_eq!(out.len(), 100 - 64);
    assert_eq!(s.pending_len(), 64);
    assert_eq!(s.finish(), "x".repeat(64));
}
