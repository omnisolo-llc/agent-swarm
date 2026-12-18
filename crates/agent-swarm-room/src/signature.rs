//! Constant-time HMAC-SHA256 callback signing and verification matching `agent-room`.

use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

fn compute_hmac_bytes(secret: &str, data: &[u8]) -> Option<[u8; 32]> {
    if secret.is_empty() {
        return None;
    }
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).ok()?;
    mac.update(data);
    let out: [u8; 32] = mac.finalize().into_bytes().into();
    Some(out)
}

fn decode_signature_header(signature_header: &str) -> Option<[u8; 32]> {
    let trimmed = signature_header.trim();
    let hex_part = trimmed.strip_prefix("sha256=").or_else(|| trimmed.strip_prefix("SHA256=")).unwrap_or(trimmed);
    let decoded = hex::decode(hex_part).ok()?;
    let arr: [u8; 32] = decoded.try_into().ok()?;
    Some(arr)
}

/// Sign a raw callback payload as `sha256=<lowercase-hex>`.
#[must_use]
pub fn sign_callback_payload(secret: &str, raw_body: &[u8]) -> String {
    match compute_hmac_bytes(secret, raw_body) {
        Some(bytes) => format!("sha256={}", hex::encode(bytes)),
        None => String::new(),
    }
}

/// Sign a timestamped callback payload (`"{timestamp}.{raw_body}"`) matching
/// `agent-room`'s `X-Agent-Room-Timestamp` + `X-Agent-Room-Signature` headers.
#[must_use]
pub fn sign_timestamped_callback_payload(secret: &str, timestamp: &str, raw_body: &[u8]) -> String {
    let mut signed_input = Vec::with_capacity(timestamp.len() + 1 + raw_body.len());
    signed_input.extend_from_slice(timestamp.trim().as_bytes());
    signed_input.push(b'.');
    signed_input.extend_from_slice(raw_body);
    sign_callback_payload(secret, &signed_input)
}

/// Verify an HMAC-SHA256 signature header (`sha256=<hex>` or raw `<hex>`) over
/// `raw_body` using constant-time byte comparison.
#[must_use]
pub fn verify_callback_signature(secret: &str, raw_body: &[u8], signature_header: &str) -> bool {
    let Some(expected) = compute_hmac_bytes(secret, raw_body) else {
        return false;
    };
    let Some(provided) = decode_signature_header(signature_header) else {
        return false;
    };
    bool::from(expected.ct_eq(&provided))
}

/// Verify `agent-room`'s timestamped webhook callback signature over
/// `"{timestamp_header}.{raw_body}"` using constant-time byte comparison,
/// with optional timestamp replay-window validation (`max_skew_secs`).
#[must_use]
pub fn verify_timestamped_callback_signature(
    secret: &str,
    timestamp_header: &str,
    raw_body: &[u8],
    signature_header: &str,
    max_skew_secs: Option<u64>,
    now_epoch_secs: Option<u64>,
) -> bool {
    let ts_trimmed = timestamp_header.trim();
    if ts_trimmed.is_empty() || !ts_trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Ok(ts_val) = ts_trimmed.parse::<u64>() else {
        return false;
    };
    if let Some(max_skew) = max_skew_secs {
        let now_secs = match now_epoch_secs {
            Some(v) => v,
            None => match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
                Ok(d) => d.as_secs(),
                Err(_) => return false,
            },
        };
        if now_secs.abs_diff(ts_val) > max_skew {
            return false;
        }
    }
    let mut signed_input = Vec::with_capacity(ts_trimmed.len() + 1 + raw_body.len());
    signed_input.extend_from_slice(ts_trimmed.as_bytes());
    signed_input.push(b'.');
    signed_input.extend_from_slice(raw_body);
    verify_callback_signature(secret, &signed_input, signature_header)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_callback_signature_verifies_valid_and_rejects_tampered() {
        let secret = "whsec_test_secret_0123456789";
        let body = br#"{"event":"thread.resolved","status":"decided"}"#;
        let sig = sign_callback_payload(secret, body);
        assert!(sig.starts_with("sha256="));
        assert!(verify_callback_signature(secret, body, &sig));
        assert!(verify_callback_signature(secret, body, sig.trim_start_matches("sha256=")));
        assert!(!verify_callback_signature(secret, br#"{"event":"tampered"}"#, &sig));
        assert!(!verify_callback_signature("wrong_secret", body, &sig));
        assert!(!verify_callback_signature("", body, &sig));
        assert!(!verify_callback_signature(secret, body, "sha256=deadbeef"));
    }

    #[test]
    fn timestamped_callback_signature_matches_wire_format_and_skew_bounds() {
        let secret = "whsec_room_callback_secret";
        let ts = "1734000000";
        let body = br#"{"event":"thread.resolved","thread_id":"thr_123"}"#;
        let sig = sign_timestamped_callback_payload(secret, ts, body);

        assert!(verify_timestamped_callback_signature(secret, ts, body, &sig, Some(300), Some(1_734_000_120)));
        // Stale timestamp outside skew window rejected
        assert!(!verify_timestamped_callback_signature(secret, ts, body, &sig, Some(300), Some(1_734_001_000)));
        // Tampered body rejected
        assert!(!verify_timestamped_callback_signature(
            secret,
            ts,
            br#"{"event":"thread.resolved","thread_id":"thr_999"}"#,
            &sig,
            Some(300),
            Some(1_734_000_050)
        ));
        // Non-numeric timestamp rejected
        assert!(!verify_timestamped_callback_signature(secret, "not-a-timestamp", body, &sig, None, None));
    }
}
