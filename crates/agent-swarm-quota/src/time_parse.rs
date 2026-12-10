//! Deterministic timestamp, reset-horizon, and duration parsing helpers.
//!
//! Shared across [`crate::acp_frames`], [`crate::oauth_profiles`], and
//! [`crate::readers`] with zero wall-clock I/O.

use crate::frames::{
    MAX_HORIZON_MS, QuotaFrame, QuotaFrameParser, parse_iso8601_utc_epoch_secs, reason_mentions_five_hour_limit,
};
use serde_json::Value;

/// Seven-day rolling quota window duration in seconds.
pub const WEEKLY_QUOTA_WINDOW_SECS: u64 = 7 * 86_400;

/// Maximum future reset horizon in seconds (30 days, matching [`MAX_HORIZON_MS`]).
pub const MAX_QUOTA_RESET_HORIZON_SECS: u64 = MAX_HORIZON_MS / 1_000;

/// Normalize a Unix reset epoch (converting s/ms/us/ns to seconds), returning
/// `None` if at or before `now_epoch_secs`, and clamping to `max_horizon_secs`
/// (at most [`MAX_QUOTA_RESET_HORIZON_SECS`]).
#[must_use]
pub fn normalize_reset_epoch_secs(raw_epoch: u64, now_epoch_secs: u64, max_horizon_secs: u64) -> Option<u64> {
    let epoch_secs = QuotaFrameParser::normalize_epoch_ms(raw_epoch) / 1_000;
    if epoch_secs <= now_epoch_secs {
        return None;
    }
    let frame =
        QuotaFrame::from_reset(epoch_secs.saturating_mul(1_000), now_epoch_secs.saturating_mul(1_000), "quota_reset");
    let ceiling = now_epoch_secs.saturating_add(max_horizon_secs.min(MAX_QUOTA_RESET_HORIZON_SECS));
    Some((frame.reset_at_ms / 1_000).min(ceiling))
}

/// Convert Unix epoch seconds into an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
#[must_use]
pub fn format_epoch_secs_iso_utc(epoch_secs: u64) -> String {
    // Clamp to year 9999-12-31T23:59:59Z so formatting always stays 4-digit year RFC 3339.
    let clamped = epoch_secs.min(253_402_300_799);
    let days = (clamped / 86_400) as i64;
    let rem_secs = clamped % 86_400;
    let hour = rem_secs / 3_600;
    let min = (rem_secs % 3_600) / 60;
    let sec = rem_secs % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// Format a future reset delta as `"Refreshes in Xh Ym"` or `"Refreshes in Xm"`.
/// Returns `None` when `reset_at_epoch_secs <= now_epoch_secs`.
#[must_use]
pub fn format_reset_in(reset_at_epoch_secs: u64, now_epoch_secs: u64) -> Option<String> {
    if reset_at_epoch_secs <= now_epoch_secs {
        return None;
    }
    let diff = reset_at_epoch_secs - now_epoch_secs;
    let hours = diff / 3_600;
    let minutes = (diff % 3_600) / 60;
    if hours > 0 {
        Some(format!("Refreshes in {hours}h {minutes}m"))
    } else {
        Some(format!("Refreshes in {}m", minutes.max(1)))
    }
}

/// Compute remaining whole minutes (rounded up, `>= 1`) until an ISO-8601 UTC
/// `reset_iso` timestamp relative to `now_epoch_ms`.
#[must_use]
pub fn minutes_until_iso_reset(reset_iso: Option<&str>, now_epoch_ms: u64) -> Option<u32> {
    let raw = reset_iso?.trim();
    if raw.is_empty() {
        return None;
    }
    let reset_ms = parse_iso8601_utc_epoch_secs(raw)?.saturating_mul(1_000);
    if reset_ms <= now_epoch_ms {
        return None;
    }
    let diff_ms = reset_ms - now_epoch_ms;
    let mins = diff_ms.div_ceil(60_000).max(1);
    Some(u32::try_from(mins).unwrap_or(u32::MAX))
}

/// Parse a JSON value containing a Unix timestamp (seconds, ms, us, ns, numeric
/// string, or ISO-8601 UTC string) into Unix epoch milliseconds.
#[must_use]
pub fn parse_json_timestamp_epoch_ms(value: Option<&Value>) -> Option<u64> {
    let val = value?;
    if let Some(u) = val.as_u64() {
        return (u > 0).then(|| QuotaFrameParser::normalize_epoch_ms(u));
    }
    if let Some(f) = val.as_f64() {
        return float_epoch_to_ms(f);
    }
    if let Some(s) = val.as_str() {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Ok(u) = trimmed.parse::<u64>() {
            return (u > 0).then(|| QuotaFrameParser::normalize_epoch_ms(u));
        }
        if let Ok(f) = trimmed.parse::<f64>() {
            return float_epoch_to_ms(f);
        }
        return crate::frames::parse_iso8601_utc_epoch_ms(trimmed);
    }
    None
}

/// Parse a JSON value containing a Unix timestamp (seconds, ms, us, ns, numeric
/// string, or ISO-8601 UTC string) into Unix epoch seconds.
#[must_use]
pub fn parse_json_timestamp_epoch_secs(value: Option<&Value>) -> Option<u64> {
    parse_json_timestamp_epoch_ms(value).map(|ms| ms / 1_000)
}

/// Parse upstream quota reset hints relative to `now_epoch_secs`, supporting
/// relative durations (`"Resets in 72h6m27s"`, `"retry after 120s"`,
/// `"try again in 1d 2h 15m"`) and absolute ISO-8601 UTC timestamps
/// (`"resets at 2026-11-30T21:39:04Z"`), clamped to `[30s, 7 days]`.
#[must_use]
pub fn parse_quota_reset_duration_secs(reason: &str, now_epoch_secs: u64) -> Option<u64> {
    let low = reason.to_ascii_lowercase();
    let rel_anchors = ["resets in", "reset in", "retry after", "retry in", "try again in", "wait "];
    if let Some(slice) = rel_anchors.iter().find_map(|a| low.find(a).map(|pos| &low[pos + a.len()..])) {
        if let Some(secs) = parse_relative_duration_slice_secs(slice) {
            return Some(secs);
        }
    }

    let abs_anchors = ["resets at", "reset at", "resets_at", "reset_at", "until "];
    if let Some(slice) = abs_anchors.iter().find_map(|a| low.find(a).map(|pos| &reason[pos + a.len()..])) {
        if let Some(secs) =
            find_iso8601_utc_epoch_in_str(slice).and_then(|target| clamped_future_secs(target, now_epoch_secs))
        {
            return Some(secs);
        }
    }

    if let Some(secs) =
        find_iso8601_utc_epoch_in_str(reason).and_then(|target| clamped_future_secs(target, now_epoch_secs))
    {
        return Some(secs);
    }

    if !reason_mentions_five_hour_limit(reason) {
        if let Some(secs) = parse_relative_duration_slice_secs(&low) {
            return Some(secs);
        }
    }

    if let Some(frame) = QuotaFrameParser::parse_text(reason, now_epoch_secs.saturating_mul(1_000)) {
        if !frame.reason.ends_with("(default backoff)") {
            return Some((frame.retry_after_ms / 1_000).clamp(30, WEEKLY_QUOTA_WINDOW_SECS));
        }
    }

    None
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

fn float_epoch_to_ms(raw: f64) -> Option<u64> {
    if !raw.is_finite() || raw <= 0.0 {
        return None;
    }
    if raw < 1_000_000_000_000.0 {
        Some((raw * 1_000.0).round() as u64)
    } else {
        Some(QuotaFrameParser::normalize_epoch_ms(raw as u64))
    }
}

fn clamped_future_secs(target_ep: u64, now_ep: u64) -> Option<u64> {
    (target_ep > now_ep).then(|| (target_ep - now_ep).clamp(30, WEEKLY_QUOTA_WINDOW_SECS))
}

fn find_iso8601_utc_epoch_in_str(text: &str) -> Option<u64> {
    let bytes = text.as_bytes();
    if bytes.len() < 20 {
        return None;
    }
    for i in 0..=bytes.len().saturating_sub(20) {
        if bytes[i].is_ascii_digit()
            && bytes[i + 4] == b'-'
            && bytes[i + 7] == b'-'
            && matches!(bytes[i + 10], b'T' | b't' | b' ')
        {
            if let Some(ep) = crate::frames::parse_iso8601_utc_epoch_secs_prefix(&text[i..]) {
                return Some(ep);
            }
        }
    }
    None
}

fn parse_relative_duration_slice_secs(slice: &str) -> Option<u64> {
    let bytes = slice.as_bytes();
    let mut i = 0usize;
    let mut total_secs: u64 = 0;
    let mut matched_any = false;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b':' || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() || !bytes[i].is_ascii_digit() {
            if matched_any {
                break;
            }
            i += 1;
            continue;
        }
        let num_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        let Ok(val) = slice[num_start..i].parse::<u64>() else {
            break;
        };
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let unit_start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        let mult = match &slice[unit_start..i] {
            "d" | "day" | "days" => 86_400u64,
            "h" | "hr" | "hrs" | "hour" | "hours" => 3_600u64,
            "m" | "min" | "mins" | "minute" | "minutes" => 60u64,
            "s" | "sec" | "secs" | "second" | "seconds" => 1u64,
            _ => {
                if matched_any {
                    break;
                }
                continue;
            }
        };
        total_secs = total_secs.saturating_add(val.saturating_mul(mult));
        matched_any = true;
    }
    (matched_any && total_secs > 0).then(|| total_secs.clamp(30, WEEKLY_QUOTA_WINDOW_SECS))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_iso_formatting_and_reset_in_roundtrip() {
        let iso = format_epoch_secs_iso_utc(1_760_687_200);
        assert_eq!(iso, "2025-10-17T07:46:40Z");
        assert_eq!(parse_iso8601_utc_epoch_secs(&iso), Some(1_760_687_200));
        assert_eq!(format_reset_in(1_760_687_200, 1_760_680_000), Some("Refreshes in 2h 0m".to_owned()));
        assert_eq!(format_reset_in(1_760_680_120, 1_760_680_000), Some("Refreshes in 2m".to_owned()));
        assert_eq!(format_reset_in(1_760_680_000, 1_760_680_000), None);
        assert_eq!(minutes_until_iso_reset(Some("2025-10-17T07:46:40Z"), 1_760_680_000_000), Some(120));
        assert_eq!(minutes_until_iso_reset(Some("2025-10-17T05:00:00Z"), 1_760_680_000_000), None);
    }

    #[test]
    fn json_timestamp_handles_all_units_and_iso() {
        let v_sec = serde_json::json!(1_760_687_200);
        let v_ms = serde_json::json!(1_760_687_200_250_u64);
        let v_iso = serde_json::json!("2025-10-17T07:46:40.250Z");
        let v_str_ms = serde_json::json!("1760687200250");
        assert_eq!(parse_json_timestamp_epoch_secs(Some(&v_sec)), Some(1_760_687_200));
        assert_eq!(parse_json_timestamp_epoch_ms(Some(&v_ms)), Some(1_760_687_200_250));
        assert_eq!(parse_json_timestamp_epoch_ms(Some(&v_iso)), Some(1_760_687_200_250));
        assert_eq!(parse_json_timestamp_epoch_secs(Some(&v_str_ms)), Some(1_760_687_200));
        assert_eq!(parse_json_timestamp_epoch_secs(Some(&serde_json::json!(0))), None);
    }
}
