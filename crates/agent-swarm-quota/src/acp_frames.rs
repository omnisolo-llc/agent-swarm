//! Portable ACP / JSON-RPC quota metadata and usage-token extraction.
//!
//! Shared across orchestrators, ACP bridges, and local coding-agent quota
//! readers so prose-safe `session/update` filtering, multi-window quota
//! normalization, and token accounting share one deterministic implementation.

use crate::frames::{
    MultiWindowQuotaMetadata, QuotaWindowMetadata, extract_multi_window_quota_from_json, parse_iso8601_utc_epoch_secs,
    reason_mentions_five_hour_limit,
};
use serde_json::{Map, Value};

pub use crate::time_parse::{
    MAX_QUOTA_RESET_HORIZON_SECS, WEEKLY_QUOTA_WINDOW_SECS, format_epoch_secs_iso_utc, format_reset_in,
    minutes_until_iso_reset, normalize_reset_epoch_secs, parse_json_timestamp_epoch_ms,
    parse_json_timestamp_epoch_secs, parse_quota_reset_duration_secs,
};

/// Return `true` when `parsed` is an ACP `session/update` notification carrying
/// untrusted LLM prose, thoughts, plans, or tool inputs/outputs that must never
/// trigger quota cooldowns or token counters.
#[must_use]
pub fn is_untrusted_acp_session_update(parsed: &Value) -> bool {
    if parsed.get("method").and_then(Value::as_str) != Some("session/update") {
        return false;
    }
    let update_kind = parsed
        .get("params")
        .and_then(|p| p.get("update"))
        .and_then(|u| u.get("sessionUpdate").or_else(|| u.get("type")))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    matches!(
        update_kind.as_str(),
        "agent_message_chunk"
            | "agent_thought_chunk"
            | "user_message_chunk"
            | "tool_call"
            | "tool_call_update"
            | "tool_result"
            | "plan"
    )
}

/// Extract multi-window quota utilization metadata from structured ACP JSON
/// frames or plain-text `[quota]` / stderr notices.
#[must_use]
pub fn extract_acp_quota_metadata(line: &str, now_epoch_secs: u64) -> Option<MultiWindowQuotaMetadata> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let low = trimmed.to_ascii_lowercase();
    if !(low.contains("quota")
        || low.contains("five_hour")
        || low.contains("fivehour")
        || low.contains("ratelimit")
        || low.contains("rate_limit")
        || low.contains("usagelimit")
        || low.contains("usage_limit"))
    {
        return None;
    }

    if trimmed.starts_with('{') {
        if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
            if is_untrusted_acp_session_update(&parsed) {
                return None;
            }
            let mut out = MultiWindowQuotaMetadata {
                five_hour_limited: reason_mentions_five_hour_limit(trimmed),
                ..Default::default()
            };
            find_quota_containers(&parsed, 0, now_epoch_secs, &mut out);
            if !out.windows.is_empty() {
                out.primary_reset_at_epoch_secs = out.windows.iter().filter_map(|w| w.reset_at_epoch_secs).max();
                return Some(out);
            }
            if let Some(multi) = extract_multi_window_quota_from_json(&parsed, now_epoch_secs.saturating_mul(1_000)) {
                return Some(multi);
            }
            return None;
        }
    }

    let is_notice = low.contains("[quota]")
        || (low.contains("quota")
            && (low.contains("resets ")
                || low.contains("reset ")
                || low.contains("5h")
                || low.contains("5-hour")
                || low.contains("5 hour")
                || low.contains("five-hour")
                || low.contains("weekly")));
    if !is_notice {
        return None;
    }

    let used_pct = parse_pct_before_keyword(&low, "used").or_else(|| {
        parse_pct_before_keyword(&low, "remaining").map(|rem| (100.0 - rem.clamp(0.0, 100.0)).clamp(0.0, 100.0))
    })?;
    let reset_at = parse_quota_reset_duration_secs(trimmed, now_epoch_secs).map(|s| now_epoch_secs.saturating_add(s));
    let is_weekly_only = (low.contains("weekly") || low.contains("7-day") || low.contains("7d"))
        && !reason_mentions_five_hour_limit(trimmed);
    let label = if is_weekly_only { "weekly" } else { "five_hour" };
    let window_seconds = if is_weekly_only { Some(WEEKLY_QUOTA_WINDOW_SECS) } else { Some(5 * 3_600) };

    Some(MultiWindowQuotaMetadata {
        windows: vec![QuotaWindowMetadata {
            window_label: label.to_owned(),
            remaining_pct: Some((100.0 - used_pct).clamp(0.0, 100.0)),
            used_pct: Some(used_pct),
            reset_at_epoch_secs: reset_at,
            window_seconds,
        }],
        primary_reset_at_epoch_secs: reset_at,
        five_hour_limited: !is_weekly_only,
        raw_reason: None,
    })
}

/// Extract weighted token count from an ACP outbound JSON-RPC frame when usage
/// metrics are present. Returns `Some((weighted_tokens, is_cumulative_update))`.
#[must_use]
pub fn extract_acp_usage_tokens(line: &str) -> Option<(u64, bool)> {
    if !(line.contains("Tokens") || line.contains("tokens") || line.contains("usage") || line.contains("Usage")) {
        return None;
    }
    let parsed: Value = serde_json::from_str(line.trim()).ok()?;
    if is_untrusted_acp_session_update(&parsed) {
        return None;
    }
    let is_update = parsed.get("method").and_then(Value::as_str).is_some_and(|m| m.contains("update"))
        || parsed
            .get("params")
            .and_then(|p| p.get("update"))
            .and_then(|u| u.get("sessionUpdate"))
            .and_then(Value::as_str)
            .is_some_and(|s| s == "usage_update");

    let u = find_usage_obj(&parsed, 0)?;
    let get_u64 = |keys: &[&str]| -> u64 {
        for k in keys {
            if let Some(val) = u.get(*k) {
                if let Some(n) = val.as_u64() {
                    return n;
                }
                if let Some(f) = val.as_f64() {
                    if f.is_finite() && f >= 0.0 {
                        return f as u64;
                    }
                }
            }
        }
        0
    };
    let in_tok = get_u64(&["inputTokens", "input_tokens", "promptTokenCount", "prompt_tokens"]);
    let inclusive_out_tok = get_u64(&["outputTokens", "output_tokens", "completion_tokens"]);
    let cand_tok = get_u64(&["candidatesTokenCount", "candidates_token_count"]);
    let think_tok = get_u64(&[
        "thoughtTokens",
        "thinking_tokens",
        "thoughtsTokenCount",
        "thoughts_token_count",
        "reasoning_tokens",
    ]);
    let nested_in_cache = u
        .get("input_tokens_details")
        .or_else(|| u.get("prompt_tokens_details"))
        .and_then(Value::as_object)
        .and_then(|d| d.get("cached_tokens").or_else(|| d.get("cache_read_tokens")).and_then(Value::as_u64))
        .unwrap_or(0);
    let top_cache_read = get_u64(&[
        "cachedReadTokens",
        "cache_read_tokens",
        "cached_input_tokens",
        "cache_read_input_tokens",
        "cachedContentTokenCount",
        "cached_content_token_count",
        "cached_tokens",
    ]);
    let cache_read = if top_cache_read > 0 { top_cache_read } else { nested_in_cache };
    let total_tok = get_u64(&["totalTokens", "total_tokens", "totalTokenCount"]);

    let eff_out = if inclusive_out_tok > 0 {
        if think_tok > 0
            && total_tok > 0
            && in_tok.saturating_add(inclusive_out_tok).saturating_add(think_tok) == total_tok
        {
            inclusive_out_tok.saturating_add(think_tok)
        } else {
            inclusive_out_tok.max(think_tok)
        }
    } else {
        cand_tok.saturating_add(think_tok)
    };
    let weighted = if in_tok > 0 || eff_out > 0 || cache_read > 0 {
        let uncached_in = in_tok.saturating_sub(cache_read);
        uncached_in.saturating_add(eff_out).saturating_add(cache_read / 10)
    } else {
        total_tok
    };
    (weighted > 0).then_some((weighted, is_update))
}

/// Extract an ACP session identifier from inbound (`session/load`,
/// `session/resume`, `session/prompt`) or outbound (`result.sessionId`)
/// JSON-RPC frames.
#[must_use]
pub fn extract_acp_session_id(raw: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(raw).ok()?.trim();
    if !(text.contains("sessionId") || text.contains("session_id")) {
        return None;
    }
    let parsed: Value = serde_json::from_str(text).ok()?;
    for container_key in ["params", "result"] {
        if let Some(obj) = parsed.get(container_key).and_then(Value::as_object) {
            for k in ["sessionId", "session_id"] {
                if let Some(sid) = obj.get(k).and_then(Value::as_str).map(str::trim) {
                    if !sid.is_empty() && sid.len() <= 160 {
                        return Some(sid.to_owned());
                    }
                }
            }
        }
    }
    None
}

fn json_val_as_f64(v: &Value) -> Option<f64> {
    if let Some(f) = v.as_f64() {
        return f.is_finite().then_some(f);
    }
    if let Some(u) = v.as_u64() {
        return Some(u as f64);
    }
    if let Some(s) = v.as_str() {
        let trimmed = s.trim().trim_end_matches('%').trim();
        if let Ok(f) = trimmed.parse::<f64>() {
            return f.is_finite().then_some(f);
        }
    }
    None
}

fn parse_fraction_or_pct(raw: &Value) -> Option<f64> {
    let v = json_val_as_f64(raw)?;
    let has_pct = raw.as_str().is_some_and(|s| s.trim().ends_with('%'));
    let pct = if has_pct { v } else { v * 100.0 };
    Some(pct.clamp(0.0, 100.0))
}

fn parse_window_used_pct(obj: &Map<String, Value>) -> Option<f64> {
    for key in [
        "used_pct",
        "usedPct",
        "used_percent",
        "usedPercent",
        "utilization_pct",
        "utilizationPct",
        "percent_used",
        "percentUsed",
        "usage_pct",
        "usagePct",
        "consumed_pct",
        "consumedPct",
    ] {
        if let Some(v) = obj.get(key).and_then(json_val_as_f64) {
            return Some(v.clamp(0.0, 100.0));
        }
    }
    for key in ["used_fraction", "usedFraction", "used_ratio", "usedRatio"] {
        if let Some(pct) = obj.get(key).and_then(parse_fraction_or_pct) {
            return Some(pct);
        }
    }
    if let Some(raw) = obj.get("utilization") {
        if let Some(v) = json_val_as_f64(raw) {
            let has_pct = raw.as_str().is_some_and(|s| s.trim().ends_with('%'));
            let pct = if has_pct || v > 2.0 { v } else { v * 100.0 };
            return Some(pct.clamp(0.0, 100.0));
        }
    }
    for key in [
        "remaining_pct",
        "remainingPct",
        "remaining_percent",
        "remainingPercent",
        "available_pct",
        "availablePct",
        "available_quota_pct",
        "quota_remaining_pct",
    ] {
        if let Some(v) = obj.get(key).and_then(json_val_as_f64) {
            return Some((100.0 - v.clamp(0.0, 100.0)).clamp(0.0, 100.0));
        }
    }
    for key in ["remaining_fraction", "remainingFraction", "available_fraction", "availableFraction"] {
        if let Some(rem_pct) = obj.get(key).and_then(parse_fraction_or_pct) {
            return Some((100.0 - rem_pct).clamp(0.0, 100.0));
        }
    }
    let used =
        obj.get("used").or_else(|| obj.get("used_tokens")).or_else(|| obj.get("usedTokens")).and_then(json_val_as_f64);
    let limit = obj
        .get("limit")
        .or_else(|| obj.get("limit_tokens"))
        .or_else(|| obj.get("limitTokens"))
        .or_else(|| obj.get("budget"))
        .and_then(json_val_as_f64);
    if let (Some(u), Some(l)) = (used, limit) {
        if l > 0.0 && u >= 0.0 {
            return Some(((u * 100.0) / l).clamp(0.0, 100.0));
        }
    }
    None
}

fn parse_window_reset_epoch(obj: &Map<String, Value>, now_epoch: u64) -> Option<u64> {
    for key in ["reset_at_epoch", "resetAtEpoch", "resets_at_epoch", "resetsAtEpoch", "reset_epoch", "resetEpoch"] {
        if let Some(ep) = obj.get(key).and_then(Value::as_u64) {
            if let Some(norm) = normalize_reset_epoch_secs(ep, now_epoch, MAX_QUOTA_RESET_HORIZON_SECS) {
                return Some(norm);
            }
        }
    }
    for key in ["reset_at", "resetAt", "resets_at", "resetsAt", "reset_time", "resetTime"] {
        if let Some(val) = obj.get(key) {
            if let Some(ep) = val.as_u64().or_else(|| val.as_str().and_then(parse_iso8601_utc_epoch_secs)) {
                if let Some(norm) = normalize_reset_epoch_secs(ep, now_epoch, MAX_QUOTA_RESET_HORIZON_SECS) {
                    return Some(norm);
                }
            }
        }
    }
    for key in [
        "resets_in_seconds",
        "resetsInSeconds",
        "reset_in_seconds",
        "resetInSeconds",
        "retry_after_seconds",
        "retryAfterSeconds",
    ] {
        if let Some(secs) = obj.get(key).and_then(json_val_as_f64) {
            if secs > 0.0 {
                let s = (secs.round() as u64).clamp(1, WEEKLY_QUOTA_WINDOW_SECS);
                return Some(now_epoch.saturating_add(s));
            }
        }
    }
    for key in ["resets_in", "resetsIn", "reset_in", "resetIn"] {
        if let Some(s) = obj.get(key).and_then(Value::as_str) {
            if let Some(secs) = parse_quota_reset_duration_secs(s, now_epoch) {
                return Some(now_epoch.saturating_add(secs));
            }
        }
    }
    None
}

fn classify_quota_window(name: &str, window_secs: Option<u64>) -> bool {
    let low = name.trim().to_ascii_lowercase();
    if low.contains("5h")
        || low.contains("5_h")
        || low.contains("5-h")
        || low.contains("five_hour")
        || low.contains("five-hour")
        || low.contains("fivehour")
        || low.contains("short")
        || low.contains("session")
        || low.contains("rolling")
    {
        return true;
    }
    if low.contains("week")
        || low.contains("7d")
        || low.contains("7_d")
        || low.contains("7-d")
        || low.contains("7_day")
        || low.contains("7day")
        || low.contains("seven_day")
        || low.contains("sevenday")
        || low.contains("overall")
        || low.contains("month")
        || low.contains("long")
    {
        return false;
    }
    window_secs.is_none_or(|ws| ws < 86_400)
}

fn upsert_window(
    windows: &mut Vec<QuotaWindowMetadata>,
    label: &str,
    used_pct: f64,
    reset_at: Option<u64>,
    window_seconds: Option<u64>,
) {
    let used_clamped = used_pct.clamp(0.0, 100.0);
    let rem_clamped = (100.0 - used_clamped).clamp(0.0, 100.0);
    if let Some(existing) = windows.iter_mut().find(|w| w.window_label == label) {
        let next_used = existing.used_pct.map_or(used_clamped, |c| c.max(used_clamped));
        existing.used_pct = Some(next_used);
        existing.remaining_pct = Some((100.0 - next_used).clamp(0.0, 100.0));
        if let Some(r) = reset_at {
            existing.reset_at_epoch_secs = Some(existing.reset_at_epoch_secs.map_or(r, |c| c.max(r)));
        }
        if existing.window_seconds.is_none() {
            existing.window_seconds = window_seconds;
        }
    } else {
        windows.push(QuotaWindowMetadata {
            window_label: label.to_owned(),
            remaining_pct: Some(rem_clamped),
            used_pct: Some(used_clamped),
            reset_at_epoch_secs: reset_at,
            window_seconds,
        });
    }
}

fn extract_flat_fields(
    obj: &Map<String, Value>,
    is_five_hour: bool,
    now_epoch: u64,
    out: &mut MultiWindowQuotaMetadata,
) {
    let (used_k, rem_k, ep_k, iso_k, label, default_secs) = if is_five_hour {
        (
            ("five_hour_used_pct", "fiveHourUsedPct"),
            ("five_hour_remaining_pct", "fiveHourRemainingPct"),
            ("five_hour_reset_at_epoch", "fiveHourResetAtEpoch"),
            ("five_hour_reset_at", "fiveHourResetAt"),
            "five_hour",
            5 * 3_600,
        )
    } else {
        (
            ("weekly_used_pct", "weeklyUsedPct"),
            ("weekly_remaining_pct", "weeklyRemainingPct"),
            ("weekly_reset_at_epoch", "weeklyResetAtEpoch"),
            ("weekly_reset_at", "weeklyResetAt"),
            "weekly",
            WEEKLY_QUOTA_WINDOW_SECS,
        )
    };
    let flat_used = obj.get(used_k.0).or_else(|| obj.get(used_k.1)).and_then(json_val_as_f64).or_else(|| {
        obj.get(rem_k.0)
            .or_else(|| obj.get(rem_k.1))
            .and_then(json_val_as_f64)
            .map(|rem| (100.0 - rem.clamp(0.0, 100.0)).clamp(0.0, 100.0))
    });
    if let Some(used) = flat_used {
        let mut reset = obj
            .get(ep_k.0)
            .or_else(|| obj.get(ep_k.1))
            .and_then(Value::as_u64)
            .and_then(|u| normalize_reset_epoch_secs(u, now_epoch, MAX_QUOTA_RESET_HORIZON_SECS))
            .or_else(|| {
                obj.get(iso_k.0)
                    .or_else(|| obj.get(iso_k.1))
                    .and_then(Value::as_str)
                    .and_then(parse_iso8601_utc_epoch_secs)
                    .and_then(|u| normalize_reset_epoch_secs(u, now_epoch, MAX_QUOTA_RESET_HORIZON_SECS))
            });
        if reset.is_none() && is_five_hour {
            reset = parse_window_reset_epoch(obj, now_epoch);
        }
        if is_five_hour {
            out.five_hour_limited = true;
        }
        upsert_window(&mut out.windows, label, used, reset, Some(default_secs));
    }
}

fn extract_quota_from_json_container(obj: &Map<String, Value>, now_epoch: u64, out: &mut MultiWindowQuotaMetadata) {
    for &key in [
        "five_hour",
        "fiveHour",
        "5h",
        "5_hour",
        "5hour",
        "rolling_5h",
        "five_hour_limit",
        "fiveHourLimit",
        "short_window",
    ]
    .iter()
    {
        if let Some(sub) = obj.get(key).and_then(Value::as_object) {
            if let Some(used) = parse_window_used_pct(sub) {
                out.five_hour_limited = true;
                let reset = parse_window_reset_epoch(sub, now_epoch);
                upsert_window(&mut out.windows, "five_hour", used, reset, Some(5 * 3_600));
            }
        }
    }
    for &key in
        ["weekly", "week", "7d", "7_day", "7day", "overall", "weekly_limit", "weeklyLimit", "long_window"].iter()
    {
        if let Some(sub) = obj.get(key).and_then(Value::as_object) {
            if let Some(used) = parse_window_used_pct(sub) {
                let reset = parse_window_reset_epoch(sub, now_epoch);
                upsert_window(&mut out.windows, "weekly", used, reset, Some(WEEKLY_QUOTA_WINDOW_SECS));
            }
        }
    }
    for arr_key in ["windows", "limits", "buckets", "quotas"] {
        if let Some(arr) = obj.get(arr_key).and_then(Value::as_array) {
            for item in arr {
                let Some(sub) = item.as_object() else {
                    continue;
                };
                let Some(used) = parse_window_used_pct(sub) else {
                    continue;
                };
                let reset = parse_window_reset_epoch(sub, now_epoch);
                let name = sub
                    .get("window")
                    .or_else(|| sub.get("name"))
                    .or_else(|| sub.get("id"))
                    .or_else(|| sub.get("label"))
                    .or_else(|| sub.get("period"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let wsecs = sub.get("window_seconds").or_else(|| sub.get("windowSeconds")).and_then(Value::as_u64);
                let is_five = classify_quota_window(name, wsecs);
                if is_five {
                    out.five_hour_limited = true;
                    upsert_window(&mut out.windows, "five_hour", used, reset, wsecs.or(Some(5 * 3_600)));
                } else {
                    upsert_window(&mut out.windows, "weekly", used, reset, wsecs.or(Some(WEEKLY_QUOTA_WINDOW_SECS)));
                }
            }
        }
    }
    extract_flat_fields(obj, true, now_epoch, out);
    extract_flat_fields(obj, false, now_epoch, out);

    if out.windows.is_empty() {
        if let Some(used) = parse_window_used_pct(obj) {
            let reset = parse_window_reset_epoch(obj, now_epoch);
            let name = obj
                .get("window")
                .or_else(|| obj.get("name"))
                .or_else(|| obj.get("period"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let wsecs = obj.get("window_seconds").or_else(|| obj.get("windowSeconds")).and_then(Value::as_u64);
            let is_five = classify_quota_window(name, wsecs);
            if is_five {
                out.five_hour_limited = true;
                upsert_window(&mut out.windows, "five_hour", used, reset, wsecs.or(Some(5 * 3_600)));
            } else {
                upsert_window(&mut out.windows, "weekly", used, reset, wsecs.or(Some(WEEKLY_QUOTA_WINDOW_SECS)));
            }
        }
    }
}

fn find_quota_containers(v: &Value, depth: usize, now_epoch: u64, out: &mut MultiWindowQuotaMetadata) {
    if depth > 6 {
        return;
    }
    let Some(obj) = v.as_object() else {
        return;
    };
    for key in [
        "quota",
        "quotas",
        "quotaMetadata",
        "quota_metadata",
        "rateLimits",
        "rate_limits",
        "usageLimits",
        "usage_limits",
        "quota_update",
        "quotaUpdate",
    ] {
        if let Some(sub) = obj.get(key).and_then(Value::as_object) {
            extract_quota_from_json_container(sub, now_epoch, out);
        }
    }
    if obj.contains_key("five_hour")
        || obj.contains_key("fiveHour")
        || obj.contains_key("five_hour_used_pct")
        || obj.contains_key("fiveHourUsedPct")
        || obj.contains_key("five_hour_remaining_pct")
        || obj.contains_key("fiveHourRemainingPct")
        || obj.contains_key("weekly_used_pct")
        || obj.contains_key("weeklyUsedPct")
    {
        extract_quota_from_json_container(obj, now_epoch, out);
    }
    for key in ["result", "params", "update", "data", "meta", "metadata"] {
        if let Some(child) = obj.get(key) {
            find_quota_containers(child, depth + 1, now_epoch, out);
        }
    }
}

fn parse_pct_before_keyword(low: &str, keyword: &str) -> Option<f64> {
    for (pos, _) in low.match_indices(keyword) {
        let prefix = low[..pos].trim_end();
        let Some(pct_prefix) = prefix.strip_suffix('%').map(str::trim_end) else {
            continue;
        };
        let start = pct_prefix.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.').len();
        if let Ok(val) = pct_prefix[start..].parse::<f64>() {
            if val.is_finite() && (0.0..=100.0).contains(&val) {
                return Some(val);
            }
        }
    }
    None
}

fn find_usage_obj(v: &Value, depth: usize) -> Option<&Map<String, Value>> {
    if depth > 6 {
        return None;
    }
    let obj = v.as_object()?;
    for key in ["usage", "tokenUsage", "usageMetadata", "token_usage"] {
        if let Some(sub) = obj.get(key).and_then(Value::as_object) {
            return Some(sub);
        }
    }
    if obj.contains_key("inputTokens")
        || obj.contains_key("input_tokens")
        || obj.contains_key("totalTokens")
        || obj.contains_key("total_tokens")
        || obj.contains_key("promptTokenCount")
    {
        return Some(obj);
    }
    for key in ["result", "params", "update", "data", "meta", "metadata"] {
        if let Some(child) = obj.get(key) {
            if let Some(found) = find_usage_obj(child, depth + 1) {
                return Some(found);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW_SECS: u64 = 1_764_000_000;

    #[test]
    fn acp_quota_metadata_ignores_prose_and_extracts_windows() {
        let prose = r#"{"jsonrpc":"2.0","method":"session/update","params":{"update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"five_hour quota 99% used"}}}}"#;
        assert!(extract_acp_quota_metadata(prose, NOW_SECS).is_none());

        let notice = r#"{"jsonrpc":"2.0","method":"session/update","params":{"update":{"sessionUpdate":"usage_update","quotaMetadata":{"five_hour":{"used_pct":80.0,"reset_in":"2h 0m"},"weekly":{"remaining_pct":65.0}}}}}"#;
        let meta = extract_acp_quota_metadata(notice, NOW_SECS).expect("quota metadata");
        assert!(meta.five_hour_limited);
        let fh = meta.windows.iter().find(|w| w.window_label == "five_hour").unwrap();
        assert_eq!(fh.used_pct, Some(80.0));
        assert_eq!(fh.remaining_pct, Some(20.0));
        assert_eq!(fh.reset_at_epoch_secs, Some(NOW_SECS + 7_200));
        let wk = meta.windows.iter().find(|w| w.window_label == "weekly").unwrap();
        assert_eq!(wk.used_pct, Some(35.0));

        let text_notice = "[quota] 5-hour quota: 98.5% used, resets in 4h30m";
        let meta_txt = extract_acp_quota_metadata(text_notice, NOW_SECS).expect("text notice");
        assert_eq!(meta_txt.windows[0].used_pct, Some(98.5));
        assert_eq!(meta_txt.primary_reset_at_epoch_secs, Some(NOW_SECS + 4 * 3_600 + 1_800));
    }

    #[test]
    fn acp_usage_tokens_and_session_id_extraction() {
        let frame = r#"{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"sess-99","update":{"sessionUpdate":"usage_update","usage":{"inputTokens":1200,"cachedReadTokens":500,"outputTokens":300}}}}"#;
        assert_eq!(extract_acp_usage_tokens(frame), Some((1_050, true)));
        assert_eq!(extract_acp_session_id(frame.as_bytes()).as_deref(), Some("sess-99"));

        let prose = r#"{"jsonrpc":"2.0","method":"session/update","params":{"update":{"sessionUpdate":"agent_message_chunk","usage":{"inputTokens":999}}}}"#;
        assert_eq!(extract_acp_usage_tokens(prose), None);
    }
}
