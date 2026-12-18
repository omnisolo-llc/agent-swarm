//! Shared summary & model-pool JSON quota parser.
//!
//! Normalizes `groups` + `buckets` quota summaries and `models` capability/quota
//! maps into [`AgentQuotaSnapshot`], falling back to
//! [`crate::frames::extract_multi_window_quota_from_json`] for generic multi-window
//! payloads. Never fabricates fallback percentages when quota data is absent.

use crate::acp_frames::{format_epoch_secs_iso_utc, format_reset_in, parse_json_timestamp_epoch_secs};
use crate::frames::extract_multi_window_quota_from_json;
use crate::readers::{
    AgentQuotaDisposition, AgentQuotaGroup, AgentQuotaSnapshot, AgentQuotaWindow, CodingAgentKind, build_window,
    build_window_with_disabled, sanitize_slug,
};
use serde_json::Value;
use std::collections::BTreeMap;

/// Normalize a window duration (in minutes) into a concise canonical label.
#[must_use]
pub fn normalize_quota_window_label(window_minutes: u64) -> String {
    if window_minutes == 0 {
        "quota".to_owned()
    } else if window_minutes <= 360 {
        "5h".to_owned()
    } else if window_minutes <= 1_260 {
        "20h".to_owned()
    } else if window_minutes <= 1_500 {
        "1d".to_owned()
    } else if window_minutes <= 10_500 {
        "7d".to_owned()
    } else {
        "30d".to_owned()
    }
}

/// Return `true` when `group` matches `configured_model` (either by exact model ID/label
/// match or shared public model family).
#[must_use]
pub fn group_matches_model(configured_model: &str, group: &AgentQuotaGroup) -> bool {
    let needle = configured_model.trim();
    if needle.is_empty() {
        return false;
    }
    if group.models.iter().any(|m| m.eq_ignore_ascii_case(needle)) {
        return true;
    }
    model_matches_group(needle, &group.id, &group.label)
}

/// Parse a CLI `usage --json` payload (accepting wrapped `command.data.groups`,
/// `data.groups`, or top-level `groups` in snake_case or camelCase) into a
/// normalized [`AgentQuotaSnapshot`] for [`CodingAgentKind::Agy`].
///
/// Returns `None` when the payload carries no valid quota buckets.
#[must_use]
pub fn parse_agy_usage_json(
    raw_json: &Value,
    configured_model: &str,
    plan_label: Option<&str>,
    now_epoch_secs: u64,
) -> Option<AgentQuotaSnapshot> {
    let summary = unwrap_usage_summary_object(raw_json);
    parse_summary_and_models_quota_for_agent(
        CodingAgentKind::Agy,
        Some(summary),
        None,
        configured_model,
        plan_label,
        now_epoch_secs,
    )
}

fn unwrap_usage_summary_object(raw_json: &Value) -> &Value {
    if let Some(data) = raw_json.get("command").and_then(|c| c.get("data")).filter(|d| d.is_object()) {
        return data;
    }
    if let Some(data) = raw_json.get("data").filter(|d| d.is_object()) {
        return data;
    }
    raw_json
}

/// Parse optional summary and model-pool JSON payloads into a normalized
/// [`AgentQuotaSnapshot`] for [`CodingAgentKind::Agy`].
///
/// Returns `None` when neither payload yields any valid quota windows or groups.
#[must_use]
pub fn parse_summary_and_models_quota(
    summary_json: Option<&Value>,
    models_json: Option<&Value>,
    configured_model: &str,
    plan_label: Option<&str>,
    now_epoch_secs: u64,
) -> Option<AgentQuotaSnapshot> {
    parse_summary_and_models_quota_for_agent(
        CodingAgentKind::Agy,
        summary_json,
        models_json,
        configured_model,
        plan_label,
        now_epoch_secs,
    )
}

/// Parse optional summary and model-pool JSON payloads into a normalized
/// [`AgentQuotaSnapshot`] for an arbitrary [`CodingAgentKind`].
///
/// Returns `None` when neither payload yields any valid quota windows or groups.
#[must_use]
pub fn parse_summary_and_models_quota_for_agent(
    agent: CodingAgentKind,
    summary_json: Option<&Value>,
    models_json: Option<&Value>,
    configured_model: &str,
    plan_label: Option<&str>,
    now_epoch_secs: u64,
) -> Option<AgentQuotaSnapshot> {
    if summary_json.is_none() && models_json.is_none() {
        return None;
    }

    let default_model_id = models_json
        .and_then(|v| v.get("defaultAgentModelId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("");
    let effective_model = if !configured_model.trim().is_empty() { configured_model.trim() } else { default_model_id };

    let mut groups: Vec<(bool, AgentQuotaGroup)> = Vec::new();
    let mut summary_covers_3p = false;
    let mut summary_covers_gemini = false;

    if let Some(raw_summary) = summary_json {
        let summary = unwrap_usage_summary_object(raw_summary);
        if let Some(raw_groups) = summary.get("groups").and_then(Value::as_array) {
            for g in raw_groups {
                let Some(g_obj) = g.as_object() else {
                    continue;
                };
                let gn = g_obj
                    .get("displayName")
                    .or_else(|| g_obj.get("groupName"))
                    .or_else(|| g_obj.get("name"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("");
                if gn.is_empty() {
                    continue;
                }
                let gn_lower = gn.to_ascii_lowercase();
                if gn_lower.contains("claude") || gn_lower.contains("gpt") {
                    summary_covers_3p = true;
                }
                if gn_lower.contains("gemini") {
                    summary_covers_gemini = true;
                }

                let mut windows = Vec::new();
                if let Some(raw_bkts) = g_obj.get("buckets").and_then(Value::as_array) {
                    for b in raw_bkts {
                        let Some(b_obj) = b.as_object() else {
                            continue;
                        };
                        let disabled = b_obj.get("disabled").and_then(Value::as_bool).unwrap_or(false);
                        let rf_opt = b_obj
                            .get("remainingFraction")
                            .or_else(|| b_obj.get("remaining_fraction"))
                            .and_then(Value::as_f64)
                            .filter(|v| v.is_finite());
                        let rem_pct = rf_opt.map(|rf| rf * 100.0).or_else(|| {
                            b_obj
                                .get("remaining_pct")
                                .or_else(|| b_obj.get("remainingPct"))
                                .and_then(Value::as_f64)
                                .filter(|v| v.is_finite())
                        });
                        if rem_pct.is_none() && !disabled {
                            continue;
                        }
                        let win_raw = b_obj
                            .get("window")
                            .or_else(|| b_obj.get("displayName"))
                            .or_else(|| b_obj.get("name"))
                            .and_then(Value::as_str)
                            .unwrap_or("5h");
                        let label = normalize_named_window(win_raw);
                        let mins = window_minutes_for_label(&label);
                        let reset_epoch =
                            parse_json_timestamp_epoch_secs(b_obj.get("resetTime").or_else(|| b_obj.get("reset_time")));
                        windows.push(build_window_with_disabled(
                            label,
                            if disabled { None } else { rem_pct },
                            reset_epoch,
                            mins,
                            disabled,
                        ));
                    }
                } else if let Some(rf) = g_obj
                    .get("remainingFraction")
                    .or_else(|| g_obj.get("remaining_fraction"))
                    .and_then(Value::as_f64)
                    .filter(|v| v.is_finite())
                {
                    let reset_epoch =
                        parse_json_timestamp_epoch_secs(g_obj.get("resetTime").or_else(|| g_obj.get("reset_time")));
                    windows.push(build_window("5h".to_owned(), Some(rf * 100.0), reset_epoch, Some(300)));
                }

                windows.sort_by_key(|w| window_sort_rank(&w.label));
                if !windows.is_empty() {
                    let active = model_matches_group(effective_model, gn, gn);
                    let group = finalize_group(sanitize_slug(gn), gn.to_owned(), Vec::new(), windows, now_epoch_secs);
                    groups.push((active, group));
                }
            }
        }
    }

    if let Some(models_val) = models_json {
        if let Some(models_map) = models_val.get("models").and_then(Value::as_object) {
            type PoolKey = (String, u32, String);
            type PoolVal = (Vec<(String, String)>, bool, Option<u64>);
            let mut pooled: BTreeMap<PoolKey, PoolVal> = BTreeMap::new();

            for (mid, minfo) in models_map {
                if mid.starts_with("chat_") || mid.starts_with("tab_") {
                    continue;
                }
                let Some(m_obj) = minfo.as_object() else {
                    continue;
                };
                let Some(dn) =
                    m_obj.get("displayName").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
                else {
                    continue;
                };
                let Some(qi) = m_obj.get("quotaInfo").and_then(Value::as_object) else {
                    continue;
                };
                let Some(rf) = qi.get("remainingFraction").and_then(Value::as_f64).filter(|v| v.is_finite()) else {
                    continue;
                };
                let pct = (rf * 100.0).round().clamp(0.0, 100.0) as u32;
                let reset_epoch = parse_json_timestamp_epoch_secs(qi.get("resetTime"));
                let reset_key = qi.get("resetTime").and_then(Value::as_str).unwrap_or("").to_owned();

                let family = classify_model_family(mid, dn);
                if family == "claude-gpt" && summary_covers_3p {
                    if model_matches_group(effective_model, mid, dn) {
                        for (active, g) in &mut groups {
                            let gl = g.label.to_ascii_lowercase();
                            if gl.contains("claude") || gl.contains("gpt") {
                                *active = true;
                            }
                        }
                    }
                    continue;
                }
                if family == "gemini" && summary_covers_gemini {
                    continue;
                }

                let is_active = model_matches_exact(effective_model, mid, dn);
                let entry = pooled
                    .entry((family.to_owned(), pct, reset_key))
                    .or_insert_with(|| (Vec::new(), false, reset_epoch));
                entry.0.push((mid.clone(), dn.to_owned()));
                if is_active {
                    entry.1 = true;
                }
            }

            for ((family, pct, _), (mut members, exact_active, reset_epoch)) in pooled {
                members.sort_by(|a, b| a.0.cmp(&b.0));
                let family_active = exact_active
                    || (!effective_model.is_empty()
                        && classify_model_family(effective_model, effective_model) == family);
                let (group_id, display_name) =
                    summarize_pooled_models(&family, &members, effective_model, exact_active);
                let model_ids: Vec<String> = members.into_iter().map(|(id, _)| id).collect();
                let label = infer_window_from_reset(reset_epoch, now_epoch_secs);
                let mins = window_minutes_for_label(&label);
                let win = build_window(label, Some(f64::from(pct)), reset_epoch, mins);
                let group = finalize_group(group_id, display_name, model_ids, vec![win], now_epoch_secs);
                groups.push((family_active, group));
            }
        }
    }

    // Fallback to generic multi-window JSON extraction when neither `groups` nor `models` populated any groups.
    if groups.is_empty() {
        let now_ms = now_epoch_secs.saturating_mul(1_000);
        let fallback_meta = summary_json
            .and_then(|v| extract_multi_window_quota_from_json(v, now_ms))
            .or_else(|| models_json.and_then(|v| extract_multi_window_quota_from_json(v, now_ms)));
        if let Some(meta) = fallback_meta {
            let mut windows: Vec<AgentQuotaWindow> = meta
                .windows
                .into_iter()
                .filter(|w| w.remaining_pct.is_some() || w.used_pct.is_some())
                .map(|w| {
                    let norm_label = normalize_named_window(&w.window_label);
                    let mins = w.window_seconds.map(|s| s / 60).or_else(|| window_minutes_for_label(&norm_label));
                    let rem = w.remaining_pct.or_else(|| w.used_pct.map(|u| (100.0 - u).clamp(0.0, 100.0)));
                    build_window(norm_label, rem, w.reset_at_epoch_secs, mins)
                })
                .collect();
            windows.sort_by_key(|w| window_sort_rank(&w.label));
            if !windows.is_empty() {
                let title = if effective_model.is_empty() {
                    plan_label.unwrap_or("Default Pool").to_owned()
                } else {
                    effective_model.to_owned()
                };
                let group = finalize_group(sanitize_slug(&title), title, Vec::new(), windows, now_epoch_secs);
                groups.push((true, group));
            }
        }
    }

    if groups.is_empty() {
        return None;
    }

    groups.sort_by(|(a_act, a_grp), (b_act, b_grp)| {
        b_act
            .cmp(a_act)
            .then_with(|| {
                let a_pct = a_grp.remaining_pct.unwrap_or(101.0);
                let b_pct = b_grp.remaining_pct.unwrap_or(101.0);
                a_pct.total_cmp(&b_pct)
            })
            .then_with(|| a_grp.label.cmp(&b_grp.label))
    });

    let ordered_groups: Vec<AgentQuotaGroup> = groups.into_iter().map(|(_, g)| g).collect();
    let headline = &ordered_groups[0];
    let remaining_quota_pct = headline.remaining_pct;
    let primary_reset_at_iso = headline.reset_at_iso.clone();
    let primary_reset_in = headline.reset_in.clone();
    let headline_windows = headline.windows.clone();

    let disposition = match remaining_quota_pct {
        Some(pct) if pct <= 0.0 => AgentQuotaDisposition::Exhausted,
        Some(_) => AgentQuotaDisposition::Available,
        None => AgentQuotaDisposition::Unavailable,
    };

    let plan_name = match plan_label.map(str::trim).filter(|s| !s.is_empty()) {
        Some(base) if !effective_model.is_empty() => Some(format!("{base} · {effective_model}")),
        Some(base) => Some(base.to_owned()),
        None if !effective_model.is_empty() => Some(effective_model.to_owned()),
        None => None,
    };

    let summary_parts: Vec<String> = ordered_groups
        .iter()
        .take(2)
        .filter_map(|g| g.remaining_pct.map(|p| format!("{}: {:.0}%", g.label, p.round())))
        .collect();
    let detail = (!summary_parts.is_empty()).then(|| summary_parts.join(" · "));

    Some(AgentQuotaSnapshot {
        agent,
        plan_name,
        disposition,
        remaining_quota_pct,
        primary_reset_at_iso,
        primary_reset_in,
        groups: ordered_groups,
        windows: headline_windows,
        detail,
    })
}

fn finalize_group(
    id: String,
    label: String,
    models: Vec<String>,
    windows: Vec<AgentQuotaWindow>,
    now_epoch_secs: u64,
) -> AgentQuotaGroup {
    let tightest = windows
        .iter()
        .filter(|w| !w.disabled && w.remaining_pct.is_some())
        .min_by(|a, b| {
            a.remaining_pct
                .unwrap_or(101.0)
                .total_cmp(&b.remaining_pct.unwrap_or(101.0))
                .then_with(|| b.reset_at_epoch_secs.cmp(&a.reset_at_epoch_secs))
        })
        .or_else(|| {
            windows.iter().min_by(|a, b| a.remaining_pct.unwrap_or(101.0).total_cmp(&b.remaining_pct.unwrap_or(101.0)))
        });
    let remaining_pct = tightest.and_then(|w| w.remaining_pct);
    let reset_epoch = tightest.and_then(|w| w.reset_at_epoch_secs);
    let reset_at_iso = reset_epoch.map(format_epoch_secs_iso_utc);
    let reset_in = reset_epoch.and_then(|r| format_reset_in(r, now_epoch_secs));
    AgentQuotaGroup { id, label, remaining_pct, reset_at_iso, reset_in, models, windows }
}

fn normalize_named_window(raw: &str) -> String {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase().replace(['-', ' '], "_");
    match lower.as_str() {
        "" | "5h" | "five_hour" | "five_hours" | "5_hour" | "5_hours" | "5hour" => "5h".to_owned(),
        "20h" | "twenty_hour" | "20_hour" => "20h".to_owned(),
        "24h" | "1d" | "daily" | "day" | "one_day" | "1_day" | "1day" | "24_hour" | "24_hours" => "24h".to_owned(),
        "7d" | "weekly" | "week" | "seven_day" | "sevenday" | "seven_days" | "7_day" | "7_days" | "7day" => {
            "7d".to_owned()
        }
        "30d" | "monthly" | "month" | "thirty_day" | "30_day" | "30day" => "30d".to_owned(),
        _ if lower.contains("seven_day") || lower.contains("sevenday") || lower.contains("week") => "7d".to_owned(),
        _ if lower.contains("thirty_day") || lower.contains("30_day") || lower.contains("30day") => "30d".to_owned(),
        _ if lower.contains("five_hour") || lower.contains("5_hour") => "5h".to_owned(),
        _ => trimmed.to_owned(),
    }
}

fn window_minutes_for_label(label: &str) -> Option<u64> {
    match label {
        "5h" => Some(300),
        "20h" => Some(1_200),
        "24h" | "1d" => Some(1_440),
        "7d" => Some(10_080),
        "30d" => Some(43_200),
        _ => None,
    }
}

fn infer_window_from_reset(reset_epoch: Option<u64>, now_epoch_secs: u64) -> String {
    let Some(ts) = reset_epoch else {
        return "5h".to_owned();
    };
    if ts <= now_epoch_secs {
        return "5h".to_owned();
    }
    let diff_secs = ts - now_epoch_secs;
    if diff_secs > 30 * 3_600 {
        "7d".to_owned()
    } else if diff_secs > 6 * 3_600 + 1_800 {
        "20h".to_owned()
    } else {
        "5h".to_owned()
    }
}

fn window_sort_rank(win: &str) -> u8 {
    match win {
        "5h" => 0,
        "20h" => 1,
        "24h" | "1d" => 2,
        "7d" => 3,
        _ => 4,
    }
}

fn classify_model_family(model_id: &str, display_name: &str) -> &'static str {
    let combined = format!("{} {}", model_id.to_ascii_lowercase(), display_name.to_ascii_lowercase());
    if combined.contains("gemini") {
        "gemini"
    } else if combined.contains("claude")
        || combined.contains("sonnet")
        || combined.contains("opus")
        || combined.contains("gpt")
    {
        "claude-gpt"
    } else {
        "other"
    }
}

fn model_matches_exact(active_model: &str, model_id: &str, display_name: &str) -> bool {
    let needle = active_model.trim();
    if needle.is_empty() {
        return false;
    }
    needle.eq_ignore_ascii_case(model_id.trim()) || needle.eq_ignore_ascii_case(display_name.trim())
}

fn model_matches_group(active_model: &str, group_id: &str, display_name: &str) -> bool {
    if model_matches_exact(active_model, group_id, display_name) {
        return true;
    }
    let needle_fam = classify_model_family(active_model, active_model);
    if needle_fam == "other" {
        return false;
    }
    needle_fam == classify_model_family(group_id, display_name)
}

fn summarize_pooled_models(
    family: &str,
    members: &[(String, String)],
    effective_model: &str,
    exact_active: bool,
) -> (String, String) {
    if members.len() == 1 {
        let (mid, dn) = &members[0];
        return (sanitize_slug(mid), dn.clone());
    }
    if exact_active {
        if let Some((mid, dn)) = members.iter().find(|(m, d)| model_matches_exact(effective_model, m, d)) {
            return (sanitize_slug(mid), dn.clone());
        }
    }
    match family {
        "gemini" => {
            if !effective_model.is_empty() && classify_model_family(effective_model, effective_model) == "gemini" {
                ("gemini-models".to_owned(), format!("Gemini Models ({effective_model})"))
            } else {
                ("gemini-models".to_owned(), "Gemini Models".to_owned())
            }
        }
        "claude-gpt" => ("claude-and-gpt-models".to_owned(), "Claude and GPT models".to_owned()),
        _ => {
            let first = &members[0];
            (sanitize_slug(&first.0), first.1.clone())
        }
    }
}
