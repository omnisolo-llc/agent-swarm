use super::*;

const T0: u64 = 1_700_000_000_000;

fn key(pool: &str, worker: &str) -> LatencyKey {
    LatencyKey::new(pool, worker, "acp")
}

fn within_1pct(actual: u64, expected: u64) -> bool {
    actual.abs_diff(expected) * 100 <= expected
}

#[test]
fn percentiles_are_accurate_for_uniform_samples() {
    let mut t = LatencyWindowTracker::default();
    let k = key("p", "w1");
    for v in 1..=1000u64 {
        t.record(&k, LatencyMetric::Ttft, v, T0);
    }
    let p = t.percentiles(&k, LatencyMetric::Ttft, RollingWindow::TenMinutes, T0).unwrap();
    assert_eq!(p.count, 1000);
    assert!(within_1pct(p.p50_ms, 500), "{p:?}");
    assert!(within_1pct(p.p90_ms, 900), "{p:?}");
    assert!(within_1pct(p.p99_ms, 990), "{p:?}");
    assert!(within_1pct(p.max_ms, 1000), "{p:?}");
    assert!(t.percentiles(&k, LatencyMetric::TurnLatency, RollingWindow::TenMinutes, T0).is_none());
}

#[test]
fn small_values_are_exact() {
    let mut t = LatencyWindowTracker::default();
    let k = key("p", "w1");
    for v in [10u64, 20, 30, 40, 50] {
        t.record(&k, LatencyMetric::TurnLatency, v, T0);
    }
    let p = t.percentiles(&k, LatencyMetric::TurnLatency, RollingWindow::SixtyMinutes, T0).unwrap();
    assert_eq!((p.p50_ms, p.p90_ms, p.p99_ms, p.max_ms), (30, 50, 50, 50));
}

#[test]
fn ten_minute_window_expires_but_sixty_minute_retains() {
    let mut t = LatencyWindowTracker::default();
    let k = key("p", "w1");
    t.record(&k, LatencyMetric::Ttft, 100, T0);
    let later = T0 + 15 * 60_000;
    assert!(t.percentiles(&k, LatencyMetric::Ttft, RollingWindow::TenMinutes, later).is_none());
    let p = t.percentiles(&k, LatencyMetric::Ttft, RollingWindow::SixtyMinutes, later).unwrap();
    assert_eq!(p.count, 1);
    let much_later = T0 + 70 * 60_000;
    assert!(t.percentiles(&k, LatencyMetric::Ttft, RollingWindow::SixtyMinutes, much_later).is_none());
    t.prune(much_later);
    assert_eq!(t.series_count(), 0);
}

#[test]
fn out_of_order_samples_land_in_their_bucket() {
    let mut t = LatencyWindowTracker::default();
    let k = key("p", "w1");
    t.record(&k, LatencyMetric::Ttft, 10, T0 + 5 * 60_000);
    t.record(&k, LatencyMetric::Ttft, 20, T0 + 60_000);
    t.record(&k, LatencyMetric::Ttft, 30, T0 + 3 * 60_000);
    let p = t.percentiles(&k, LatencyMetric::Ttft, RollingWindow::TenMinutes, T0 + 5 * 60_000).unwrap();
    assert_eq!((p.count, p.max_ms), (3, 30));
    let recent = t.percentiles(&k, LatencyMetric::Ttft, RollingWindow::TenMinutes, T0 + 12 * 60_000).unwrap();
    assert_eq!(recent.count, 2, "the T0+1m bucket expired from the 10m window");
}

#[test]
fn samples_are_clamped_and_keys_bounded() {
    let cfg = LatencyTrackerConfig { max_trackable_ms: 10_000, significant_figures: 2, max_keys: 2 };
    let mut t = LatencyWindowTracker::new(cfg);
    t.record(&key("p", "a"), LatencyMetric::Ttft, u64::MAX, T0);
    let p = t.percentiles(&key("p", "a"), LatencyMetric::Ttft, RollingWindow::TenMinutes, T0).unwrap();
    assert!(within_1pct(p.max_ms, 10_000));
    t.record(&key("p", "b"), LatencyMetric::Ttft, 5, T0 + 1);
    t.record(&key("p", "c"), LatencyMetric::Ttft, 5, T0 + 2);
    assert_eq!(t.series_count(), 2);
    assert!(t.percentiles(&key("p", "a"), LatencyMetric::Ttft, RollingWindow::TenMinutes, T0 + 2).is_none());
}

#[test]
fn worker_percentiles_merge_surfaces() {
    let mut t = LatencyWindowTracker::default();
    t.record(&LatencyKey::new("p", "w", "acp"), LatencyMetric::Ttft, 10, T0);
    t.record(&LatencyKey::new("p", "w", "cli"), LatencyMetric::Ttft, 20, T0);
    t.record(&LatencyKey::new("q", "w", "cli"), LatencyMetric::Ttft, 30, T0);
    let w = t.worker_percentiles("p", LatencyMetric::Ttft, RollingWindow::TenMinutes, T0);
    assert_eq!(w.len(), 1);
    assert_eq!(w["w"].count, 2);
    assert_eq!(t.pool_percentiles("q", LatencyMetric::Ttft, RollingWindow::TenMinutes, T0).unwrap().count, 1);
}

fn fill(t: &mut LatencyWindowTracker, pool: &str, worker: &str, ms: u64) {
    for i in 0..10 {
        t.record(&key(pool, worker), LatencyMetric::Ttft, ms, T0 + i);
    }
}

fn verdict(t: &LatencyWindowTracker, pool: &str) -> SlownessReport {
    classify_pool_slowness(
        t,
        pool,
        LatencyMetric::Ttft,
        RollingWindow::TenMinutes,
        &SlownessThresholds::default(),
        T0 + 100,
    )
}

#[test]
fn healthy_pool_verdict() {
    let mut t = LatencyWindowTracker::default();
    fill(&mut t, "p", "w1", 2_000);
    fill(&mut t, "p", "w2", 3_000);
    let r = verdict(&t, "p");
    assert_eq!(r.verdict, SlownessVerdict::Healthy);
    assert_eq!(r.evaluated_workers, 2);
    assert!(r.pool.is_some());
}

#[test]
fn single_slow_worker_is_localized() {
    let mut t = LatencyWindowTracker::default();
    fill(&mut t, "p", "w1", 2_000);
    fill(&mut t, "p", "w2", 2_500);
    fill(&mut t, "p", "w3", 45_000);
    let r = verdict(&t, "p");
    assert_eq!(r.verdict, SlownessVerdict::LocalizedSlowWorker { slow_worker_ids: vec!["w3".into()] });
}

#[test]
fn majority_slow_is_pool_wide() {
    let mut t = LatencyWindowTracker::default();
    fill(&mut t, "p", "w1", 2_000);
    fill(&mut t, "p", "w2", 40_000);
    fill(&mut t, "p", "w3", 50_000);
    let r = verdict(&t, "p");
    assert_eq!(r.verdict, SlownessVerdict::PoolWideOverload { slow_worker_ids: vec!["w2".into(), "w3".into()] });
}

#[test]
fn lone_slow_worker_without_peers_is_pool_wide() {
    let mut t = LatencyWindowTracker::default();
    fill(&mut t, "p", "w1", 40_000);
    assert!(matches!(verdict(&t, "p").verdict, SlownessVerdict::PoolWideOverload { .. }));
}

#[test]
fn insufficient_samples_are_ignored() {
    let mut t = LatencyWindowTracker::default();
    t.record(&key("p", "w1"), LatencyMetric::Ttft, 90_000, T0);
    let r = verdict(&t, "p");
    assert_eq!(r.verdict, SlownessVerdict::Healthy);
    assert_eq!(r.evaluated_workers, 0);
    assert_eq!(verdict(&t, "missing").pool, None);
}

fn pool(id: &str, tier: CapabilityTier, arena: bool, remaining: f64, p90: Option<u64>) -> LatencySwitchPool {
    LatencySwitchPool { pool_id: id.into(), tier, is_arena_pool: arena, remaining_pct: remaining, p90_ttft_ms: p90 }
}

fn input(candidates: Vec<LatencySwitchPool>) -> LatencySwitchInput {
    LatencySwitchInput {
        current: pool("cur", CapabilityTier::Frontier, false, 50.0, None),
        observed_wait_ms: 31_000,
        verdict: None,
        current_worker_id: None,
        candidates,
        last_switch_at_ms: None,
        now_ms: T0,
    }
}

#[test]
fn switches_to_fastest_same_tier_pool() {
    let p = LatencyAutoSwitchPolicy::default();
    let i = input(vec![
        pool("fast-other-tier", CapabilityTier::Fast, false, 90.0, Some(500)),
        pool("arena", CapabilityTier::Frontier, true, 90.0, Some(100)),
        pool("low-quota", CapabilityTier::Frontier, false, 5.0, Some(200)),
        pool("slow", CapabilityTier::Frontier, false, 90.0, Some(40_000)),
        pool("b", CapabilityTier::Frontier, false, 60.0, Some(4_000)),
        pool("a", CapabilityTier::Frontier, false, 80.0, Some(4_000)),
        pool("unknown", CapabilityTier::Frontier, false, 99.0, None),
    ]);
    assert_eq!(
        evaluate_latency_switch(&p, &i),
        LatencySwitchDecision::SwitchPool { to_pool_id: "a".into(), tier: CapabilityTier::Frontier }
    );
}

#[test]
fn unknown_latency_candidate_is_last_resort() {
    let p = LatencyAutoSwitchPolicy::default();
    let i = input(vec![pool("unknown", CapabilityTier::Frontier, false, 99.0, None)]);
    assert!(matches!(evaluate_latency_switch(&p, &i), LatencySwitchDecision::SwitchPool { .. }));
}

#[test]
fn stay_reasons_are_fail_closed() {
    let p = LatencyAutoSwitchPolicy::default();
    let cands = vec![pool("a", CapabilityTier::Frontier, false, 80.0, Some(1_000))];
    let stay = |r| LatencySwitchDecision::Stay { reason: r };

    let disabled = LatencyAutoSwitchPolicy { enabled: false, ..p };
    assert_eq!(evaluate_latency_switch(&disabled, &input(cands.clone())), stay(LatencyStayReason::PolicyDisabled));

    let mut arena = input(cands.clone());
    arena.current.is_arena_pool = true;
    assert_eq!(evaluate_latency_switch(&p, &arena), stay(LatencyStayReason::ArenaPool));

    let mut fast = input(cands.clone());
    fast.observed_wait_ms = 29_999;
    assert_eq!(evaluate_latency_switch(&p, &fast), stay(LatencyStayReason::BelowThreshold));
    fast.current.p90_ttft_ms = Some(30_000);
    assert!(matches!(evaluate_latency_switch(&p, &fast), LatencySwitchDecision::SwitchPool { .. }));

    let mut cool = input(cands.clone());
    cool.last_switch_at_ms = Some(T0 - 1_000);
    assert_eq!(evaluate_latency_switch(&p, &cool), stay(LatencyStayReason::CooldownActive));
    cool.last_switch_at_ms = Some(T0 - p.cooldown_ms);
    assert!(matches!(evaluate_latency_switch(&p, &cool), LatencySwitchDecision::SwitchPool { .. }));

    assert_eq!(evaluate_latency_switch(&p, &input(vec![])), stay(LatencyStayReason::NoSameTierCandidate));
    let nan = input(vec![pool("n", CapabilityTier::Frontier, false, f64::NAN, Some(1))]);
    assert_eq!(evaluate_latency_switch(&p, &nan), stay(LatencyStayReason::NoSameTierCandidate));
}

#[test]
fn localized_slow_worker_reslots_in_same_pool() {
    let p = LatencyAutoSwitchPolicy::default();
    let mut i = input(vec![pool("a", CapabilityTier::Frontier, false, 80.0, Some(1_000))]);
    i.verdict = Some(SlownessVerdict::LocalizedSlowWorker { slow_worker_ids: vec!["w3".into()] });
    i.current_worker_id = Some("w3".into());
    assert_eq!(evaluate_latency_switch(&p, &i), LatencySwitchDecision::ReslotSamePool { slow_worker_id: "w3".into() });
    i.current_worker_id = Some("w1".into());
    assert!(matches!(evaluate_latency_switch(&p, &i), LatencySwitchDecision::SwitchPool { .. }));
}

#[test]
fn verdict_serializes_with_tag() {
    let v = SlownessVerdict::PoolWideOverload { slow_worker_ids: vec!["w".into()] };
    let json = serde_json::to_value(&v).unwrap();
    assert_eq!(json["verdict"], "pool_wide_overload");
}
