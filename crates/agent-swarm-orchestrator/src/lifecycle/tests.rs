use super::*;
use agent_swarm_core::{ModifiedFileEntry, ModifiedFileStatus};

const NOW: u64 = 1_700_000_000_000;

fn ok_ctx() -> RecoveryGuardContext {
    RecoveryGuardContext { target_remaining_pct: Some(50.0), now_ms: NOW, ..Default::default() }
}

#[test]
fn guards_pass_when_safe() {
    assert_eq!(check_recovery_guards(&ok_ctx()), Ok(()));
    assert_eq!(RecoveryGuardContext::default().min_retry_cooldown_ms, 180_000);
}

#[test]
fn each_guard_refuses_independently() {
    type Case = (fn(&mut RecoveryGuardContext), RecoveryGuardRefusal);
    let cases: [Case; 7] = [
        (|c| c.is_arena_pool = true, RecoveryGuardRefusal::ArenaPool),
        (|c| c.awaiting_permission = true, RecoveryGuardRefusal::AwaitingHumanPermission),
        (|c| c.awaiting_question_answer = true, RecoveryGuardRefusal::AwaitingHumanAnswer),
        (|c| c.turn_manually_stopped = true, RecoveryGuardRefusal::ManuallyStopped),
        (|c| c.target_remaining_pct = Some(9.99), RecoveryGuardRefusal::TargetQuotaLow { remaining_pct: 9.99 }),
        (|c| c.target_remaining_pct = None, RecoveryGuardRefusal::TargetQuotaUnknown),
        (|c| c.last_retry_at_ms = Some(NOW - 60_000), RecoveryGuardRefusal::RetryCooldown { remaining_ms: 120_000 }),
    ];
    for (mutate, expected) in cases {
        let mut c = ok_ctx();
        mutate(&mut c);
        assert_eq!(check_recovery_guards(&c), Err(vec![expected]));
    }
    let mut c = ok_ctx();
    c.target_remaining_pct = Some(f64::NAN);
    assert_eq!(check_recovery_guards(&c), Err(vec![RecoveryGuardRefusal::TargetQuotaUnknown]));
    c.target_remaining_pct = Some(10.0);
    c.last_retry_at_ms = Some(NOW - 180_000);
    assert_eq!(check_recovery_guards(&c), Ok(()));
}

#[test]
fn guards_report_all_refusals() {
    let c =
        RecoveryGuardContext { is_arena_pool: true, turn_manually_stopped: true, now_ms: NOW, ..Default::default() };
    let refusals = check_recovery_guards(&c).unwrap_err();
    assert_eq!(refusals.len(), 3);
}

fn target(id: &str, window: u64, pct: f64, arena: bool) -> FailoverTarget {
    FailoverTarget {
        pool_id: id.into(),
        model_id: format!("{id}-model"),
        context_window_tokens: window,
        remaining_pct: pct,
        is_arena_pool: arena,
    }
}

#[test]
fn failover_picks_first_fitting_target() {
    let cands = [
        target("arena", 1_000_000, 90.0, true),
        target("low", 1_000_000, 5.0, false),
        target("small", 200_000, 90.0, false),
        target("good", 400_000, 40.0, false),
        target("also-good", 1_000_000, 90.0, false),
    ];
    let plan = plan_zero_loss_failover("s1", &ok_ctx(), 300_000, 16_384, &cands).unwrap();
    assert_eq!(plan.target_pool_id, "good");
    assert_eq!(plan.target_model_id, "good-model");
    assert_eq!(plan.required_tokens, 316_384);
    assert_eq!(plan.headroom_tokens, 100_000);
    assert!(plan.preserve_full_history && plan.carry_session_capsule);
}

#[test]
fn failover_exact_fit_and_no_target() {
    let plan = plan_zero_loss_failover("s", &ok_ctx(), 100, 28, &[target("t", 128, 50.0, false)]).unwrap();
    assert_eq!(plan.headroom_tokens, 28);
    let err = plan_zero_loss_failover("s", &ok_ctx(), 101, 28, &[target("t", 128, 50.0, false)]).unwrap_err();
    let FailoverRefusal::NoEligibleTarget { rejections } = err else { panic!("unexpected {err:?}") };
    assert_eq!(
        rejections,
        vec![(
            "t".to_owned(),
            FailoverTargetRejection::ContextWindowTooSmall { context_window_tokens: 128, required_tokens: 129 }
        )]
    );
    assert!(matches!(
        plan_zero_loss_failover("s", &ok_ctx(), 1, 1, &[]),
        Err(FailoverRefusal::NoEligibleTarget { rejections }) if rejections.is_empty()
    ));
}

#[test]
fn failover_session_guards_block_everything() {
    let ctx = RecoveryGuardContext { awaiting_permission: true, ..ok_ctx() };
    let err = plan_zero_loss_failover("s", &ctx, 1, 1, &[target("t", 1_000, 90.0, false)]).unwrap_err();
    assert_eq!(err, FailoverRefusal::SessionGuards { refusals: vec![RecoveryGuardRefusal::AwaitingHumanPermission] });
    let ctx = RecoveryGuardContext { is_arena_pool: true, ..ok_ctx() };
    assert!(matches!(plan_zero_loss_failover("s", &ctx, 1, 1, &[]), Err(FailoverRefusal::SessionGuards { .. })));
}

#[test]
fn overload_retry_is_bounded() {
    let p = OverloadRetryPolicy::default();
    let delays: Vec<u64> = (0..5)
        .map(|a| match p.next(a, 0) {
            OverloadRetryDecision::RetrySilently { delay_ms, attempt } => {
                assert_eq!(attempt, a + 1);
                delay_ms
            }
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(delays, [2_000, 4_000, 8_000, 15_000, 15_000]);
    assert_eq!(p.next(2, 55_000), OverloadRetryDecision::RetrySilently { attempt: 3, delay_ms: 5_000 });
    assert_eq!(p.next(2, 60_000), OverloadRetryDecision::BudgetExhausted);
    assert_eq!(p.next(8, 0), OverloadRetryDecision::AttemptsExhausted);
    let huge = OverloadRetryPolicy { max_attempts: u32::MAX, ..p };
    assert!(matches!(huge.next(200, 0), OverloadRetryDecision::RetrySilently { delay_ms: 15_000, .. }));
}

#[test]
fn stall_detector_threshold() {
    let d = StallDetector::default();
    assert_eq!(d.evaluate(false, 0, NOW), StallStatus::NotWorking);
    assert_eq!(d.evaluate(true, NOW - 1_199_999, NOW), StallStatus::Active { idle_ms: 1_199_999 });
    assert_eq!(d.evaluate(true, NOW - 1_200_000, NOW), StallStatus::Stalled { idle_ms: 1_200_000 });
    assert_eq!(d.evaluate(true, NOW + 5, NOW), StallStatus::Active { idle_ms: 0 });
}

#[test]
fn compaction_window_and_thresholds() {
    let p = CompactionPlanner::default();
    let base = CompactionInput { idle_ms: 200_000, total_tokens: 250_000, ..Default::default() };
    assert_eq!(p.evaluate(&base), CompactionDecision::Compact);
    assert_eq!(p.evaluate(&CompactionInput { is_working: true, ..base }), CompactionDecision::SkipWorking);
    assert_eq!(p.evaluate(&CompactionInput { idle_ms: 179_999, ..base }), CompactionDecision::SkipIdleTooShort);
    assert_eq!(p.evaluate(&CompactionInput { idle_ms: 180_000, ..base }), CompactionDecision::Compact);
    assert_eq!(p.evaluate(&CompactionInput { idle_ms: 288_000, ..base }), CompactionDecision::Compact);
    assert_eq!(p.evaluate(&CompactionInput { idle_ms: 288_001, ..base }), CompactionDecision::SkipCacheCold);
    let small = CompactionInput { total_tokens: 249_999, ..base };
    assert_eq!(p.evaluate(&small), CompactionDecision::SkipBelowTokenThreshold);
    let new = CompactionInput { new_tokens_since_last_compaction: 100_000, ..small };
    assert_eq!(p.evaluate(&new), CompactionDecision::Compact);
}

#[test]
fn compaction_loop_breaker() {
    let p = CompactionPlanner::default();
    assert!(p.shrank(300_000, 200_000));
    assert!(p.shrank(100_000, 90_000));
    assert!(!p.shrank(100_000, 90_001));
    assert!(!p.shrank(100_000, 120_000));
    assert!(!p.shrank(0, 0));
    let stuck = CompactionInput {
        idle_ms: 200_000,
        total_tokens: 400_000,
        new_tokens_since_last_compaction: 5_000,
        last_compaction: Some((400_000, 395_000)),
        ..Default::default()
    };
    assert_eq!(p.evaluate(&stuck), CompactionDecision::SkipNonShrinkingLoop);
    let fresh = CompactionInput { new_tokens_since_last_compaction: 100_000, ..stuck };
    assert_eq!(p.evaluate(&fresh), CompactionDecision::Compact);
    let shrank = CompactionInput { last_compaction: Some((600_000, 300_000)), ..stuck };
    assert_eq!(p.evaluate(&shrank), CompactionDecision::Compact);
}

#[test]
fn keep_alive_is_opt_in_and_bounded() {
    let off = KeepAlivePolicy::default();
    let idle = KeepAliveInput { idle_since_ms: NOW - 240_000, now_ms: NOW, ..Default::default() };
    assert_eq!(off.evaluate(&idle), KeepAliveDecision::Disabled);
    let p = KeepAlivePolicy { enabled: true, ..off };
    assert_eq!(p.evaluate(&idle), KeepAliveDecision::PingNow);
    let early = KeepAliveInput { now_ms: NOW - 1, ..idle };
    assert_eq!(p.evaluate(&early), KeepAliveDecision::NotDue { next_at_ms: NOW });
    let pinged = KeepAliveInput { last_ping_ms: Some(NOW - 60_000), attempts_this_idle: 1, ..idle };
    assert_eq!(p.evaluate(&pinged), KeepAliveDecision::NotDue { next_at_ms: NOW + 180_000 });
    assert_eq!(p.evaluate(&KeepAliveInput { attempts_this_idle: 12, ..idle }), KeepAliveDecision::Exhausted);
    let pauses = [
        (KeepAliveInput { is_working: true, ..idle }, KeepAlivePauseReason::Working),
        (KeepAliveInput { needs_approval: true, ..idle }, KeepAlivePauseReason::NeedsApproval),
        (KeepAliveInput { attached: true, ..idle }, KeepAlivePauseReason::Attached),
        (KeepAliveInput { quota_blocked: true, ..idle }, KeepAlivePauseReason::QuotaBlocked),
    ];
    for (input, reason) in pauses {
        assert_eq!(p.evaluate(&input), KeepAliveDecision::Paused { reason });
    }
}

#[test]
fn rollover_triggers_snooze_and_handoff() {
    let p = RolloverPolicy::default();
    assert_eq!(p.evaluate(2, NOW - 1_000, None, false, NOW), RolloverDecision::NotNeeded);
    assert_eq!(
        p.evaluate(3, NOW, None, false, NOW),
        RolloverDecision::Offer { trigger: RolloverTrigger::CompactionCount }
    );
    let week = 7 * DAY_MS;
    assert_eq!(
        p.evaluate(0, NOW - week, None, false, NOW),
        RolloverDecision::Offer { trigger: RolloverTrigger::SessionAge }
    );
    assert_eq!(p.evaluate(0, NOW - week + 1, None, false, NOW), RolloverDecision::NotNeeded);
    let until = p.snooze_until(NOW);
    assert_eq!(until, NOW + DAY_MS);
    assert_eq!(p.evaluate(5, NOW, Some(until), false, NOW + 1), RolloverDecision::Snoozed { until_ms: until });
    assert!(matches!(p.evaluate(5, NOW, Some(until), false, until), RolloverDecision::Offer { .. }));
    assert_eq!(p.evaluate(5, NOW, None, true, NOW), RolloverDecision::DeferredWhileWorking);

    let files = ModifiedFilesHandoffPacket {
        branch: Some("feature".into()),
        base_commit: None,
        files: vec![ModifiedFileEntry {
            path: "src/lib.rs".into(),
            status: ModifiedFileStatus::Modified,
            summary: None,
        }],
    };
    let h = build_session_rollover_handoff("s1", RolloverTrigger::SessionAge, 1, NOW - week, files.clone(), NOW);
    assert_eq!(h.session_age_ms, week);
    assert_eq!(h.modified_files, files);
    let json = serde_json::to_value(&h).unwrap();
    assert_eq!(json["trigger"], "session_age");
}
