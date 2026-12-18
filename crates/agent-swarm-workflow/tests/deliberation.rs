use std::sync::Arc;

use agent_swarm_workflow::{
    CritiqueVerdict as V, DagTaskSpec, Deliberation, DeliberationConfig, DeliberationPhase as P, LocalBroadcastMesh,
    MeshTopic, SqliteTaskQueueStore, TaskDag, TaskQueueStore, TeammateMesh, TurnKind, WorkflowError,
};
use serde_json::json;

fn plan(id: &str, extra: bool) -> TaskDag {
    let mut d = TaskDag::new(id);
    d.add_task(DagTaskSpec::new("build", id, "build"));
    d.add_task(DagTaskSpec::new("test", id, "test").with_dependencies(["build"]));
    if extra {
        d.add_task(DagTaskSpec::new("docs", id, "docs").with_dependencies(["test"]));
    }
    d
}

fn session(config: DeliberationConfig) -> (Deliberation, Arc<LocalBroadcastMesh>) {
    let mesh = Arc::new(LocalBroadcastMesh::default());
    let d = Deliberation::new("s1", config, mesh.clone(), 0).unwrap();
    (d, mesh)
}

fn transitions(mesh: &LocalBroadcastMesh) -> Vec<(String, String)> {
    mesh.replay(&MeshTopic::Deliberation)
        .iter()
        .map(|e| {
            assert_eq!(e.kind, "phase_transition");
            (e.payload["from"].as_str().unwrap().to_owned(), e.payload["to"].as_str().unwrap().to_owned())
        })
        .collect()
}

#[test]
fn full_lifecycle_materializes_plan_and_publishes_every_transition() {
    let (mut d, mesh) = session(DeliberationConfig::default());
    let store = SqliteTaskQueueStore::open_in_memory().unwrap();
    d.propose("alice", Some("fam-a"), plan("p1", false), "initial", 1).unwrap();
    assert_eq!(d.phase(), P::Critique);
    d.critique("bob", Some("fam-b"), V::RequestChanges, "add docs", 2).unwrap();
    assert_eq!(d.phase(), P::Revise);
    d.revise("alice", plan("p1", true), "docs added", 3).unwrap();
    assert_eq!(d.plan().unwrap().len(), 3);
    d.critique("bob", Some("fam-b"), V::Approve, "lgtm", 4).unwrap();
    assert_eq!(d.phase(), P::Approved);
    assert!(store.get_task("build").unwrap().is_none(), "nothing enqueued before Execute");

    d.execute(&store, 5).unwrap();
    assert_eq!(d.phase(), P::Execute);
    assert_eq!(store.plan_progress("p1").unwrap().pending, 3);
    assert!(d.complete(&store, 6).is_err(), "work is not finished yet");
    for (id, _) in [("build", 0), ("test", 0), ("docs", 0)] {
        let t = store.claim_next_ready("w", 100, 7).unwrap().unwrap();
        assert_eq!(t.task_id, id);
        store.complete_task(id, "w", t.attempt, &json!(null), 8).unwrap();
    }
    d.complete(&store, 9).unwrap();
    assert_eq!(d.phase(), P::Completed);

    let kinds: Vec<_> = d.history().iter().map(|t| t.kind).collect();
    assert_eq!(
        kinds,
        [
            TurnKind::Proposal,
            TurnKind::Critique(V::RequestChanges),
            TurnKind::Revision,
            TurnKind::Critique(V::Approve),
            TurnKind::Execution,
            TurnKind::Completion
        ]
    );
    assert!(d.history().iter().enumerate().all(|(i, t)| t.turn_index == i));
    let pairs = transitions(&mesh);
    let expected = [
        ("propose", "critique"),
        ("critique", "revise"),
        ("revise", "critique"),
        ("critique", "approved"),
        ("approved", "execute"),
        ("execute", "completed"),
    ];
    assert_eq!(pairs.len(), expected.len());
    for (got, want) in pairs.iter().zip(expected) {
        assert_eq!((got.0.as_str(), got.1.as_str()), want);
    }
}

#[test]
fn revision_rounds_are_bounded() {
    let (mut d, mesh) = session(DeliberationConfig { max_revision_rounds: 2, ..Default::default() });
    d.propose("alice", None, plan("p", false), "v1", 1).unwrap();
    for round in 0..2 {
        d.critique("bob", None, V::RequestChanges, "again", 2).unwrap();
        assert_eq!(d.phase(), P::Revise, "round {round}");
        d.revise("alice", plan("p", false), "fixed", 3).unwrap();
    }
    d.critique("bob", None, V::RequestChanges, "still bad", 4).unwrap();
    assert_eq!(d.phase(), P::Rejected);
    assert_eq!(transitions(&mesh).last().unwrap().1, "rejected");
    assert!(matches!(d.revise("alice", plan("p", false), "x", 5), Err(WorkflowError::InvalidPhase { .. })));
}

#[test]
fn zero_revision_rounds_and_explicit_reject_terminate_immediately() {
    let (mut d, _) = session(DeliberationConfig { max_revision_rounds: 0, ..Default::default() });
    d.propose("alice", None, plan("p", false), "v1", 1).unwrap();
    d.critique("bob", None, V::RequestChanges, "no", 2).unwrap();
    assert_eq!(d.phase(), P::Rejected);
    let (mut d, _) = session(DeliberationConfig::default());
    d.propose("alice", None, plan("p", false), "v1", 1).unwrap();
    d.critique("bob", None, V::Reject, "unsafe", 2).unwrap();
    assert_eq!(d.phase(), P::Rejected);
}

#[test]
fn quorum_requires_distinct_approvals_and_resets_on_revision() {
    let (mut d, _) = session(DeliberationConfig { min_approvals: 2, ..Default::default() });
    d.propose("alice", None, plan("p", false), "v1", 1).unwrap();
    d.critique("bob", None, V::Approve, "ok", 2).unwrap();
    assert_eq!((d.phase(), d.approval_count()), (P::Critique, 1));
    assert!(matches!(d.critique("bob", None, V::Approve, "again", 3), Err(WorkflowError::PolicyViolation(_))));
    d.critique("carol", None, V::RequestChanges, "tweak", 4).unwrap();
    assert_eq!(d.approval_count(), 0, "approvals apply to a single revision");
    d.revise("alice", plan("p", false), "tweaked", 5).unwrap();
    d.critique("bob", None, V::Approve, "ok", 6).unwrap();
    assert_eq!(d.phase(), P::Critique);
    d.critique("carol", None, V::Approve, "ok", 7).unwrap();
    assert_eq!(d.phase(), P::Approved);
}

#[test]
fn cross_family_critic_is_enforced() {
    let cfg = DeliberationConfig { require_cross_family_critic: true, ..Default::default() };
    let (mut d, _) = session(cfg.clone());
    assert!(matches!(d.propose("alice", None, plan("p", false), "v1", 1), Err(WorkflowError::PolicyViolation(_))));
    assert_eq!(d.phase(), P::Propose);
    d.propose("alice", Some("fam-a"), plan("p", false), "v1", 1).unwrap();
    for family in [Some("fam-a"), None] {
        assert!(matches!(d.critique("bob", family, V::Approve, "ok", 2), Err(WorkflowError::PolicyViolation(_))));
    }
    assert_eq!(d.phase(), P::Critique);
    d.critique("bob", Some("fam-b"), V::Approve, "ok", 3).unwrap();
    assert_eq!(d.phase(), P::Approved);
    assert_eq!(d.history().last().unwrap().model_family.as_deref(), Some("fam-b"));
}

#[test]
fn guards_reject_self_critique_wrong_actor_wrong_phase_and_invalid_plans() {
    let (mut d, _) = session(DeliberationConfig::default());
    assert!(matches!(d.critique("bob", None, V::Approve, "", 1), Err(WorkflowError::InvalidPhase { .. })));
    let mut cyclic = TaskDag::new("p");
    cyclic.add_task(DagTaskSpec::new("a", "p", "a").with_dependencies(["a"]));
    assert!(matches!(d.propose("alice", None, cyclic, "bad", 1), Err(WorkflowError::InvalidDag(_))));
    assert_eq!(d.phase(), P::Propose);
    d.propose("alice", None, plan("p", false), "v1", 2).unwrap();
    assert!(matches!(d.critique("alice", None, V::Approve, "me", 3), Err(WorkflowError::PolicyViolation(_))));
    d.critique("bob", None, V::RequestChanges, "fix", 4).unwrap();
    assert!(matches!(d.revise("mallory", plan("p", false), "", 5), Err(WorkflowError::PolicyViolation(_))));
    assert!(matches!(d.revise("alice", TaskDag::new("p"), "", 5), Err(WorkflowError::InvalidDag(_))));
    assert_eq!(d.phase(), P::Revise);
    let store = SqliteTaskQueueStore::open_in_memory().unwrap();
    assert!(matches!(d.execute(&store, 6), Err(WorkflowError::InvalidPhase { .. })));
}

#[test]
fn timeout_moves_session_to_timed_out_before_execution() {
    let (mut d, mesh) = session(DeliberationConfig { timeout_ms: Some(100), ..Default::default() });
    d.propose("alice", None, plan("p", false), "v1", 10).unwrap();
    assert!(!d.check_timeout(50).unwrap());
    assert!(matches!(d.critique("bob", None, V::Approve, "late", 100), Err(WorkflowError::TimedOut)));
    assert_eq!(d.phase(), P::TimedOut);
    assert_eq!(transitions(&mesh).last().unwrap().1, "timed_out");
    assert!(!d.check_timeout(500).unwrap(), "terminal sessions do not time out again");

    let (mut d, _) = session(DeliberationConfig { timeout_ms: Some(10), ..Default::default() });
    assert!(d.check_timeout(10).unwrap());
    assert_eq!(d.phase(), P::TimedOut);
}

#[test]
fn failed_materialization_keeps_session_approved() {
    let (mut d, _) = session(DeliberationConfig::default());
    let store = SqliteTaskQueueStore::open_in_memory().unwrap();
    store.enqueue_plan(&plan("p", false), 0).unwrap(); // plan id already taken
    d.propose("alice", None, plan("p", false), "v1", 1).unwrap();
    d.critique("bob", None, V::Approve, "ok", 2).unwrap();
    assert!(matches!(d.execute(&store, 3), Err(WorkflowError::DuplicatePlan(_))));
    assert_eq!(d.phase(), P::Approved);
    assert_eq!(d.history().len(), 2, "no execution turn recorded on failure");
}

#[test]
fn zero_min_approvals_is_rejected_at_construction() {
    let mesh = Arc::new(LocalBroadcastMesh::default());
    let cfg = DeliberationConfig { min_approvals: 0, ..Default::default() };
    assert!(matches!(Deliberation::new("s", cfg, mesh, 0), Err(WorkflowError::InvalidArgument(_))));
}
