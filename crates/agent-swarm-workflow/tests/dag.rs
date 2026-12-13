use std::collections::HashSet;

use agent_swarm_workflow::{DagTaskSpec, TaskDag, WorkflowError};

fn spec(id: &str, deps: &[&str]) -> DagTaskSpec {
    DagTaskSpec::new(id, "plan-1", format!("task {id}")).with_dependencies(deps.iter().copied())
}

fn dag(tasks: Vec<DagTaskSpec>) -> TaskDag {
    let mut dag = TaskDag::new("plan-1");
    for t in tasks {
        dag.add_task(t);
    }
    dag
}

fn invalid(dag: &TaskDag) -> String {
    match dag.validate() {
        Err(WorkflowError::InvalidDag(msg)) => msg,
        other => panic!("expected InvalidDag, got {other:?}"),
    }
}

#[test]
fn valid_diamond_passes_and_orders_topologically() {
    let d = dag(vec![spec("d", &["b", "c"]), spec("b", &["a"]), spec("c", &["a"]), spec("a", &[])]);
    d.validate().unwrap();
    let order = d.topological_order().unwrap();
    let pos = |id: &str| order.iter().position(|x| x == id).unwrap();
    assert_eq!(order.len(), 4);
    assert!(pos("a") < pos("b") && pos("a") < pos("c"));
    assert!(pos("b") < pos("d") && pos("c") < pos("d"));
}

#[test]
fn rejects_cycles_self_edges_missing_duplicates_and_mismatch() {
    assert!(invalid(&dag(vec![spec("a", &["c"]), spec("b", &["a"]), spec("c", &["b"])])).contains("cycle"));
    assert!(invalid(&dag(vec![spec("a", &["a"])])).contains("depends on itself"));
    assert!(invalid(&dag(vec![spec("a", &["ghost"])])).contains("missing task ghost"));
    assert!(invalid(&dag(vec![spec("a", &[]), spec("a", &[])])).contains("duplicate task id a"));
    assert!(invalid(&TaskDag::new("plan-1")).contains("no tasks"));
    let mut foreign = TaskDag::new("plan-1");
    foreign.add_task(DagTaskSpec::new("a", "other-plan", "x"));
    assert!(invalid(&foreign).contains("expected plan-1"));
    assert!(dag(vec![spec("a", &["c"]), spec("b", &["a"]), spec("c", &["b"])]).topological_order().is_err());
}

#[test]
fn ready_tasks_follow_completion_and_priority() {
    let d = dag(vec![spec("a", &[]).with_priority(1), spec("b", &[]).with_priority(9), spec("c", &["a", "b"])]);
    let mut done = HashSet::new();
    let ids =
        |d: &TaskDag, done: &HashSet<String>| d.ready_tasks(done).iter().map(|t| t.task_id.clone()).collect::<Vec<_>>();
    assert_eq!(ids(&d, &done), ["b", "a"]);
    done.insert("b".to_owned());
    assert_eq!(ids(&d, &done), ["a"]);
    done.insert("a".to_owned());
    assert_eq!(ids(&d, &done), ["c"]);
    done.insert("c".to_owned());
    assert!(ids(&d, &done).is_empty());
}

#[test]
fn blocked_by_and_dependents_are_direct_edges_even_when_added_out_of_order() {
    let d = dag(vec![spec("c", &["a", "b"]), spec("a", &[]), spec("b", &["a"])]);
    assert_eq!(d.blocked_by("c"), ["a", "b"]);
    assert_eq!(d.blocked_by("a"), Vec::<String>::new());
    assert_eq!(d.dependents("a"), ["b", "c"]);
    let done: HashSet<String> = ["a".to_owned()].into();
    assert_eq!(d.unmet_dependencies("c", &done), ["b"]);
    assert!(d.blocked_by("unknown").is_empty());
}

#[test]
fn serde_round_trip_preserves_graph() {
    let d = dag(vec![spec("a", &[]), spec("b", &["a"]).with_required_role("reviewer")]);
    let json = serde_json::to_string(&d).unwrap();
    let back: TaskDag = serde_json::from_str(&json).unwrap();
    back.validate().unwrap();
    assert_eq!(back.plan_id(), "plan-1");
    assert_eq!(back.blocked_by("b"), ["a"]);
    assert_eq!(back.task("b").unwrap().required_role.as_deref(), Some("reviewer"));
}
