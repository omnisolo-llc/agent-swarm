use std::sync::Arc;

use agent_swarm_workflow::{
    LocalBroadcastMesh, MeshEvent, MeshTopic, TOPIC_ALERTS, TOPIC_DELIBERATION, TOPIC_TASKS, TeammateMesh,
    WorkflowError,
};
use serde_json::json;

fn event(topic: impl Into<MeshTopic>, n: i64) -> MeshEvent {
    MeshEvent::new(topic, "agent-1", "note", json!({ "n": n }), n)
}

fn n_of(e: &MeshEvent) -> i64 {
    e.payload["n"].as_i64().unwrap()
}

#[test]
fn topics_map_to_well_known_names_and_round_trip_through_serde() {
    assert_eq!(MeshTopic::Tasks.as_str(), TOPIC_TASKS);
    assert_eq!(MeshTopic::from(TOPIC_DELIBERATION), MeshTopic::Deliberation);
    assert_eq!(MeshTopic::from(TOPIC_ALERTS), MeshTopic::Alerts);
    assert_eq!(MeshTopic::from("team:ops"), MeshTopic::Custom("team:ops".into()));
    let e = event("team:ops", 1);
    let wire = serde_json::to_value(&e).unwrap();
    assert_eq!(wire["topic"], "team:ops");
    assert_eq!(serde_json::from_value::<MeshEvent>(wire).unwrap(), e);
}

#[tokio::test]
async fn live_events_fan_out_to_every_subscriber_in_order() {
    let mesh = LocalBroadcastMesh::default();
    let mut a = mesh.subscribe(&MeshTopic::Tasks);
    let mut b = mesh.subscribe(&MeshTopic::Tasks);
    for n in 0..3 {
        mesh.publish(event(MeshTopic::Tasks, n)).unwrap();
    }
    for sub in [&mut a, &mut b] {
        for n in 0..3 {
            assert_eq!(n_of(&sub.recv().await.unwrap()), n);
        }
        assert!(sub.try_recv().is_none());
    }
}

#[tokio::test]
async fn late_joiner_replays_recent_history_then_goes_live_without_duplicates() {
    let mesh = LocalBroadcastMesh::new(3, 16);
    for n in 0..5 {
        mesh.publish(event(MeshTopic::Alerts, n)).unwrap();
    }
    let replayed: Vec<i64> = mesh.replay(&MeshTopic::Alerts).iter().map(n_of).collect();
    assert_eq!(replayed, [2, 3, 4], "ring buffer keeps only the newest 3");

    let mut late = mesh.subscribe(&MeshTopic::Alerts);
    mesh.publish(event(MeshTopic::Alerts, 5)).unwrap();
    let mut seen = Vec::new();
    for _ in 0..4 {
        seen.push(n_of(&late.recv().await.unwrap()));
    }
    assert_eq!(seen, [2, 3, 4, 5]);
    assert!(late.try_recv().is_none());
}

#[tokio::test]
async fn topics_are_isolated_and_invalid_events_rejected() {
    let mesh = LocalBroadcastMesh::default();
    let mut tasks = mesh.subscribe(&MeshTopic::Tasks);
    mesh.publish(event(MeshTopic::Alerts, 1)).unwrap();
    assert!(tasks.try_recv().is_none());
    assert!(mesh.replay(&MeshTopic::Custom("never-used".into())).is_empty());
    assert!(matches!(mesh.publish(event("", 1)), Err(WorkflowError::Mesh(_))));
    let mut no_sender = event(MeshTopic::Tasks, 1);
    no_sender.sender_id.clear();
    assert!(matches!(mesh.publish(no_sender), Err(WorkflowError::Mesh(_))));
}

#[tokio::test]
async fn slow_subscriber_lag_is_counted_and_stream_continues() {
    let mesh = LocalBroadcastMesh::new(1, 2);
    let mut slow = mesh.subscribe(&MeshTopic::Tasks);
    for n in 0..6 {
        mesh.publish(event(MeshTopic::Tasks, n)).unwrap();
    }
    let first = slow.recv().await.unwrap();
    assert_eq!(n_of(&first), 4, "oldest events were dropped for the slow reader");
    assert_eq!(slow.lagged(), 4);
    assert_eq!(n_of(&slow.recv().await.unwrap()), 5);
}

#[tokio::test]
async fn mesh_works_across_tasks_and_ends_when_dropped() {
    let mesh = Arc::new(LocalBroadcastMesh::default());
    let mut sub = mesh.subscribe(&MeshTopic::Custom("jobs".into()));
    let publisher = Arc::clone(&mesh);
    let handle = tokio::spawn(async move {
        publisher.publish(event("jobs", 42)).unwrap();
    });
    assert_eq!(n_of(&sub.recv().await.unwrap()), 42);
    handle.await.unwrap();
    drop(mesh);
    assert!(sub.recv().await.is_none(), "stream closes once the mesh is gone");
}
