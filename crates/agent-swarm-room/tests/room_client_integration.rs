//! End-to-end loopback HTTP tests for `agent-swarm-room` against a stateful
//! in-process Axum implementation of the `agent-room` v0.1.0 wire contract.

use agent_swarm_room::{
    AgentConsentConfig, AgentConsentRecord, AgentRoomClient, AgentRoomClientConfig, CloseThreadRequest,
    ConsensusVerdict, ConsensusVerdictKind, DiscussionOutcome, DiscussionParticipant, OpenThreadRequest,
    PostMessageRequest, PostMessageResponse, RoomError, ThreadMessageRecord, ThreadMessageRole, ThreadRecord,
    ThreadState, ThreadStatus, ThreadVerdictVote, sign_timestamped_callback_payload, verify_callback_signature,
    verify_timestamped_callback_signature,
};
use async_trait::async_trait;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;

const TEST_API_KEY: &str = "ark_test_key_0123456789abcdef";

#[derive(Default)]
struct RoomServerState {
    consents: HashMap<(String, String), AgentConsentRecord>,
    threads: HashMap<(String, String), ThreadState>,
    next_id: u64,
}

type SharedState = Arc<Mutex<RoomServerState>>;

fn check_auth(headers: &HeaderMap) -> Result<String, (StatusCode, Json<Value>)> {
    let key = headers.get("X-Agent-Room-Key").and_then(|v| v.to_str().ok()).unwrap_or("");
    if key != TEST_API_KEY {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": { "code": "UNAUTHORIZED", "message": "Invalid API key" } })),
        ));
    }
    let tenant = headers
        .get("X-Tenant-Id")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("default")
        .to_owned();
    Ok(tenant)
}

async fn put_consent(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
    Json(req): Json<AgentConsentConfig>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let tenant_id = check_auth(&headers)?;
    let record = AgentConsentRecord {
        app_id: "app_test".to_owned(),
        tenant_id: tenant_id.clone(),
        agent_id: agent_id.clone(),
        owner_id: req.owner_id,
        enabled: req.enabled,
        allowed_topics: req.allowed_topics.unwrap_or_default(),
        max_concurrent_threads: req.max_concurrent_threads.unwrap_or(5),
        updated_at_utc: "2026-12-12T17:00:00Z".to_owned(),
    };
    state.lock().unwrap().consents.insert((tenant_id, agent_id), record.clone());
    Ok(Json(json!({ "consent": record })))
}

async fn get_consent(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let tenant_id = check_auth(&headers)?;
    let guard = state.lock().unwrap();
    match guard.consents.get(&(tenant_id, agent_id)) {
        Some(record) => Ok(Json(json!({ "consent": record }))),
        None => Err((
            StatusCode::NOT_FOUND,
            Json(json!({ "error": { "code": "CONSENT_NOT_FOUND", "message": "Consent not found" } })),
        )),
    }
}

async fn open_thread(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path(room_id): Path<String>,
    Json(req): Json<OpenThreadRequest>,
) -> Result<(StatusCode, Json<ThreadState>), (StatusCode, Json<Value>)> {
    let tenant_id = check_auth(&headers)?;
    let mut guard = state.lock().unwrap();
    guard.next_id += 1;
    let thread_id = format!("thr_{}", guard.next_id);
    let deadline_secs = req.deadline_seconds.unwrap_or(120);
    let now_ms = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64;
    let quorum = req.quorum_min.unwrap_or(1);
    let thread = ThreadRecord {
        thread_id: thread_id.clone(),
        app_id: "app_test".to_owned(),
        tenant_id,
        room_id: room_id.clone(),
        topic: req.topic,
        kind: req.kind,
        proposal_json: req.proposal_json,
        initiator_agent_id: req.initiator_agent_id,
        invited_agent_ids: req.invited_agent_ids,
        excluded_agents: Vec::new(),
        deadline_seconds: deadline_secs,
        deadline_at_ms: now_ms + i64::from(deadline_secs) * 1000,
        deadline_at_utc: "2026-12-12T17:02:00Z".to_owned(),
        quorum_min: quorum,
        max_turns_per_agent: req.max_turns_per_agent.unwrap_or(2),
        early_close_on_quorum: req.early_close_on_quorum,
        callback_url: req.callback_url,
        notify_hub_route: req.notify_hub_route,
        status: ThreadStatus::Open,
        created_at_utc: "2026-12-12T17:00:00Z".to_owned(),
        closed_at_utc: None,
    };
    let snapshot = ThreadState { thread, messages: Vec::new(), verdict: None };
    guard.threads.insert((room_id, thread_id), snapshot.clone());
    Ok((StatusCode::CREATED, Json(snapshot)))
}

async fn get_thread(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path((room_id, thread_id)): Path<(String, String)>,
) -> Result<Json<ThreadState>, (StatusCode, Json<Value>)> {
    let _tenant_id = check_auth(&headers)?;
    let guard = state.lock().unwrap();
    match guard.threads.get(&(room_id, thread_id)) {
        Some(snap) => Ok(Json(snap.clone())),
        None => Err((
            StatusCode::NOT_FOUND,
            Json(json!({ "error": { "code": "THREAD_NOT_FOUND", "message": "Thread not found" } })),
        )),
    }
}

async fn post_message(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path((room_id, thread_id)): Path<(String, String)>,
    Json(req): Json<PostMessageRequest>,
) -> Result<(StatusCode, Json<PostMessageResponse>), (StatusCode, Json<Value>)> {
    let _tenant_id = check_auth(&headers)?;
    let mut guard = state.lock().unwrap();
    guard.next_id += 1;
    let msg_id = format!("msg_{}", guard.next_id);
    let Some(snap) = guard.threads.get_mut(&(room_id.clone(), thread_id.clone())) else {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({ "error": { "code": "THREAD_NOT_FOUND", "message": "Thread not found" } })),
        ));
    };

    if snap.thread.status != ThreadStatus::Open {
        return Err((
            StatusCode::CONFLICT,
            Json(json!({ "error": { "code": "THREAD_CLOSED", "message": "Thread is already closed" } })),
        ));
    }

    let prior_turns = snap.messages.iter().filter(|m| m.agent_id == req.agent_id).count() as u32;
    if prior_turns >= snap.thread.max_turns_per_agent {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({
                "error": {
                    "code": "MAX_TURNS_EXCEEDED",
                    "message": "Agent reached max_turns_per_agent for this thread"
                }
            })),
        ));
    }

    let message = ThreadMessageRecord {
        message_id: msg_id,
        thread_id: thread_id.clone(),
        app_id: snap.thread.app_id.clone(),
        tenant_id: snap.thread.tenant_id.clone(),
        room_id: room_id.clone(),
        agent_id: req.agent_id,
        turn_number: prior_turns + 1,
        role: req.role,
        verdict: req.verdict,
        confidence: req.confidence,
        summary: req.summary,
        risks: req.risks,
        suggested_qty_pct: req.suggested_qty_pct,
        created_at_utc: "2026-12-12T17:00:10Z".to_owned(),
    };
    snap.messages.push(message.clone());

    let votes: Vec<&ThreadMessageRecord> =
        snap.messages.iter().filter(|m| m.role == ThreadMessageRole::Vote && m.verdict.is_some()).collect();
    if snap.thread.early_close_on_quorum && (votes.len() as u32) >= snap.thread.quorum_min {
        let mut approve_w = 0.0;
        let mut reject_w = 0.0;
        let mut modify_w = 0.0;
        let mut abstain_w = 0.0;
        for v in &votes {
            let w = v.confidence.unwrap_or(1.0);
            match v.verdict.unwrap() {
                ThreadVerdictVote::Approve => approve_w += w,
                ThreadVerdictVote::Reject => reject_w += w,
                ThreadVerdictVote::Modify => modify_w += w,
                ThreadVerdictVote::Abstain => abstain_w += w,
            }
        }
        let consensus = if approve_w >= reject_w && approve_w >= modify_w {
            ConsensusVerdictKind::Approve
        } else if reject_w >= modify_w {
            ConsensusVerdictKind::Reject
        } else {
            ConsensusVerdictKind::Modify
        };
        snap.thread.status = ThreadStatus::Decided;
        snap.thread.closed_at_utc = Some("2026-12-12T17:00:15Z".to_owned());
        snap.verdict = Some(ConsensusVerdict {
            thread_id,
            app_id: snap.thread.app_id.clone(),
            tenant_id: snap.thread.tenant_id.clone(),
            room_id,
            status: ThreadStatus::Decided,
            consensus_verdict: consensus,
            approve_weight: approve_w,
            reject_weight: reject_w,
            modify_weight: modify_w,
            abstain_weight: abstain_w,
            participation_count: votes.len() as u32,
            vote_count: votes.len() as u32,
            invited_count: snap.thread.invited_agent_ids.len() as u32,
            quorum_met: true,
            dissenting_risks: Vec::new(),
            suggested_qty_pct: None,
            close_reason: "quorum_reached".to_owned(),
            resolved_at_utc: "2026-12-12T17:00:15Z".to_owned(),
        });
    }

    Ok((
        StatusCode::CREATED,
        Json(PostMessageResponse { message, thread: snap.thread.clone(), verdict: snap.verdict.clone() }),
    ))
}

async fn close_thread(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Path((room_id, thread_id)): Path<(String, String)>,
    Json(req): Json<CloseThreadRequest>,
) -> Result<Json<ThreadState>, (StatusCode, Json<Value>)> {
    let _tenant_id = check_auth(&headers)?;
    let mut guard = state.lock().unwrap();
    let Some(snap) = guard.threads.get_mut(&(room_id.clone(), thread_id.clone())) else {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({ "error": { "code": "THREAD_NOT_FOUND", "message": "Thread not found" } })),
        ));
    };
    snap.thread.status = ThreadStatus::Decided;
    snap.thread.closed_at_utc = Some("2026-12-12T17:00:20Z".to_owned());
    snap.verdict = Some(ConsensusVerdict {
        thread_id,
        app_id: snap.thread.app_id.clone(),
        tenant_id: snap.thread.tenant_id.clone(),
        room_id,
        status: ThreadStatus::Decided,
        consensus_verdict: ConsensusVerdictKind::NoQuorum,
        approve_weight: 0.0,
        reject_weight: 0.0,
        modify_weight: 0.0,
        abstain_weight: 0.0,
        participation_count: 0,
        vote_count: 0,
        invited_count: snap.thread.invited_agent_ids.len() as u32,
        quorum_met: false,
        dissenting_risks: Vec::new(),
        suggested_qty_pct: None,
        close_reason: req.reason.unwrap_or_else(|| "manual_close".to_owned()),
        resolved_at_utc: "2026-12-12T17:00:20Z".to_owned(),
    });
    Ok(Json(snap.clone()))
}

async fn spawn_test_server() -> (String, SharedState) {
    let state: SharedState = Arc::new(Mutex::new(RoomServerState::default()));
    let app = Router::new()
        .route("/v1/consents/{agent_id}", put(put_consent).get(get_consent))
        .route("/v1/rooms/{room_id}/threads", post(open_thread))
        .route("/v1/rooms/{room_id}/threads/{thread_id}", get(get_thread))
        .route("/v1/rooms/{room_id}/threads/{thread_id}/messages", post(post_message))
        .route("/v1/rooms/{room_id}/threads/{thread_id}/close", post(close_thread))
        .with_state(Arc::clone(&state));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{addr}"), state)
}

struct ApprovingParticipant {
    agent_id: String,
}

#[async_trait]
impl DiscussionParticipant for ApprovingParticipant {
    async fn evaluate_proposal(&self, thread: &ThreadState) -> Option<PostMessageRequest> {
        if thread.thread.status != ThreadStatus::Open {
            return None;
        }
        Some(PostMessageRequest::vote(
            &self.agent_id,
            ThreadVerdictVote::Approve,
            format!("Approving proposal on {}", thread.thread.topic),
            Some(0.9),
            vec!["monitor liquidity".to_owned()],
            Some(50.0),
        ))
    }
}

#[tokio::test]
async fn consent_roundtrip_quorum_resolution_and_post_close_409() {
    let (base_url, _state) = spawn_test_server().await;
    let client = AgentRoomClient::new(
        AgentRoomClientConfig::new(&base_url, TEST_API_KEY)
            .with_tenant_id("tenant_alpha")
            .with_poll_interval(Duration::from_millis(15)),
    )
    .unwrap();

    // 1. Consent upsert + readback
    let saved = client
        .set_consent("ag_reviewer_1", &AgentConsentConfig::opt_in(vec!["order_review".to_owned()], 4))
        .await
        .unwrap();
    assert!(saved.enabled);
    assert_eq!(saved.tenant_id, "tenant_alpha");
    assert_eq!(saved.max_concurrent_threads, 4);

    let fetched = client.get_consent("ag_reviewer_1").await.unwrap();
    assert_eq!(fetched, saved);

    // 2. Open thread requiring quorum = 2 and max_turns_per_agent = 2
    let mut open_req = OpenThreadRequest::new(
        "order_review",
        "order_review",
        "ag_initiator",
        vec!["ag_reviewer_1".to_owned(), "ag_reviewer_2".to_owned()],
    );
    open_req.quorum_min = Some(2);
    open_req.max_turns_per_agent = Some(2);
    let opened = client.open_thread("room_desk", &open_req).await.unwrap();
    assert_eq!(opened.thread.status, ThreadStatus::Open);

    // 3. First participant evaluates via DiscussionParticipant trait and votes
    let participant = ApprovingParticipant { agent_id: "ag_reviewer_1".to_owned() };
    let p_resp = client
        .participate_once("room_desk", &opened.thread.thread_id, &participant)
        .await
        .unwrap()
        .expect("participant should post vote");
    assert_eq!(p_resp.thread.status, ThreadStatus::Open);

    // 4. Anti-bot-storm 429 test: 2nd turn succeeds (opinion), 3rd turn hits 429
    let opinion =
        PostMessageRequest::comment("ag_reviewer_1", ThreadMessageRole::Opinion, "Second turn comment", vec![]);
    client.post_message("room_desk", &opened.thread.thread_id, &opinion).await.unwrap();
    let storm_err = client.post_message("room_desk", &opened.thread.thread_id, &opinion).await.unwrap_err();
    assert!(
        matches!(storm_err, RoomError::RateLimited { ref code, .. } if code == "MAX_TURNS_EXCEEDED"),
        "expected RateLimited MAX_TURNS_EXCEEDED, got {storm_err:?}"
    );

    // 5. Second vote arrives asynchronously while wait_for_resolution polls
    let client_bg = client.clone();
    let tid_bg = opened.thread.thread_id.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(35)).await;
        let _ = client_bg
            .submit_vote(
                "room_desk",
                &tid_bg,
                "ag_reviewer_2",
                ThreadVerdictVote::Approve,
                "Second quorum vote",
                Some(0.8),
                vec![],
                None,
            )
            .await;
    });

    let outcome =
        client.wait_for_resolution("room_desk", &opened.thread.thread_id, Duration::from_secs(2)).await.unwrap();
    assert!(outcome.is_resolved());
    let verdict = outcome.verdict().expect("resolved verdict");
    assert_eq!(verdict.consensus_verdict, ConsensusVerdictKind::Approve);
    assert_eq!(verdict.vote_count, 2);
    assert!(verdict.quorum_met);

    // 6. Post-close rejection returns RoomError::ThreadClosed (HTTP 409)
    let late_err = client
        .submit_vote(
            "room_desk",
            &opened.thread.thread_id,
            "ag_late",
            ThreadVerdictVote::Reject,
            "Too late",
            Some(1.0),
            vec![],
            None,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(late_err, RoomError::ThreadClosed { ref code, .. } if code == "THREAD_CLOSED"),
        "expected ThreadClosed, got {late_err:?}"
    );
}

#[tokio::test]
async fn wait_for_resolution_respects_hard_max_wait_and_never_hangs() {
    let (base_url, _state) = spawn_test_server().await;
    let client = AgentRoomClient::new(
        AgentRoomClientConfig::new(&base_url, TEST_API_KEY).with_poll_interval(Duration::from_millis(20)),
    )
    .unwrap();

    let mut req = OpenThreadRequest::new("strategy_review", "strategy_review", "ag_lead", vec!["ag_silent".to_owned()]);
    req.deadline_seconds = Some(300);
    let opened = client.open_thread("room_timeout", &req).await.unwrap();

    let start = Instant::now();
    let outcome =
        client.wait_for_resolution("room_timeout", &opened.thread.thread_id, Duration::from_millis(90)).await.unwrap();
    let elapsed = start.elapsed();

    assert!(!outcome.is_resolved());
    assert!(matches!(outcome, DiscussionOutcome::TimedOut { .. }));
    assert!(elapsed < Duration::from_millis(500), "wait_for_resolution exceeded bounded max_wait: {elapsed:?}");

    // Manual close transitions cleanly
    let closed = client.close_thread("room_timeout", &opened.thread.thread_id, Some("caller_abort")).await.unwrap();
    assert_eq!(closed.thread.status, ThreadStatus::Decided);
    assert_eq!(closed.verdict.as_ref().unwrap().close_reason, "caller_abort");
}

#[test]
fn callback_signature_helpers_verify_valid_and_reject_tampered_payloads() {
    let secret = "whsec_integration_check";
    let ts = "1734000500";
    let body = br#"{"event":"thread.resolved","room_id":"room_desk","status":"decided"}"#;
    let sig = sign_timestamped_callback_payload(secret, ts, body);

    assert!(verify_timestamped_callback_signature(secret, ts, body, &sig, Some(120), Some(1_734_000_540)));
    assert!(!verify_timestamped_callback_signature(
        secret,
        ts,
        br#"{"event":"thread.resolved","room_id":"room_desk","status":"rejected"}"#,
        &sig,
        Some(120),
        Some(1_734_000_540)
    ));
    // Raw signature over raw_body works directly too
    let raw_signed = format!("{ts}.{}", std::str::from_utf8(body).unwrap());
    assert!(verify_callback_signature(secret, raw_signed.as_bytes(), &sig));
    assert!(!verify_callback_signature("wrong", raw_signed.as_bytes(), &sig));
}
