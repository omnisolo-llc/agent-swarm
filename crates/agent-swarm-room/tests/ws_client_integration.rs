//! Zero-mock loopback HTTP + WebSocket integration tests for `agent-swarm-room` WS client.

use agent_swarm_room::{
    AgentRoomClient, AgentRoomClientConfig, ConsensusVerdict, ConsensusVerdictKind, RoomError, RoomWsClient,
    RoomWsCommand, RoomWsConfig, RoomWsEvent, RoomWsPostMessage, RoomWsTarget, ThreadMessageRecord, ThreadMessageRole,
    ThreadRecord, ThreadStatus, ThreadVerdictVote, WsTicketRequest, WsTicketResponse, build_ws_url, validate_ws_path,
};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use futures::{SinkExt, StreamExt};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};

const TEST_API_KEY: &str = "ark_test_ws_secret_0123456789";

#[derive(Clone, Default)]
struct TicketAuthState {
    tickets: Arc<Mutex<HashMap<String, Option<String>>>>,
    issued_count: Arc<Mutex<u64>>,
}

async fn mint_ticket_handler(
    State(state): State<TicketAuthState>,
    headers: HeaderMap,
    Path(room_id): Path<String>,
    Json(req): Json<WsTicketRequest>,
) -> Result<Json<WsTicketResponse>, (StatusCode, Json<Value>)> {
    let key = headers.get("X-Agent-Room-Key").and_then(|v| v.to_str().ok()).unwrap_or("");
    if key != TEST_API_KEY {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": { "code": "UNAUTHORIZED", "message": "Invalid API key" } })),
        ));
    }
    let mut seq = state.issued_count.lock().unwrap();
    *seq += 1;
    let ticket = format!("tkt_single_use_{}", *seq);
    drop(seq);

    state.tickets.lock().unwrap().insert(ticket.clone(), req.agent_id.clone());
    Ok(Json(WsTicketResponse {
        ticket: ticket.clone(),
        expires_at_utc: "2026-12-14T12:00:00Z".to_owned(),
        ws_path: format!("/v1/rooms/{room_id}/ws?ticket={ticket}"),
    }))
}

fn sample_thread(status: ThreadStatus) -> ThreadRecord {
    ThreadRecord {
        thread_id: "thr_ws_1".to_owned(),
        app_id: "app_test".to_owned(),
        tenant_id: "tenant_1".to_owned(),
        room_id: "room_alpha".to_owned(),
        topic: "deploy_gate".to_owned(),
        kind: "review".to_owned(),
        proposal_json: serde_json::Map::new(),
        initiator_agent_id: "alpha".to_owned(),
        invited_agent_ids: vec!["alpha".to_owned(), "beta".to_owned()],
        excluded_agents: Vec::new(),
        deadline_seconds: 120,
        deadline_at_ms: 1_900_000_000_000,
        deadline_at_utc: "2026-12-14T12:02:00Z".to_owned(),
        quorum_min: 1,
        max_turns_per_agent: 3,
        early_close_on_quorum: true,
        callback_url: None,
        notify_hub_route: None,
        status,
        created_at_utc: "2026-12-14T12:00:00Z".to_owned(),
        closed_at_utc: None,
    }
}

fn sample_message() -> ThreadMessageRecord {
    ThreadMessageRecord {
        message_id: "msg_ws_1".to_owned(),
        thread_id: "thr_ws_1".to_owned(),
        app_id: "app_test".to_owned(),
        tenant_id: "tenant_1".to_owned(),
        room_id: "room_alpha".to_owned(),
        agent_id: "alpha".to_owned(),
        turn_number: 1,
        role: ThreadMessageRole::Vote,
        verdict: Some(ThreadVerdictVote::Approve),
        confidence: Some(0.95),
        summary: "All invariants verified".to_owned(),
        risks: vec!["none".to_owned()],
        suggested_qty_pct: None,
        created_at_utc: "2026-12-14T12:00:05Z".to_owned(),
    }
}

fn sample_verdict() -> ConsensusVerdict {
    ConsensusVerdict {
        thread_id: "thr_ws_1".to_owned(),
        app_id: "app_test".to_owned(),
        tenant_id: "tenant_1".to_owned(),
        room_id: "room_alpha".to_owned(),
        status: ThreadStatus::Decided,
        consensus_verdict: ConsensusVerdictKind::Approve,
        approve_weight: 1.0,
        reject_weight: 0.0,
        modify_weight: 0.0,
        abstain_weight: 0.0,
        participation_count: 1,
        vote_count: 1,
        invited_count: 2,
        quorum_met: true,
        dissenting_risks: Vec::new(),
        suggested_qty_pct: None,
        close_reason: "quorum_met".to_owned(),
        resolved_at_utc: "2026-12-14T12:00:10Z".to_owned(),
    }
}

#[tokio::test]
async fn connects_with_minted_ticket_streams_all_events_sends_messages_and_closes_cleanly() {
    let tickets = TicketAuthState::default();
    let http_router =
        Router::new().route("/v1/rooms/{room_id}/ws-ticket", post(mint_ticket_handler)).with_state(tickets.clone());
    let http_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind http");
    let http_addr = http_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(http_listener, http_router).await.unwrap();
    });

    let ws_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ws");
    let ws_addr = ws_listener.local_addr().unwrap();
    let ws_tickets = tickets.tickets.clone();
    let (captured_uri_tx, captured_uri_rx) = oneshot::channel::<(String, bool)>();
    let (inbound_msg_tx, inbound_msg_rx) = oneshot::channel::<Value>();
    let (close_seen_tx, close_seen_rx) = oneshot::channel::<bool>();

    tokio::spawn(async move {
        let (tcp, _) = ws_listener.accept().await.expect("accept ws");
        let mut uri_seen = String::new();
        let mut saw_api_key_header = false;
        let ws_stream = accept_hdr_async(tcp, |req: &Request, resp: Response| {
            uri_seen = req.uri().to_string();
            saw_api_key_header = req.headers().contains_key("x-agent-room-key");
            Ok(resp)
        })
        .await
        .expect("handshake");

        let _ = captured_uri_tx.send((uri_seen.clone(), saw_api_key_header));
        let ticket_val = uri_seen.split("ticket=").nth(1).unwrap_or("").to_owned();
        let bound_agent = ws_tickets.lock().unwrap().remove(&ticket_val).flatten();

        let (mut tx, mut rx) = ws_stream.split();
        tx.send(Message::Text(
            json!({
                "type": "room.connected",
                "room_id": "room_alpha",
                "tenant_id": "tenant_1",
                "agent_id": bound_agent,
                "open_threads": 1
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();

        let opened = RoomWsEvent::ThreadOpened { thread: Box::new(sample_thread(ThreadStatus::Open)) };
        let added = RoomWsEvent::ParticipantsAdded {
            thread_id: "thr_ws_1".to_owned(),
            room_id: "room_alpha".to_owned(),
            added_agent_ids: vec!["gamma".to_owned()],
            invited_agent_ids: vec!["alpha".to_owned(), "beta".to_owned(), "gamma".to_owned()],
        };
        let msg_ev =
            RoomWsEvent::ThreadMessage { thread_id: "thr_ws_1".to_owned(), message: Box::new(sample_message()) };
        let resolved = RoomWsEvent::ThreadResolved {
            thread: Box::new(sample_thread(ThreadStatus::Decided)),
            verdict: Box::new(sample_verdict()),
        };
        for ev in [opened, added, msg_ev, resolved] {
            tx.send(Message::Text(serde_json::to_string(&ev).unwrap().into())).await.unwrap();
        }

        let mut msg_tx = Some(inbound_msg_tx);
        let mut close_tx = Some(close_seen_tx);
        while let Some(Ok(frame)) = rx.next().await {
            match frame {
                Message::Text(txt) if txt == "ping" => {
                    tx.send(Message::Text("pong".into())).await.unwrap();
                }
                Message::Text(txt) => {
                    let parsed: Value = serde_json::from_str(&txt).unwrap();
                    if let Some(sender) = msg_tx.take() {
                        let _ = sender.send(parsed);
                    }
                    tx.send(Message::Text(
                        json!({
                            "type": "ack",
                            "thread_id": "thr_ws_1",
                            "message_id": "msg_ws_ack_1",
                            "thread_status": "open"
                        })
                        .to_string()
                        .into(),
                    ))
                    .await
                    .unwrap();
                }
                Message::Close(_) => {
                    if let Some(sender) = close_tx.take() {
                        let _ = sender.send(true);
                    }
                    break;
                }
                _ => {}
            }
        }
    });

    let http_client = AgentRoomClient::new(
        AgentRoomClientConfig::new(format!("http://{http_addr}"), TEST_API_KEY).with_tenant_id("tenant_1"),
    )
    .unwrap();
    let minted = http_client
        .mint_ws_ticket(
            "room_alpha",
            &WsTicketRequest {
                tenant_id: Some("tenant_1".to_owned()),
                agent_id: Some("alpha".to_owned()),
                ttl_seconds: Some(60),
            },
        )
        .await
        .expect("mint ticket");
    assert_eq!(minted.ticket, "tkt_single_use_1");

    let cfg = RoomWsConfig::from_ticket_response(format!("http://{ws_addr}"), &minted);
    assert!(!format!("{cfg:?}").contains("tkt_single_use_1"));
    assert!(format!("{cfg:?}").contains("[REDACTED]"));

    let ws_client = RoomWsClient::connect(cfg).await.expect("connect ws");
    assert_eq!(ws_client.bound_agent_id(), Some("alpha"));
    assert!(!ws_client.is_read_only());
    assert!(!format!("{ws_client:?}").contains("tkt_single_use_1"));

    let (uri_seen, saw_api_key_header) = captured_uri_rx.await.unwrap();
    assert_eq!(uri_seen, "/v1/rooms/room_alpha/ws?ticket=tkt_single_use_1");
    assert!(!saw_api_key_header);

    assert!(matches!(ws_client.recv().await.unwrap(), Some(RoomWsEvent::ThreadOpened { .. })));
    assert!(matches!(ws_client.recv().await.unwrap(), Some(RoomWsEvent::ParticipantsAdded { .. })));
    assert!(matches!(ws_client.recv().await.unwrap(), Some(RoomWsEvent::ThreadMessage { .. })));
    assert!(matches!(ws_client.recv().await.unwrap(), Some(RoomWsEvent::ThreadResolved { .. })));

    ws_client.send(RoomWsCommand::Ping).await.unwrap();
    assert_eq!(ws_client.recv().await.unwrap(), Some(RoomWsEvent::Pong));

    let vote_msg = RoomWsPostMessage::vote(
        "thr_ws_1",
        ThreadVerdictVote::Approve,
        "Verified cleanly",
        Some(0.95),
        vec!["none".to_owned()],
        None,
    )
    .with_agent_id("alpha");
    ws_client.send(RoomWsCommand::ThreadMessage(vote_msg)).await.unwrap();

    let inbound = inbound_msg_rx.await.unwrap();
    assert_eq!(inbound["type"], "thread.message");
    assert_eq!(inbound["thread_id"], "thr_ws_1");
    assert_eq!(inbound["agent_id"], "alpha");
    assert_eq!(inbound["verdict"], "approve");

    assert_eq!(
        ws_client.recv().await.unwrap(),
        Some(RoomWsEvent::Ack {
            thread_id: "thr_ws_1".to_owned(),
            message_id: "msg_ws_ack_1".to_owned(),
            thread_status: ThreadStatus::Open,
        })
    );

    ws_client.close().await.unwrap();
    assert!(ws_client.is_closed());
    assert!(close_seen_rx.await.unwrap());
    assert!(matches!(
        ws_client
            .send_thread_message(&RoomWsPostMessage::comment(
                "thr_ws_1",
                ThreadMessageRole::Evidence,
                "after close",
                Vec::new(),
            ))
            .await,
        Err(RoomError::Http(_))
    ));
}

#[tokio::test]
async fn enforces_observer_readonly_agent_mismatch_and_clean_drop_close() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind ws");
    let addr = listener.local_addr().unwrap();
    let (drop_close_tx, drop_close_rx) = oneshot::channel::<bool>();

    tokio::spawn(async move {
        // Connection 1: observer socket (`agent_id: null`), closed explicitly via Drop
        let (tcp1, _) = listener.accept().await.unwrap();
        let ws1 = tokio_tungstenite::accept_async(tcp1).await.unwrap();
        let (mut tx1, mut rx1) = ws1.split();
        tx1.send(Message::Text(
            json!({
                "type": "room.connected",
                "room_id": "room_obs",
                "tenant_id": "default",
                "agent_id": Value::Null,
                "open_threads": 0
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
        let mut drop_tx = Some(drop_close_tx);
        tokio::spawn(async move {
            while let Some(Ok(msg)) = rx1.next().await {
                if matches!(msg, Message::Close(_)) {
                    if let Some(sender) = drop_tx.take() {
                        let _ = sender.send(true);
                    }
                    break;
                }
            }
        });

        // Connection 2: bound agent `alpha`, tested with client `read_only = true`
        let (tcp2, _) = listener.accept().await.unwrap();
        let ws2 = tokio_tungstenite::accept_async(tcp2).await.unwrap();
        let (mut tx2, mut _rx2) = ws2.split();
        tx2.send(Message::Text(
            json!({
                "type": "room.connected",
                "room_id": "room_obs",
                "tenant_id": "default",
                "agent_id": "alpha",
                "open_threads": 0
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();

        // Connection 3: bound agent `alpha`, tested with `agent_id` mismatch (`beta`)
        let (tcp3, _) = listener.accept().await.unwrap();
        let ws3 = tokio_tungstenite::accept_async(tcp3).await.unwrap();
        let (mut tx3, mut _rx3) = ws3.split();
        tx3.send(Message::Text(
            json!({
                "type": "room.connected",
                "room_id": "room_obs",
                "tenant_id": "default",
                "agent_id": "alpha",
                "open_threads": 0
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
    });

    // 1. Server-bound observer (`agent_id: null`) refuses writes, then Drop sends Close
    let obs_client =
        RoomWsClient::connect(RoomWsConfig::from_ticket(format!("http://{addr}"), "room_obs", "tkt_obs_1"))
            .await
            .unwrap();
    assert!(obs_client.is_read_only());
    assert_eq!(obs_client.bound_agent_id(), None);
    let err1 = obs_client
        .send_thread_message(&RoomWsPostMessage::comment(
            "thr_1",
            ThreadMessageRole::Opinion,
            "should block",
            Vec::new(),
        ))
        .await
        .unwrap_err();
    assert!(matches!(err1, RoomError::Forbidden { ref code, .. } if code == "AGENT_IDENTITY_REQUIRED"));
    drop(obs_client);
    assert!(tokio::time::timeout(Duration::from_secs(2), drop_close_rx).await.unwrap().unwrap());

    // 2. Client-configured `read_only = true` refuses writes even when ticket has `agent_id`
    let ro_client = RoomWsClient::connect(
        RoomWsConfig::from_ticket(format!("http://{addr}"), "room_obs", "tkt_ro_2").with_read_only(true),
    )
    .await
    .unwrap();
    assert!(ro_client.is_read_only());
    let err2 = ro_client
        .send_thread_message(&RoomWsPostMessage::comment(
            "thr_1",
            ThreadMessageRole::Opinion,
            "should block",
            Vec::new(),
        ))
        .await
        .unwrap_err();
    assert!(matches!(err2, RoomError::Forbidden { ref code, .. } if code == "READ_ONLY_CLIENT"));

    // 3. Mismatched explicit `agent_id` fails closed client-side
    let rw_client = RoomWsClient::connect(RoomWsConfig::from_ticket(format!("http://{addr}"), "room_obs", "tkt_rw_3"))
        .await
        .unwrap();
    let err3 = rw_client
        .send_thread_message(
            &RoomWsPostMessage::comment("thr_1", ThreadMessageRole::Challenge, "spoof attempt", Vec::new())
                .with_agent_id("beta"),
        )
        .await
        .unwrap_err();
    assert!(matches!(err3, RoomError::Forbidden { ref code, .. } if code == "AGENT_ID_MISMATCH"));
}

#[test]
fn validates_ws_path_urls_and_redacts_tickets() {
    assert!(validate_ws_path("/v1/rooms/room-1/ws?ticket=tkt_abc").is_ok());

    for bad in [
        "/v1/other/room-1/ws?ticket=tkt_abc",
        "/v1/rooms/../admin/ws?ticket=tkt_abc",
        "/v1/rooms/%2e%2e/admin/ws?ticket=tkt_abc",
        "/v1/rooms/room%2E1/ws?ticket=tkt_abc",
        "/v1/rooms/room-1/ws?ticket=tkt_abc#frag",
        "/v1/rooms/room-1\\ws?ticket=tkt_abc",
        "/v1/rooms/room-1/ws?ticket=tkt_abc\n",
        "/v1/rooms/room 1/ws?ticket=tkt_abc",
        "/v1/rooms/room-1/ws",
        "/v1/rooms/room-1/ws?ticket=tkt_abc&api_key=ark_secret",
    ] {
        assert!(matches!(validate_ws_path(bad), Err(RoomError::InvalidConfig(_))), "should reject {bad}");
    }

    assert!(matches!(
        build_ws_url(
            "http://room.example.com",
            &RoomWsTarget::Ticket { room_id: "r1".to_owned(), ticket: "tkt_secret_1".to_owned() },
        ),
        Err(RoomError::InvalidConfig(_))
    ));
    assert!(matches!(
        build_ws_url(
            "https://user:pass@room.example.com",
            &RoomWsTarget::Ticket { room_id: "r1".to_owned(), ticket: "tkt_secret_1".to_owned() },
        ),
        Err(RoomError::InvalidConfig(_))
    ));
    assert!(matches!(
        build_ws_url(
            "https://room.example.com?foo=bar",
            &RoomWsTarget::Ticket { room_id: "r1".to_owned(), ticket: "tkt_secret_1".to_owned() },
        ),
        Err(RoomError::InvalidConfig(_))
    ));
    assert!(matches!(
        build_ws_url(
            "\r\nhttps://room.example.com",
            &RoomWsTarget::Ticket { room_id: "r1".to_owned(), ticket: "tkt_secret_1".to_owned() },
        ),
        Err(RoomError::InvalidConfig(_))
    ));
    assert!(matches!(
        build_ws_url(
            "https://room.example.com",
            &RoomWsTarget::Ticket { room_id: "r1".to_owned(), ticket: "\r\ntkt_secret_1".to_owned() },
        ),
        Err(RoomError::InvalidConfig(_))
    ));
    assert!(matches!(validate_ws_path("\r\n/v1/rooms/room-1/ws?ticket=tkt_abc"), Err(RoomError::InvalidConfig(_))));

    let built = build_ws_url(
        "https://room.example.com",
        &RoomWsTarget::Ticket { room_id: "room_1".to_owned(), ticket: "tkt_secret_1".to_owned() },
    )
    .unwrap();
    assert_eq!(built.as_str(), "wss://room.example.com/v1/rooms/room_1/ws?ticket=tkt_secret_1");

    let target = RoomWsTarget::Ticket { room_id: "room_1".to_owned(), ticket: "tkt_never_leak".to_owned() };
    let dbg = format!("{target:?}");
    assert!(!dbg.contains("tkt_never_leak"));
    assert!(dbg.contains("[REDACTED]"));
}

#[tokio::test]
async fn decodes_error_frame_and_redacts_ticket_on_failed_connect() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    // Hold an exclusive listener that resets/closes immediately on accept so there is
    // no TOCTOU ephemeral-port race across parallel tests.
    let abort_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let abort_addr = abort_listener.local_addr().unwrap();
    let abort_task = tokio::spawn(async move {
        if let Ok((stream, _)) = abort_listener.accept().await {
            drop(stream);
        }
    });

    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
        let (mut tx, _rx) = ws.split();
        tx.send(Message::Text(
            json!({
                "type": "error",
                "status": 401,
                "code": "INVALID_TICKET",
                "message": "Ticket expired or already consumed"
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    });

    let err =
        RoomWsClient::connect(RoomWsConfig::from_ticket(format!("http://{addr}"), "room_1", "tkt_expired_secret"))
            .await
            .unwrap_err();
    assert!(matches!(err, RoomError::Unauthorized { ref code, .. } if code == "INVALID_TICKET"));
    assert!(!err.to_string().contains("tkt_expired_secret"));

    let err_closed = RoomWsClient::connect(RoomWsConfig::from_ticket(
        format!("http://{abort_addr}"),
        "room_1",
        "tkt_refused_secret",
    ))
    .await
    .unwrap_err();
    assert!(!err_closed.to_string().contains("tkt_refused_secret"));
    let _ = abort_task.await;
}
