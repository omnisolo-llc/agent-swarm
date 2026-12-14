//! Zero-mock loopback regression tests for WebSocket security hardening,
//! HTTP upgrade errors, decode recovery, timeout bounds, and `AgentRoomClient::connect_ws`.

use agent_swarm_room::{
    AgentRoomClient, AgentRoomClientConfig, RoomError, RoomWsClient, RoomWsConfig, RoomWsEvent, RoomWsPostMessage,
    RoomWsTarget, ThreadMessageRole, WsTicketRequest, build_ws_url, validate_ws_path,
};
use futures::{SinkExt, StreamExt};
use serde_json::json;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};

const TEST_API_KEY: &str = "ark_hardening_test_key_0123456789";

#[test]
fn rejects_spoofed_127_domains_malformed_ws_paths_and_redacts_all_tickets() {
    // Non-loopback hostnames starting with `127.` must NOT be allowed over plaintext `http://` / `ws://`.
    for spoofed in ["http://127.evil.com", "ws://127.0.0.1.nip.io", "http://127.0.0.1.example.com:8080"] {
        assert!(
            matches!(
                build_ws_url(
                    spoofed,
                    &RoomWsTarget::Ticket { room_id: "r1".to_owned(), ticket: "tkt_secret_1".to_owned() },
                ),
                Err(RoomError::InvalidConfig(_))
            ),
            "WS URL builder must reject {spoofed}"
        );
        assert!(
            matches!(
                AgentRoomClient::new(AgentRoomClientConfig::new(spoofed, TEST_API_KEY)),
                Err(RoomError::InvalidConfig(_))
            ),
            "HTTP client must reject {spoofed}"
        );
    }

    // Valid `%40` (`@`) in roomId segment is preserved; strict path & query rules enforced.
    assert!(validate_ws_path("/v1/rooms/room%40prod/ws?ticket=arws.abc.def").is_ok());

    for bad in [
        "/v1/rooms/r1/ws?TICKET=secret_upper",
        "/v1/rooms/r1/ws?ticket=first&ticket=second",
        "/v1/rooms/r1/ws?ticket=tkt_1&token=extra",
        "/v1/rooms/r1/ws?ticket=tkt_1&foo=bar",
        "/v1/rooms/a%2f%252e%252e%2fadmin/ws?ticket=tkt_1",
        "/v1/rooms/room%252e1/ws?ticket=tkt_1",
        "/v1/rooms/room%2fsub/ws?ticket=tkt_1",
        "/v1/rooms/room%5csub/ws?ticket=tkt_1",
        "/v1/rooms/r1/ws?ticket=tkt%00null",
        "/v1/rooms/r1/ws?ticket=tkt%0anl",
        "/v1/rooms/r1/ws?ticket=tkt%7fdel",
        "/v1/rooms/./ws?ticket=tkt_1",
        "/v1/rooms/foo/threads/bar?ticket=tkt_1",
        "/v1/rooms/foo//ws?ticket=tkt_1",
        "/v1/rooms//ws?ticket=tkt_1",
        "/v1/rooms/r1/ws?ticket=",
    ] {
        assert!(matches!(validate_ws_path(bad), Err(RoomError::InvalidConfig(_))), "must reject {bad}");
    }

    // Case-insensitive and multi-occurrence ticket redaction in Debug output (target & base_url).
    let target = RoomWsTarget::WsPath("/v1/rooms/r1/ws?TICKET=secret_one&ticket=secret_two".to_owned());
    let dbg_target = format!("{target:?}");
    assert!(!dbg_target.contains("secret_one"), "leaked secret_one: {dbg_target}");
    assert!(!dbg_target.contains("secret_two"), "leaked secret_two: {dbg_target}");

    let cfg = RoomWsConfig {
        base_url: "https://user:pass_secret@room.example.com?TICKET=base_secret".to_owned(),
        target,
        read_only: false,
        connect_timeout: Duration::from_secs(2),
    };
    let dbg_cfg = format!("{cfg:?}");
    assert!(!dbg_cfg.contains("pass_secret"), "leaked base_url password: {dbg_cfg}");
    assert!(!dbg_cfg.contains("base_secret"), "leaked base_url ticket: {dbg_cfg}");
}

#[tokio::test]
async fn maps_http_upgrade_401_403_404_and_rejects_302_redirect() {
    for (status_line, expect_kind) in [
        ("HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n", "unauth"),
        ("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n", "forbidden"),
        ("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n", "notfound"),
        ("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/steal\r\nContent-Length: 0\r\n\r\n", "redirect"),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().unwrap();
        let resp_bytes = status_line.as_bytes().to_vec();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock.write_all(&resp_bytes).await;
                let _ = sock.shutdown().await;
            }
        });

        let err = RoomWsClient::connect(
            RoomWsConfig::from_ticket(format!("http://{addr}"), "room_1", "tkt_http_secret")
                .with_connect_timeout(Duration::from_secs(2)),
        )
        .await
        .unwrap_err();
        assert!(!err.to_string().contains("tkt_http_secret"));
        match expect_kind {
            "unauth" => assert!(matches!(err, RoomError::Unauthorized { .. }), "expected 401, got {err:?}"),
            "forbidden" => assert!(matches!(err, RoomError::Forbidden { .. }), "expected 403, got {err:?}"),
            "notfound" => assert!(matches!(err, RoomError::NotFound { .. }), "expected 404, got {err:?}"),
            "redirect" => assert!(matches!(err, RoomError::Api { status: 302, .. }), "expected 302 Api, got {err:?}"),
            _ => unreachable!(),
        }
    }
}

#[tokio::test]
async fn deserialize_error_does_not_poison_client_and_blank_agent_id_is_read_only() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
        ws.send(Message::Text(
            json!({
                "type": "room.connected",
                "room_id": "room_dec",
                "tenant_id": "default",
                "agent_id": "   ",
                "open_threads": 0
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
        // Send an undecodable frame followed by a valid pong frame.
        ws.send(Message::Text("{\"type\":\"unknown.future.event\"}".into())).await.unwrap();
        ws.send(Message::Text("pong".into())).await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
    });

    let client = RoomWsClient::connect(RoomWsConfig::from_ticket(format!("http://{addr}"), "room_dec", "tkt_dec_1"))
        .await
        .unwrap();
    // Blank whitespace `agent_id` must be treated as read-only observer.
    assert!(client.is_read_only());
    assert_eq!(client.bound_agent_id(), None);
    let write_err = client
        .send_thread_message(&RoomWsPostMessage::comment("thr_1", ThreadMessageRole::Opinion, "blocked", Vec::new()))
        .await
        .unwrap_err();
    assert!(matches!(write_err, RoomError::Forbidden { ref code, .. } if code == "AGENT_IDENTITY_REQUIRED"));

    // First recv returns Deserialize error, MUST NOT set `is_closed()`.
    let dec_err = client.recv().await.unwrap_err();
    assert!(matches!(dec_err, RoomError::Deserialize(_)));
    assert!(!client.is_closed());

    // Subsequent recv continues reading cleanly; after close(), recv() returns Ok(None).
    assert_eq!(client.recv().await.unwrap(), Some(RoomWsEvent::Pong));
    client.close().await.unwrap();
    assert!(client.is_closed());
    assert_eq!(client.recv().await.unwrap(), None);
}

#[tokio::test]
async fn connect_uses_single_shared_deadline_across_handshake_and_room_connected() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        // Delay handshake by 120ms, then stall before sending room.connected.
        tokio::time::sleep(Duration::from_millis(120)).await;
        if let Ok(_ws) = tokio_tungstenite::accept_async(tcp).await {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    });

    let start = Instant::now();
    let err = RoomWsClient::connect(
        RoomWsConfig::from_ticket(format!("http://{addr}"), "room_to", "tkt_timeout_secret")
            .with_connect_timeout(Duration::from_millis(220)),
    )
    .await
    .unwrap_err();
    let elapsed = start.elapsed();
    assert!(matches!(err, RoomError::Http(_)));
    assert!(!err.to_string().contains("tkt_timeout_secret"));
    assert!(elapsed < Duration::from_millis(380), "shared deadline should not double-wait: {elapsed:?}");
}

#[tokio::test]
async fn agent_room_client_connect_ws_mints_and_connects_end_to_end() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind combined");
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        // Connection 1: POST /v1/rooms/room_e2e/ws-ticket
        let (mut http_sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let n = http_sock.read(&mut buf).await.unwrap();
        let req_text = String::from_utf8_lossy(&buf[..n]);
        assert!(req_text.starts_with("POST /v1/rooms/room_e2e/ws-ticket "));
        assert!(req_text.to_ascii_lowercase().contains(&format!("x-agent-room-key: {TEST_API_KEY}")));

        let resp_body = json!({
            "ticket": "tkt_combined_e2e_1",
            "expires_at_utc": "2026-12-14T12:00:00Z",
            "ws_path": "/v1/rooms/room_e2e/ws?ticket=tkt_combined_e2e_1"
        })
        .to_string();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            resp_body.len(),
            resp_body
        );
        http_sock.write_all(resp.as_bytes()).await.unwrap();
        let _ = http_sock.shutdown().await;

        // Connection 2: GET /v1/rooms/room_e2e/ws?ticket=tkt_combined_e2e_1 (WebSocket upgrade)
        let (ws_sock, _) = listener.accept().await.unwrap();
        let mut seen_uri = String::new();
        let mut saw_key_header = false;
        let ws = accept_hdr_async(ws_sock, |req: &Request, resp: Response| {
            seen_uri = req.uri().to_string();
            saw_key_header = req.headers().contains_key("x-agent-room-key");
            Ok(resp)
        })
        .await
        .unwrap();
        assert_eq!(seen_uri, "/v1/rooms/room_e2e/ws?ticket=tkt_combined_e2e_1");
        assert!(!saw_key_header);

        let (mut tx, mut rx) = ws.split();
        tx.send(Message::Text(
            json!({
                "type": "room.connected",
                "room_id": "room_e2e",
                "tenant_id": "tenant_e2e",
                "agent_id": "alpha",
                "open_threads": 2
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
        while let Some(Ok(frame)) = rx.next().await {
            if let Message::Text(t) = frame {
                if t.as_str() == "ping" {
                    tx.send(Message::Text("pong".into())).await.unwrap();
                }
            }
        }
    });

    let client = AgentRoomClient::new(
        AgentRoomClientConfig::new(format!("http://{addr}"), TEST_API_KEY).with_tenant_id("tenant_e2e"),
    )
    .unwrap();
    let ws = client
        .connect_ws(
            "room_e2e",
            &WsTicketRequest {
                tenant_id: Some("tenant_e2e".to_owned()),
                agent_id: Some("alpha".to_owned()),
                ttl_seconds: Some(60),
            },
            false,
        )
        .await
        .expect("connect_ws should succeed");
    assert_eq!(ws.bound_agent_id(), Some("alpha"));
    assert_eq!(ws.connected_info().open_threads, 2);
    ws.ping().await.unwrap();
    assert_eq!(ws.recv().await.unwrap(), Some(RoomWsEvent::Pong));
    ws.close().await.unwrap();
}

#[tokio::test]
async fn duration_max_connect_timeout_fails_closed_and_unparseable_debug_redacts_userinfo() {
    let bad_cfg = RoomWsConfig::from_ticket(
        "https://alice:CanaryRawPass987@bad host:8443/v1?ticket=tkt_raw_secret",
        "room_1",
        "tkt_1",
    )
    .with_connect_timeout(Duration::MAX);
    let dbg = format!("{bad_cfg:?}");
    assert!(!dbg.contains("alice"), "unparseable URL leaked username: {dbg}");
    assert!(!dbg.contains("CanaryRawPass987"), "unparseable URL leaked password: {dbg}");
    assert!(!dbg.contains("tkt_raw_secret"), "unparseable URL leaked ticket: {dbg}");
    assert!(dbg.contains("REDACTED@bad host:8443"), "expected redacted userinfo fallback: {dbg}");

    let max_timeout_cfg =
        RoomWsConfig::from_ticket("http://127.0.0.1:1", "room_1", "tkt_1").with_connect_timeout(Duration::MAX);
    let err = RoomWsClient::connect(max_timeout_cfg).await.unwrap_err();
    assert!(
        matches!(err, RoomError::InvalidConfig(ref m) if m.contains("connect_timeout")),
        "Duration::MAX must fail closed without panicking, got {err:?}"
    );
}
