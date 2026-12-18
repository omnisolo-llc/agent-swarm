//! Sentinel proxy end-to-end tests against local upstreams.

use agent_swarm_sandbox::proxy::{SentinelConfig, SentinelProxy};
use parking_lot::Mutex;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const SURROGATE: &str = "swarm_sur_0123456789abcdef";
const REAL: &str = "real-credential-value-42";

#[derive(Clone, Default)]
struct Upstream {
    hits: Arc<AtomicUsize>,
    heads: Arc<Mutex<Vec<String>>>,
}

/// HTTP upstream that echoes the received `Authorization` header back in a
/// response header and the body.
async fn spawn_echo_upstream() -> (SocketAddr, Upstream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let up = Upstream::default();
    let state = up.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else { return };
            state.hits.fetch_add(1, Ordering::SeqCst);
            let state = state.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = s.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                let head = String::from_utf8_lossy(&buf).into_owned();
                let auth = head.lines().find_map(|l| l.strip_prefix("Authorization: ")).unwrap_or("").trim().to_owned();
                state.heads.lock().push(head);
                let body = format!("auth={auth}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nX-Echo-Auth: {auth}\r\nKeep-Alive: timeout=5\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    (addr, up)
}

async fn spawn_tcp_echo() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = Arc::clone(&hits);
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else { return };
            h.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    (addr, hits)
}

async fn send_raw(proxy: SocketAddr, req: &str) -> String {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut out))
        .await
        .expect("proxy response timed out")
        .unwrap();
    String::from_utf8_lossy(&out).into_owned()
}

fn test_cfg() -> SentinelConfig {
    SentinelConfig { allow_private_for_tests: vec!["127.0.0.0/8".parse().unwrap()], ..SentinelConfig::default() }
        .with_surrogate(SURROGATE, REAL, ["127.0.0.1"])
}

#[tokio::test]
async fn swaps_surrogate_just_in_time_and_never_echoes_real_credential() {
    let (up_addr, up) = spawn_echo_upstream().await;
    let proxy = SentinelProxy::bind(test_cfg()).await.unwrap();
    let req = format!(
        "GET http://{up_addr}/v1/models?key={SURROGATE} HTTP/1.1\r\nHost: {up_addr}\r\nAuthorization: Bearer {SURROGATE}\r\nx-api-key: {SURROGATE}\r\nProxy-Authorization: Basic Zm9vOmJhcg==\r\nConnection: keep-alive, X-Drop-Me\r\nX-Drop-Me: 1\r\n\r\n"
    );
    let resp = send_raw(proxy.local_addr, &req).await;

    let heads = up.heads.lock().clone();
    assert_eq!(heads.len(), 1);
    let head = &heads[0];
    assert!(head.starts_with(&format!("GET /v1/models?key={SURROGATE} HTTP/1.1\r\n")), "{head}");
    assert!(head.contains(&format!("Authorization: Bearer {REAL}\r\n")));
    assert!(head.contains(&format!("x-api-key: {REAL}\r\n")));
    assert!(!head.to_ascii_lowercase().contains("proxy-authorization"));
    assert!(!head.contains("X-Drop-Me"));
    assert!(head.contains("Connection: close\r\n"));

    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");
    assert!(!resp.contains(REAL), "real credential leaked back to the agent: {resp}");
    assert!(resp.contains("X-Echo-Auth: Bearer [REDACTED]\r\n"));
    assert!(!resp.contains("Keep-Alive"));
    let masked = format!("auth=Bearer {}", "*".repeat(REAL.len()));
    assert!(resp.ends_with(&masked), "{resp}");
    let stats = proxy.stats();
    assert_eq!(stats.swapped, 2);
    assert_eq!(stats.forwarded, 1);
    assert_eq!(stats.blocked, 0);
    proxy.shutdown().await;
}

#[tokio::test]
async fn surrogate_outside_its_scope_is_forwarded_untouched() {
    let (up_addr, up) = spawn_echo_upstream().await;
    let cfg =
        SentinelConfig { allow_private_for_tests: vec!["127.0.0.0/8".parse().unwrap()], ..SentinelConfig::default() }
            .with_surrogate(SURROGATE, REAL, ["api.example.com"]);
    let proxy = SentinelProxy::bind(cfg).await.unwrap();
    let resp = send_raw(
        proxy.local_addr,
        &format!("GET http://{up_addr}/ HTTP/1.1\r\nAuthorization: Bearer {SURROGATE}\r\n\r\n"),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200"));
    let head = up.heads.lock()[0].clone();
    assert!(head.contains(&format!("Authorization: Bearer {SURROGATE}")));
    assert!(!head.contains(REAL));
    assert!(head.contains(&format!("Host: {up_addr}\r\n")), "Host header must be synthesised: {head}");
    assert_eq!(proxy.stats().swapped, 0);
}

#[tokio::test]
async fn blocks_metadata_private_ranges_and_broker_domains_without_upstream_contact() {
    let (up_addr, up) = spawn_echo_upstream().await;
    let proxy =
        SentinelProxy::bind(SentinelConfig::default().with_surrogate(SURROGATE, REAL, ["127.0.0.1"])).await.unwrap();
    let requests = [
        "GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n".to_owned(),
        "CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\n\r\n".to_owned(),
        "GET http://10.0.0.1/ HTTP/1.1\r\n\r\n".to_owned(),
        "CONNECT 10.0.0.1:443 HTTP/1.1\r\n\r\n".to_owned(),
        "GET http://192.168.1.1/admin HTTP/1.1\r\n\r\n".to_owned(),
        "CONNECT broker.example.com:443 HTTP/1.1\r\n\r\n".to_owned(),
        "GET http://paper-api.broker.example.com/v2/account HTTP/1.1\r\n\r\n".to_owned(),
        "GET http://metadata.internal/computeMetadata/v1/ HTTP/1.1\r\n\r\n".to_owned(),
        "GET http://[::ffff:169.254.169.254]/ HTTP/1.1\r\n\r\n".to_owned(),
        "GET http://[fd00::1]/ HTTP/1.1\r\n\r\n".to_owned(),
        format!("GET http://{up_addr}/ HTTP/1.1\r\nAuthorization: Bearer {SURROGATE}\r\n\r\n"),
        format!("GET / HTTP/1.1\r\nHost: {up_addr}\r\n\r\n"),
    ];
    for req in &requests {
        let resp = send_raw(proxy.local_addr, req).await;
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden\r\n"), "expected 403 for {req:?}, got {resp:?}");
        assert!(resp.contains("X-Swarm-Egress: blocked"));
        assert!(!resp.contains(REAL));
    }
    assert_eq!(up.hits.load(Ordering::SeqCst), 0, "blocked requests must never reach the upstream");
    let stats = proxy.stats();
    assert_eq!(stats.blocked, requests.len() as u64);
    assert_eq!((stats.forwarded, stats.swapped), (0, 0));
}

#[tokio::test]
async fn connect_tunnel_relays_opaque_bytes() {
    let (echo, hits) = spawn_tcp_echo().await;
    // Default config denies non-443 CONNECT ports.
    let default_proxy = SentinelProxy::bind(test_cfg()).await.unwrap();
    let denied = send_raw(default_proxy.local_addr, &format!("CONNECT {echo} HTTP/1.1\r\nHost: {echo}\r\n\r\n")).await;
    assert!(denied.starts_with("HTTP/1.1 403"), "expected 403 for non-443 CONNECT, got {denied}");
    default_proxy.shutdown().await;

    let mut cfg = test_cfg();
    cfg.allowed_connect_ports = vec![443, echo.port()];
    let proxy = SentinelProxy::bind(cfg).await.unwrap();
    let mut s = TcpStream::connect(proxy.local_addr).await.unwrap();
    s.write_all(format!("CONNECT {echo} HTTP/1.1\r\nHost: {echo}\r\n\r\n").as_bytes()).await.unwrap();
    let mut buf = vec![0u8; 39];
    s.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"HTTP/1.1 200 Connection Established\r\n\r\n");
    s.write_all(format!("opaque {SURROGATE}").as_bytes()).await.unwrap();
    let mut echoed = vec![0u8; 7 + SURROGATE.len()];
    s.read_exact(&mut echoed).await.unwrap();
    assert_eq!(String::from_utf8(echoed).unwrap(), format!("opaque {SURROGATE}"), "no swapping inside tunnels");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert_eq!(proxy.stats().swapped, 0);
}

#[tokio::test]
async fn rejects_malformed_and_tls_absolute_requests_and_shuts_down() {
    let proxy = SentinelProxy::bind(test_cfg()).await.unwrap();
    let resp = send_raw(proxy.local_addr, "GET https://example.com/ HTTP/1.1\r\n\r\n").await;
    assert!(resp.starts_with("HTTP/1.1 400"), "{resp}");
    let resp = send_raw(proxy.local_addr, "NOT AN HTTP REQUEST\r\n\r\n").await;
    assert!(resp.starts_with("HTTP/1.1 400"), "{resp}");
    let resp = send_raw(proxy.local_addr, "CONNECT nohostport HTTP/1.1\r\n\r\n").await;
    assert!(resp.starts_with("HTTP/1.1 400"), "{resp}");
    let addr = proxy.local_addr;
    proxy.shutdown().await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(TcpStream::connect(addr).await.is_err(), "listener must be closed after shutdown");
}

#[tokio::test]
async fn bind_rejects_invalid_credentials() {
    let bad = SentinelConfig::default().with_surrogate("short", REAL, ["x"]);
    assert!(SentinelProxy::bind(bad).await.is_err());
    let same = SentinelConfig::default().with_surrogate(REAL, REAL, ["x"]);
    assert!(SentinelProxy::bind(same).await.is_err());
}
