//! HTTP/1.1 transport helper backed by `hyper`, `hyper-util`, `http-body-util`,
//! and `url` for plain TCP (`http://` / `tcp://`) and Unix domain socket
//! (`unix://`) sandbox control-plane endpoints.

use agent_swarm_core::{Result, SwarmError};
use bytes::Bytes;
use http::header::{ACCEPT, CONNECTION, HOST, HeaderName, HeaderValue};
use http::{Method, Request, Uri};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use url::Url;

/// Hard upper bound (16 MiB) on buffered HTTP/exec response bodies.
pub(crate) const MAX_RESPONSE_BYTES: usize = 16 << 20;

/// Parsed plain-HTTP or Unix-domain-socket endpoint target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HttpEndpoint {
    /// Plain HTTP over TCP (`http://host:port` + optional base path).
    Tcp { authority: String, base_path: String },
    /// HTTP over a Unix domain socket (`unix:///var/run/docker.sock`).
    Unix { socket_path: PathBuf },
}

impl HttpEndpoint {
    /// Parse an `http://...`, `tcp://...`, or `unix://...` endpoint string.
    pub(crate) fn parse(raw: &str) -> Result<Self> {
        if raw.chars().any(char::is_control) {
            return Err(SwarmError::InvalidRequest("endpoint must not contain control characters".into()));
        }
        let trimmed = raw.trim();
        if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(SwarmError::InvalidRequest(
                "endpoint must not contain embedded whitespace or control characters".into(),
            ));
        }
        if let Some(rest) = trimmed.strip_prefix("unix://") {
            let path = rest.trim();
            if path.is_empty() || !path.starts_with('/') {
                return Err(SwarmError::InvalidRequest(format!("unix socket path must be absolute: `{path}`")));
            }
            return Ok(Self::Unix { socket_path: PathBuf::from(path) });
        }
        if trimmed.starts_with('/') {
            return Ok(Self::Unix { socket_path: PathBuf::from(trimmed) });
        }
        let rest = trimmed.strip_prefix("http://").or_else(|| trimmed.strip_prefix("tcp://")).ok_or_else(|| {
            SwarmError::Unsupported(format!(
                "unsupported endpoint scheme `{trimmed}`; use http://, tcp://, or unix:// (use a local TLS forwarder for https://)"
            ))
        })?;
        let (raw_auth, _) = rest.split_once('/').unwrap_or((rest, ""));
        if raw_auth.is_empty()
            || raw_auth.contains('@')
            || raw_auth.contains('?')
            || raw_auth.contains('#')
            || raw_auth.contains('\\')
            || raw_auth.chars().any(|c| c.is_control() || c.is_ascii_whitespace())
        {
            return Err(SwarmError::InvalidRequest(format!("invalid HTTP authority `{raw_auth}`")));
        }
        let parsed = Url::parse(&format!("http://{rest}"))
            .map_err(|e| SwarmError::InvalidRequest(format!("invalid HTTP endpoint `{trimmed}`: {e}")))?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(SwarmError::InvalidRequest(format!("invalid HTTP authority `{raw_auth}`")));
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(SwarmError::InvalidRequest(format!(
                "HTTP endpoint `{trimmed}` must not include query/fragment"
            )));
        }
        let host =
            parsed.host_str().ok_or_else(|| SwarmError::InvalidRequest(format!("missing HTTP host in `{trimmed}`")))?;
        let port = parsed.port().unwrap_or(80);
        let authority = format!("{host}:{port}");
        let base_path = parsed.path().trim_end_matches('/').to_owned();
        Ok(Self::Tcp { authority, base_path })
    }
}

/// Execute one HTTP/1.1 request/response exchange (`Connection: close`) over an
/// already-connected async byte stream using `hyper::client::conn::http1`.
pub(crate) async fn http_exchange<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    method: &str,
    host: &str,
    path: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    timeout_ms: u64,
) -> Result<(u16, Vec<u8>)> {
    if method.is_empty() || method.chars().any(|c| c.is_control() || c.is_ascii_whitespace()) {
        return Err(SwarmError::InvalidRequest(format!("invalid HTTP method `{method}`")));
    }
    if host.is_empty() || host.chars().any(|c| c.is_control() || c.is_ascii_whitespace()) {
        return Err(SwarmError::InvalidRequest(format!("invalid HTTP host `{host}`")));
    }
    if path.is_empty() || path.chars().any(|c| c.is_control() || c.is_ascii_whitespace()) {
        return Err(SwarmError::InvalidRequest(format!("invalid HTTP path `{path}`")));
    }
    let parsed_method = Method::from_bytes(method.as_bytes())
        .map_err(|_| SwarmError::InvalidRequest(format!("invalid HTTP method `{method}`")))?;
    let parsed_uri: Uri =
        path.parse().map_err(|_| SwarmError::InvalidRequest(format!("invalid HTTP path `{path}`")))?;
    let host_val =
        HeaderValue::from_str(host).map_err(|_| SwarmError::InvalidRequest(format!("invalid HTTP host `{host}`")))?;

    let mut builder = Request::builder()
        .method(parsed_method)
        .uri(parsed_uri)
        .header(HOST, host_val)
        .header(ACCEPT, HeaderValue::from_static("application/json"))
        .header(CONNECTION, HeaderValue::from_static("close"));
    for (k, v) in headers {
        let name = HeaderName::from_bytes(k.as_bytes())
            .map_err(|_| SwarmError::InvalidRequest(format!("header `{k}` contains invalid bytes")))?;
        let val = HeaderValue::from_str(v)
            .map_err(|_| SwarmError::InvalidRequest(format!("header `{k}` contains invalid bytes")))?;
        builder = builder.header(name, val);
    }
    let payload = body.map(Bytes::copy_from_slice).unwrap_or_default();
    let req = builder
        .body(Full::new(payload))
        .map_err(|e| SwarmError::InvalidRequest(format!("failed to build HTTP request: {e}")))?;

    let io = async {
        let (mut sender, conn) = http1::Builder::new()
            .title_case_headers(true)
            .handshake(TokioIo::new(stream))
            .await
            .map_err(|e| SwarmError::Protocol(format!("HTTP/1.1 handshake failed: {e}")))?;
        let _conn_guard = AbortOnDrop(tokio::spawn(conn).abort_handle());
        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| SwarmError::Protocol(format!("HTTP/1.1 request failed: {e}")))?;
        let status = resp.status().as_u16();
        let collected = Limited::new(resp.into_body(), MAX_RESPONSE_BYTES)
            .collect()
            .await
            .map_err(|e| SwarmError::Protocol(format!("HTTP/1.1 response body error: {e}")))?;
        Ok::<_, SwarmError>((status, collected.to_bytes().to_vec()))
    };

    tokio::time::timeout(Duration::from_millis(timeout_ms), io).await.map_err(|_| SwarmError::Timeout(timeout_ms))?
}

struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Append `segments` as safely percent-encoded single path segments onto a base path.
pub(crate) fn join_encoded_path(base: &str, segments: &[&str]) -> Result<String> {
    for seg in segments {
        if seg.is_empty() || *seg == "." || *seg == ".." {
            return Err(SwarmError::InvalidRequest(format!("invalid path segment `{seg}`")));
        }
    }
    let mut u = Url::parse("http://localhost").expect("static URL is valid");
    u.set_path(base);
    if let Ok(mut ps) = u.path_segments_mut() {
        ps.pop_if_empty();
        for seg in segments {
            ps.push(seg);
        }
    }
    Ok(u.path().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn exchange_raw(response: &'static [u8]) -> Result<(u16, Vec<u8>)> {
        let (client, mut server) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            let _ = server.read(&mut buf).await;
            let _ = server.write_all(response).await;
            let _ = server.shutdown().await;
        });
        http_exchange(client, "GET", "localhost", "/", &[], None, 1000).await
    }

    #[test]
    fn parses_tcp_and_unix_endpoints() {
        assert_eq!(
            HttpEndpoint::parse("http://docker-socket-proxy:2375").unwrap(),
            HttpEndpoint::Tcp { authority: "docker-socket-proxy:2375".into(), base_path: String::new() }
        );
        assert_eq!(
            HttpEndpoint::parse("tcp://127.0.0.1:2375").unwrap(),
            HttpEndpoint::Tcp { authority: "127.0.0.1:2375".into(), base_path: String::new() }
        );
        assert_eq!(
            HttpEndpoint::parse("http://docker-socket-proxy").unwrap(),
            HttpEndpoint::Tcp { authority: "docker-socket-proxy:80".into(), base_path: String::new() }
        );
        assert_eq!(
            HttpEndpoint::parse("unix:///var/run/docker.sock").unwrap(),
            HttpEndpoint::Unix { socket_path: PathBuf::from("/var/run/docker.sock") }
        );
        assert!(HttpEndpoint::parse("unix://").is_err());
        assert!(HttpEndpoint::parse("https://docker.example.com").is_err());
        assert!(HttpEndpoint::parse("http://docker.local?evil=1").is_err());
        assert!(HttpEndpoint::parse("http://docker.local#frag").is_err());
        assert!(HttpEndpoint::parse("http://docker.local\\path").is_err());
        assert!(HttpEndpoint::parse("http://user:pass@docker.local").is_err());
        assert!(HttpEndpoint::parse("http://127.0.0.1:8001/k8s\r\n-proxy").is_err());
        assert!(HttpEndpoint::parse("http://127.0.0.1:8001/k8s\t-proxy").is_err());
        assert!(HttpEndpoint::parse("http://127.0.0.1:8001/k8s -proxy").is_err());
        assert!(HttpEndpoint::parse("unix:///tmp/docker\n.sock").is_err());
        assert!(HttpEndpoint::parse("/tmp/docker\r.sock").is_err());
    }

    #[tokio::test]
    async fn enforces_16mib_limited_cap_and_aborts_conn_task_on_timeout() {
        // 1. Streaming > 16 MiB body must fail closed via `Limited`.
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let mut req_buf = [0u8; 512];
            let _ = server.read(&mut req_buf).await;
            let total_len = MAX_RESPONSE_BYTES + 1;
            let hdr = format!("HTTP/1.1 200 OK\r\nContent-Length: {total_len}\r\n\r\n");
            let _ = server.write_all(hdr.as_bytes()).await;
            let chunk = vec![b'a'; 64 * 1024];
            let mut remaining = total_len;
            while remaining > 0 {
                let n = remaining.min(chunk.len());
                if server.write_all(&chunk[..n]).await.is_err() {
                    break;
                }
                remaining -= n;
            }
        });
        let err = http_exchange(client, "GET", "localhost", "/", &[], None, 5_000).await.unwrap_err();
        assert!(matches!(err, SwarmError::Protocol(_)), "expected Protocol on >16MiB body, got {err:?}");

        // 2. Timeout must drop `AbortOnDrop` and abort `conn_task` immediately (closing peer stream).
        let (client2, mut server2) = tokio::io::duplex(4096);
        let peer_eof = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            let _ = server2.read(&mut buf).await;
            // Never send HTTP response; wait for client to drop stream via aborted `conn_task`.
            tokio::time::timeout(Duration::from_millis(500), server2.read(&mut buf)).await
        });
        let timeout_err = http_exchange(client2, "GET", "localhost", "/", &[], None, 30).await.unwrap_err();
        assert!(matches!(timeout_err, SwarmError::Timeout(30)), "got {timeout_err:?}");
        assert_eq!(peer_eof.await.unwrap().unwrap().unwrap(), 0);
    }

    #[tokio::test]
    async fn rejects_crlf_nul_bad_chunks_and_overflow() {
        let (c1, _s1) = tokio::io::duplex(64);
        assert!(http_exchange(c1, "GET", "localhost", "/bad\r\nX-Inject: 1", &[], None, 1000).await.is_err());
        let (c2, _s2) = tokio::io::duplex(64);
        let bad = vec![("X-Key".into(), "a\r\nb".into())];
        assert!(http_exchange(c2, "GET", "localhost", "/", &bad, None, 1000).await.is_err());
        let (c3, _s3) = tokio::io::duplex(64);
        let nul_hdr = vec![("X-Key".into(), "val\0ue".into())];
        assert!(http_exchange(c3, "GET", "localhost", "/", &nul_hdr, None, 1000).await.is_err());

        let (st, body) =
            exchange_raw(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n").await.unwrap();
        assert_eq!((st, body.as_slice()), (200, b"abc".as_slice()));
        assert!(
            exchange_raw(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabcXX0\r\n\r\n").await.is_err()
        );
        assert!(
            exchange_raw(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nabc\r\n0\r\n\r\n")
                .await
                .is_err()
        );
        assert!(
            exchange_raw(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n+3\r\nabc\r\n0\r\n\r\n").await.is_err()
        );
    }

    #[test]
    fn encodes_path_segments_safely() {
        assert_eq!(
            join_encoded_path("/api/v1/namespaces/ns/pods", &["pod/1", "exec"]).unwrap(),
            "/api/v1/namespaces/ns/pods/pod%2F1/exec"
        );
        assert!(join_encoded_path("/api/v1/namespaces", &["", "exec"]).is_err());
        assert!(join_encoded_path("/api/v1/namespaces", &[".", "exec"]).is_err());
        assert!(join_encoded_path("/api/v1/namespaces", &["..", "exec"]).is_err());
    }
}
