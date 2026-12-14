//! Minimal pure-Rust HTTP/1.1 client supporting both plain TCP (`http://`) and
//! Unix domain sockets (`unix://`), plus Docker Engine multiplexed stream
//! demuxing. Used by the Docker Engine API, Kubernetes API, and microVM
//! providers with zero extra crate dependencies.

use agent_swarm_core::{Result, SwarmError};
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};

/// Parsed HTTP endpoint target.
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
        let trimmed = raw.trim();
        if let Some(rest) = trimmed.strip_prefix("unix://") {
            let path = rest.trim();
            if path.is_empty() {
                return Err(SwarmError::InvalidRequest("empty unix socket path".into()));
            }
            return Ok(Self::Unix { socket_path: PathBuf::from(path) });
        }
        if trimmed.starts_with('/') {
            return Ok(Self::Unix { socket_path: PathBuf::from(trimmed) });
        }
        let rest = trimmed
            .strip_prefix("http://")
            .or_else(|| trimmed.strip_prefix("tcp://"))
            .ok_or_else(|| {
                SwarmError::Unsupported(format!(
                    "unsupported endpoint scheme `{trimmed}`; use http://, tcp://, or unix:// (use a local TLS forwarder for https://)"
                ))
            })?;
        let (authority, base_path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], rest[idx..].trim_end_matches('/').to_owned()),
            None => (rest, String::new()),
        };
        if authority.is_empty()
            || authority.contains('@')
            || authority.contains('?')
            || authority.contains('#')
            || authority.contains('\\')
            || authority.chars().any(|c| c.is_control() || c.is_ascii_whitespace())
        {
            return Err(SwarmError::InvalidRequest(format!("invalid HTTP authority `{authority}`")));
        }
        let authority = if has_explicit_port(authority) { authority.to_owned() } else { format!("{authority}:80") };
        Ok(Self::Tcp { authority, base_path })
    }

    /// Execute one HTTP/1.1 request (`Connection: close`) and return `(status, body)`.
    pub(crate) async fn request(
        &self,
        method: &str,
        path: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
        timeout_ms: u64,
    ) -> Result<(u16, Vec<u8>)> {
        match self {
            Self::Tcp { authority, base_path } => {
                let full_path = if base_path.is_empty() {
                    path.to_owned()
                } else {
                    format!("{base_path}/{}", path.trim_start_matches('/'))
                };
                let stream = tokio::time::timeout(Duration::from_millis(timeout_ms), TcpStream::connect(authority))
                    .await
                    .map_err(|_| SwarmError::Timeout(timeout_ms))?
                    .map_err(|e| SwarmError::Sandbox(format!("failed to connect to `{authority}`: {e}")))?;
                http_exchange(stream, method, authority, &full_path, headers, body, timeout_ms).await
            }
            Self::Unix { socket_path } => {
                let stream = tokio::time::timeout(Duration::from_millis(timeout_ms), UnixStream::connect(socket_path))
                    .await
                    .map_err(|_| SwarmError::Timeout(timeout_ms))?
                    .map_err(|e| {
                        SwarmError::Sandbox(format!(
                            "failed to connect to unix socket `{}`: {e}",
                            socket_path.display()
                        ))
                    })?;
                http_exchange(stream, method, "localhost", path, headers, body, timeout_ms).await
            }
        }
    }
}

/// Minimal HTTP/1.1 request/response exchange (`Connection: close`).
pub(crate) async fn http_exchange<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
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
    let mut req =
        format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\nConnection: close\r\n");
    for (k, v) in headers {
        if k.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) || v.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
            return Err(SwarmError::InvalidRequest(format!("header `{k}` contains invalid bytes")));
        }
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str(&format!("Content-Length: {}\r\n\r\n", body.map_or(0, <[u8]>::len)));
    let io = async {
        stream.write_all(req.as_bytes()).await?;
        if let Some(b) = body {
            stream.write_all(b).await?;
        }
        stream.flush().await?;
        let mut raw = Vec::new();
        stream.take(16 << 20).read_to_end(&mut raw).await?;
        Ok::<_, std::io::Error>(raw)
    };
    let raw = tokio::time::timeout(Duration::from_millis(timeout_ms), io)
        .await
        .map_err(|_| SwarmError::Timeout(timeout_ms))??;
    let mut hdrs = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut hdrs);
    let head_len = match resp.parse(&raw) {
        Ok(httparse::Status::Complete(n)) => n,
        _ => return Err(SwarmError::Protocol("malformed HTTP response".into())),
    };
    let status = resp.code.unwrap_or(0);
    let chunked = resp.headers.iter().any(|h| {
        h.name.eq_ignore_ascii_case("transfer-encoding")
            && String::from_utf8_lossy(h.value).to_ascii_lowercase().contains("chunked")
    });
    let resp_body = &raw[head_len..];
    Ok((status, if chunked { dechunk(resp_body)? } else { resp_body.to_vec() }))
}

fn dechunk(mut body: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end =
            body.windows(2).position(|w| w == b"\r\n").ok_or_else(|| SwarmError::Protocol("bad chunk".into()))?;
        let size_str = String::from_utf8_lossy(&body[..line_end]);
        let size_hex = size_str.split(';').next().unwrap_or("").trim();
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(SwarmError::Protocol("bad chunk size".into()));
        }
        let size = usize::from_str_radix(size_hex, 16).map_err(|_| SwarmError::Protocol("bad chunk size".into()))?;
        body = &body[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        let chunk_end = size.checked_add(2).ok_or_else(|| SwarmError::Protocol("chunk size overflow".into()))?;
        if body.len() < chunk_end {
            return Err(SwarmError::Protocol("truncated chunk".into()));
        }
        if &body[size..chunk_end] != b"\r\n" {
            return Err(SwarmError::Protocol("missing chunk CRLF".into()));
        }
        out.extend_from_slice(&body[..size]);
        body = &body[chunk_end..];
    }
}

/// Demultiplex Docker Engine API `application/vnd.docker.raw-stream` framed
/// stdout/stderr payloads (8-byte header: `[stream_type, 0, 0, 0, be_u32_len]`).
/// Falls back cleanly to raw UTF-8 stdout if the payload is not Docker-framed.
pub(crate) fn demux_docker_stream(raw: &[u8]) -> (String, String) {
    if raw.is_empty() {
        return (String::new(), String::new());
    }
    let mut pos = 0usize;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut framed = true;
    while pos < raw.len() {
        if raw.len() - pos < 8 {
            framed = false;
            break;
        }
        let stream_type = raw[pos];
        if !matches!(stream_type, 0..=2) || raw[pos + 1] != 0 || raw[pos + 2] != 0 || raw[pos + 3] != 0 {
            framed = false;
            break;
        }
        let len = u32::from_be_bytes([raw[pos + 4], raw[pos + 5], raw[pos + 6], raw[pos + 7]]) as usize;
        pos += 8;
        if raw.len() - pos < len {
            framed = false;
            break;
        }
        let chunk = &raw[pos..pos + len];
        if stream_type == 2 {
            stderr.extend_from_slice(chunk);
        } else {
            stdout.extend_from_slice(chunk);
        }
        pos += len;
    }
    if framed {
        (String::from_utf8_lossy(&stdout).into_owned(), String::from_utf8_lossy(&stderr).into_owned())
    } else {
        (String::from_utf8_lossy(raw).into_owned(), String::new())
    }
}

fn has_explicit_port(authority: &str) -> bool {
    if let Some(rest) = authority.strip_prefix('[') {
        rest.split_once(']').is_some_and(|(_, tail)| tail.starts_with(':'))
    } else {
        authority.rsplit_once(':').is_some_and(|(h, p)| !h.contains(':') && !p.is_empty())
    }
}

/// Percent-encode a query parameter value (RFC 3986 unreserved characters kept).
pub(crate) fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(HttpEndpoint::parse("https://docker.example.com").is_err());
    }

    #[tokio::test]
    async fn rejects_crlf_in_path_and_headers() {
        let (c1, _s1) = tokio::io::duplex(64);
        assert!(http_exchange(c1, "GET", "localhost", "/bad\r\nX-Inject: 1", &[], None, 1000).await.is_err());
        let (c2, _s2) = tokio::io::duplex(64);
        let bad = vec![("X-Key".into(), "a\r\nb".into())];
        assert!(http_exchange(c2, "GET", "localhost", "/", &bad, None, 1000).await.is_err());
    }

    #[test]
    fn demuxes_docker_raw_frames_and_falls_back_for_plain() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 5]);
        buf.extend_from_slice(b"hello");
        buf.extend_from_slice(&[2, 0, 0, 0, 0, 0, 0, 3]);
        buf.extend_from_slice(b"err");
        assert_eq!(demux_docker_stream(&buf), ("hello".into(), "err".into()));
        assert_eq!(demux_docker_stream(b"plain output"), ("plain output".into(), String::new()));
    }

    #[tokio::test]
    async fn rejects_authority_query_fragment_nul_headers_and_bad_chunk_crlf() {
        assert!(HttpEndpoint::parse("http://docker.local?evil=1").is_err());
        assert!(HttpEndpoint::parse("http://docker.local#frag").is_err());
        assert!(HttpEndpoint::parse("http://docker.local\\path").is_err());

        let (c1, _s1) = tokio::io::duplex(64);
        let nul_hdr = vec![("X-Key".into(), "val\0ue".into())];
        assert!(http_exchange(c1, "GET", "localhost", "/", &nul_hdr, None, 1000).await.is_err());

        assert!(dechunk(b"3\r\nabc\r\n0\r\n\r\n").is_ok());
        assert!(dechunk(b"3\r\nabcXX0\r\n\r\n").is_err());
    }

    #[test]
    fn rejects_dechunk_usize_max_overflow_without_panic() {
        let max_chunk = format!("{:x}\r\nabc\r\n0\r\n\r\n", usize::MAX);
        assert!(dechunk(max_chunk.as_bytes()).is_err());
        let max_minus_one_chunk = format!("{:x}\r\nabc\r\n0\r\n\r\n", usize::MAX - 1);
        assert!(dechunk(max_minus_one_chunk.as_bytes()).is_err());
        assert!(dechunk(b"+3\r\nabc\r\n0\r\n\r\n").is_err());
    }
}
