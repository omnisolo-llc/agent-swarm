use super::{HOP_BY_HOP, Inner, MAX_HEAD_BYTES, MAX_HEADERS, SwapRule, domain_matches, normalize_host};
use agent_swarm_core::{Result, SwarmError};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

fn status_text(code: u16) -> &'static str {
    match code {
        400 => "Bad Request",
        408 => "Request Timeout",
        403 => "Forbidden",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Error",
    }
}

pub(super) async fn write_error<W: AsyncWrite + Unpin>(w: &mut W, code: u16, msg: &str) -> std::io::Result<()> {
    let body = format!("{msg}\n");
    let head = format!(
        "HTTP/1.1 {code} {}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\nX-Swarm-Egress: {}\r\n\r\n",
        status_text(code),
        body.len(),
        if code == 403 { "blocked" } else { "error" },
    );
    w.write_all(head.as_bytes()).await?;
    w.write_all(body.as_bytes()).await?;
    w.flush().await?;
    let _ = w.shutdown().await;
    Ok(())
}

fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

/// Read until the end of an HTTP head; returns `(head, leftover)`.
async fn read_head<R: AsyncRead + Unpin>(r: &mut R, mut buf: Vec<u8>) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut chunk = [0u8; 8192];
    loop {
        if let Some(end) = find_head_end(&buf) {
            let rest = buf.split_off(end);
            return Ok((buf, rest));
        }
        if buf.len() > MAX_HEAD_BYTES {
            return Err(SwarmError::InvalidRequest("HTTP head too large".into()));
        }
        let n = r.read(&mut chunk).await?;
        if n == 0 {
            return Err(SwarmError::Protocol("connection closed before end of HTTP head".into()));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

struct Request {
    method: String,
    target: String,
    headers: Vec<(String, Vec<u8>)>,
}

fn parse_request(head: &[u8]) -> Result<Request> {
    let mut hdrs = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut req = httparse::Request::new(&mut hdrs);
    match req.parse(head) {
        Ok(httparse::Status::Complete(_)) => {}
        Ok(httparse::Status::Partial) => return Err(SwarmError::InvalidRequest("incomplete request head".into())),
        Err(e) => return Err(SwarmError::InvalidRequest(format!("malformed request: {e}"))),
    }
    Ok(Request {
        method: req.method.unwrap_or_default().to_owned(),
        target: req.path.unwrap_or_default().to_owned(),
        headers: req.headers.iter().map(|h| (h.name.to_owned(), h.value.to_vec())).collect(),
    })
}

/// Split `host:port` / `[v6]:port`; `default_port` applies when absent.
pub(super) fn split_authority(auth: &str, default_port: Option<u16>) -> Result<(String, u16)> {
    let bad = || SwarmError::InvalidRequest(format!("invalid authority `{auth}`"));
    if auth.contains('@') || auth.is_empty() {
        return Err(bad());
    }
    let (host, port) = if let Some(rest) = auth.strip_prefix('[') {
        let (h, tail) = rest.split_once(']').ok_or_else(bad)?;
        match tail.strip_prefix(':') {
            Some(p) => (h.to_owned(), Some(p)),
            None if tail.is_empty() => (h.to_owned(), None),
            None => return Err(bad()),
        }
    } else {
        match auth.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => (h.to_owned(), Some(p)),
            Some(_) => return Err(bad()),
            None => (auth.to_owned(), None),
        }
    };
    let port = match port {
        Some(p) => p.parse::<u16>().map_err(|_| bad())?,
        None => default_port.ok_or_else(bad)?,
    };
    if host.is_empty() || port == 0 {
        return Err(bad());
    }
    Ok((host, port))
}

/// Parse an absolute `http://` URL into `(host, port, origin-form target)`.
pub(super) fn split_http_url(url: &str) -> Result<(String, u16, String)> {
    let rest =
        url.get(..7).filter(|p| p.eq_ignore_ascii_case("http://")).map(|_| &url[7..]).ok_or_else(|| {
            SwarmError::InvalidRequest("only http:// targets are proxied; use CONNECT for TLS".into())
        })?;
    let split = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (auth, path) = rest.split_at(split);
    let (host, port) = split_authority(auth, Some(80))?;
    let path = path.split('#').next().unwrap_or("");
    let path = if path.is_empty() {
        "/".to_owned()
    } else if path.starts_with('?') {
        format!("/{path}")
    } else {
        path.to_owned()
    };
    Ok((host, port, path))
}

pub(super) fn replace_all(hay: &[u8], needle: &[u8], repl: &[u8]) -> (Vec<u8>, u64) {
    let mut out = Vec::with_capacity(hay.len());
    let mut i = 0;
    let mut n = 0;
    while i < hay.len() {
        if hay.len() - i >= needle.len() && &hay[i..i + needle.len()] == needle {
            out.extend_from_slice(repl);
            i += needle.len();
            n += 1;
        } else {
            out.push(hay[i]);
            i += 1;
        }
    }
    (out, n)
}

/// Same-length streaming masker for real credentials in response bodies
/// (preserves `Content-Length` and chunk framing).
pub(super) struct ByteMasker {
    pub(super) needles: Arc<Vec<Vec<u8>>>,
    pub(super) pending: Vec<u8>,
}

impl ByteMasker {
    fn mask(&self, buf: &mut [u8]) {
        for needle in self.needles.iter().filter(|n| !n.is_empty()) {
            let mut i = 0;
            while i + needle.len() <= buf.len() {
                if &buf[i..i + needle.len()] == needle.as_slice() {
                    buf[i..i + needle.len()].fill(b'*');
                    i += needle.len();
                } else {
                    i += 1;
                }
            }
        }
    }

    pub(super) fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        let mut buf = std::mem::take(&mut self.pending);
        buf.extend_from_slice(chunk);
        self.mask(&mut buf);
        let view = &buf;
        let keep =
            self.needles.iter().flat_map(|n| (1..n.len()).filter(move |k| view.ends_with(&n[..*k]))).max().unwrap_or(0);
        self.pending = buf.split_off(buf.len() - keep);
        buf
    }

    pub(super) fn finish(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.pending)
    }
}

impl Inner {
    fn block(&self, e: SwarmError) -> SwarmError {
        self.counters.blocked.fetch_add(1, Ordering::Relaxed);
        e
    }

    async fn resolve_checked(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        let h = normalize_host(host);
        self.policy.check_host(&h).map_err(|e| self.block(e))?;
        let ips: Vec<IpAddr> = if let Ok(ip) = h.parse::<IpAddr>() {
            vec![ip]
        } else {
            let found = tokio::time::timeout(self.connect_timeout, tokio::net::lookup_host((h.as_str(), port)))
                .await
                .map_err(|_| SwarmError::Timeout(u64::try_from(self.connect_timeout.as_millis()).unwrap_or(u64::MAX)))?
                .map_err(|e| SwarmError::Sandbox(format!("DNS lookup for `{h}` failed: {e}")))?;
            found.map(|sa| sa.ip()).collect()
        };
        self.policy.check(&h, port, &ips).map_err(|e| self.block(e))?;
        Ok(ips.into_iter().map(|ip| SocketAddr::new(ip, port)).collect())
    }

    async fn connect(&self, addrs: &[SocketAddr]) -> Result<TcpStream> {
        let mut last = None;
        for addr in addrs {
            match tokio::time::timeout(self.connect_timeout, TcpStream::connect(addr)).await {
                Ok(Ok(s)) => {
                    let _ = s.set_nodelay(true);
                    self.counters.forwarded.fetch_add(1, Ordering::Relaxed);
                    return Ok(s);
                }
                Ok(Err(e)) => last = Some(e.to_string()),
                Err(_) => last = Some("connect timed out".into()),
            }
        }
        Err(SwarmError::Sandbox(format!("upstream connect failed: {}", last.unwrap_or_else(|| "no address".into()))))
    }

    fn swap(&self, value: &[u8], host: &str) -> Vec<u8> {
        let mut out = value.to_vec();
        for SwapRule { surrogate, real, scope } in &self.surrogates {
            let allowed = match scope {
                Some(hosts) => hosts.iter().any(|p| domain_matches(host, p)),
                None => self.allowlisted,
            };
            if !allowed {
                continue;
            }
            let (next, n) = replace_all(&out, surrogate, real);
            if n > 0 {
                self.counters.swapped.fetch_add(n, Ordering::Relaxed);
                out = next;
            }
        }
        out
    }

    fn redact_header(&self, value: &[u8]) -> Vec<u8> {
        match std::str::from_utf8(value) {
            Ok(s) => match self.header_redactor.redact_cow(s) {
                std::borrow::Cow::Borrowed(_) => value.to_vec(),
                std::borrow::Cow::Owned(red) => red.into_bytes(),
            },
            Err(_) => {
                let mut out = value.to_vec();
                for real in self.reals.iter() {
                    out = replace_all(&out, real, crate::redact::REDACTED.as_bytes()).0;
                }
                out
            }
        }
    }
}

fn error_status(e: &SwarmError) -> u16 {
    match e {
        SwarmError::EgressBlocked(_) => 403,
        SwarmError::InvalidRequest(_) | SwarmError::Protocol(_) => 400,
        SwarmError::Timeout(_) => 504,
        _ => 502,
    }
}

fn connection_tokens(headers: &[(String, Vec<u8>)]) -> Vec<String> {
    headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("connection") || n.eq_ignore_ascii_case("proxy-connection"))
        .flat_map(|(_, v)| {
            String::from_utf8_lossy(v).split(',').map(|t| t.trim().to_ascii_lowercase()).collect::<Vec<_>>()
        })
        .filter(|t| !t.is_empty())
        .collect()
}

fn is_hop(name: &str, extra: &[String]) -> bool {
    let lower = name.to_ascii_lowercase();
    HOP_BY_HOP.contains(&lower.as_str()) || extra.contains(&lower)
}

pub(super) async fn handle_conn(inner: &Inner, mut client: TcpStream) -> Result<()> {
    let _ = client.set_nodelay(true);
    let head = tokio::time::timeout(inner.header_timeout, read_head(&mut client, Vec::new())).await;
    let (head, rest) = match head {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            let safe = inner.error_redactor.redact(&e.to_string());
            let _ = write_error(&mut client, 400, &safe).await;
            return Err(e);
        }
        Err(_) => {
            let _ = write_error(&mut client, 408, "request head timeout").await;
            return Ok(());
        }
    };
    let req = match parse_request(&head) {
        Ok(r) => r,
        Err(e) => {
            let safe = inner.error_redactor.redact(&e.to_string());
            let _ = write_error(&mut client, 400, &safe).await;
            return Err(e);
        }
    };
    let outcome = if req.method.eq_ignore_ascii_case("CONNECT") {
        tunnel(inner, &mut client, &req, rest).await
    } else {
        forward(inner, client, req, rest).await
    };
    match outcome {
        Ok(()) => Ok(()),
        Err((client, e)) => {
            if let Some(mut c) = client {
                let safe = inner.error_redactor.redact(&e.to_string());
                let _ = write_error(&mut c, error_status(&e), &safe).await;
            }
            Err(e)
        }
    }
}

/// On failure, carries the client stream when no response was written yet.
type Outcome = std::result::Result<(), (Option<TcpStream>, SwarmError)>;

async fn tunnel(inner: &Inner, client: &mut TcpStream, req: &Request, rest: Vec<u8>) -> Outcome {
    let fail = |e: SwarmError| (None, e);
    let run = async {
        let (host, port) = split_authority(&req.target, None)?;
        inner.policy.check_method(&host, &req.method).map_err(|e| inner.block(e))?;
        let addrs = inner.resolve_checked(&host, port).await?;
        inner.connect(&addrs).await
    };
    let mut upstream = match run.await {
        Ok(u) => u,
        Err(e) => {
            let safe = inner.error_redactor.redact(&e.to_string());
            let _ = write_error(client, error_status(&e), &safe).await;
            return Err(fail(e));
        }
    };
    let established = async {
        client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?;
        if !rest.is_empty() {
            upstream.write_all(&rest).await?;
        }
        tokio::io::copy_bidirectional(client, &mut upstream).await.map(|_| ())
    };
    match established.await {
        Ok(()) => Ok(()),
        Err(e) => Err(fail(SwarmError::Io(e))),
    }
}

async fn forward(inner: &Inner, client: TcpStream, req: Request, rest: Vec<u8>) -> Outcome {
    let prepared = async {
        let absolute_form = !req.target.starts_with('/');
        let (host, port, path) = if !absolute_form {
            let mut host_hdrs = req
                .headers
                .iter()
                .filter(|(n, _)| n.eq_ignore_ascii_case("host"))
                .map(|(_, v)| String::from_utf8_lossy(v).into_owned());
            let host_hdr = host_hdrs
                .next()
                .ok_or_else(|| SwarmError::InvalidRequest("origin-form request without Host header".into()))?;
            if host_hdrs.next().is_some() {
                return Err(SwarmError::InvalidRequest("multiple Host headers are not permitted".into()));
            }
            let (h, p) = split_authority(host_hdr.trim(), Some(80))?;
            (h, p, req.target.clone())
        } else {
            split_http_url(&req.target)?
        };
        inner.policy.check_method(&host, &req.method).map_err(|e| inner.block(e))?;
        let addrs = inner.resolve_checked(&host, port).await?;
        let norm = normalize_host(&host);
        let mut out = Vec::with_capacity(1024);
        out.extend_from_slice(req.method.as_bytes());
        out.push(b' ');
        out.extend_from_slice(&inner.swap(path.as_bytes(), &norm));
        out.extend_from_slice(b" HTTP/1.1\r\n");
        let extra = connection_tokens(&req.headers);
        let mut has_host = false;
        for (name, value) in &req.headers {
            if is_hop(name, &extra) {
                continue;
            }
            if name.eq_ignore_ascii_case("host") {
                if absolute_form {
                    // Always emit the canonical Host derived from the policy-checked URL.
                    continue;
                }
                has_host = true;
            }
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(&inner.swap(value, &norm));
            out.extend_from_slice(b"\r\n");
        }
        if !has_host {
            let host_line = if host.contains(':') { format!("[{host}]") } else { host.clone() };
            let host_line = if port == 80 { host_line } else { format!("{host_line}:{port}") };
            out.extend_from_slice(format!("Host: {host_line}\r\n").as_bytes());
        }
        out.extend_from_slice(b"Connection: close\r\n\r\n");
        let upstream = inner.connect(&addrs).await?;
        Ok::<_, SwarmError>((upstream, out))
    };
    let (upstream, out) = match prepared.await {
        Ok(v) => v,
        Err(e) => return Err((Some(client), e)),
    };
    let (mut cr, mut cw) = client.into_split();
    let (mut ur, mut uw) = upstream.into_split();
    if let Err(e) = async {
        uw.write_all(&out).await?;
        uw.write_all(&rest).await?;
        uw.flush().await
    }
    .await
    {
        let mut c = cr.reunite(cw).map_err(|_| (None, SwarmError::Sandbox("socket reunite failed".into())))?;
        let e = SwarmError::Sandbox(format!("upstream write failed: {e}"));
        let safe = inner.error_redactor.redact(&e.to_string());
        let _ = write_error(&mut c, 502, &safe).await;
        return Err((None, e));
    }
    let body_pump = tokio::spawn(async move {
        let _ = tokio::io::copy(&mut cr, &mut uw).await;
        let _ = uw.shutdown().await;
    });
    let relayed = relay_response(inner, &mut ur, &mut cw).await;
    body_pump.abort();
    let result = match relayed {
        Ok(()) => Ok(()),
        Err(RelayError::BeforeHead(e)) => {
            let safe = inner.error_redactor.redact(&e.to_string());
            let _ = write_error(&mut cw, error_status(&e), &safe).await;
            Err((None, e))
        }
        Err(RelayError::Midstream(e)) => Err((None, e)),
    };
    let _ = cw.shutdown().await;
    result
}

enum RelayError {
    BeforeHead(SwarmError),
    Midstream(SwarmError),
}

async fn relay_response<R, W>(inner: &Inner, up: &mut R, client: &mut W) -> std::result::Result<(), RelayError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut leftover = Vec::new();
    let body_start = loop {
        let (head, rest) = read_head(up, leftover).await.map_err(RelayError::BeforeHead)?;
        let mut hdrs = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut resp = httparse::Response::new(&mut hdrs);
        match resp.parse(&head) {
            Ok(httparse::Status::Complete(_)) => {}
            _ => return Err(RelayError::BeforeHead(SwarmError::Protocol("malformed upstream response".into()))),
        }
        let code = resp.code.unwrap_or(502);
        let headers: Vec<(String, Vec<u8>)> =
            resp.headers.iter().map(|h| (h.name.to_owned(), h.value.to_vec())).collect();
        let extra = connection_tokens(&headers);
        let mut out = format!("HTTP/1.1 {code} {}\r\n", resp.reason.unwrap_or("")).into_bytes();
        for (name, value) in &headers {
            if is_hop(name, &extra) {
                continue;
            }
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(&inner.redact_header(value));
            out.extend_from_slice(b"\r\n");
        }
        let informational = (100..200).contains(&code) && code != 101;
        if !informational {
            out.extend_from_slice(b"Connection: close\r\n");
        }
        out.extend_from_slice(b"\r\n");
        client.write_all(&out).await.map_err(|e| RelayError::Midstream(e.into()))?;
        if informational {
            leftover = rest;
            continue;
        }
        break rest;
    };
    let mut masker = ByteMasker { needles: Arc::clone(&inner.reals), pending: Vec::new() };
    let mid = |e: std::io::Error| RelayError::Midstream(e.into());
    client.write_all(&masker.push(&body_start)).await.map_err(mid)?;
    let mut chunk = vec![0u8; 16 * 1024];
    loop {
        let n = up.read(&mut chunk).await.map_err(mid)?;
        if n == 0 {
            break;
        }
        let out = masker.push(&chunk[..n]);
        if !out.is_empty() {
            client.write_all(&out).await.map_err(mid)?;
            client.flush().await.map_err(mid)?;
        }
    }
    client.write_all(&masker.finish()).await.map_err(mid)?;
    client.flush().await.map_err(mid)
}
