//! Sentinel egress proxy: a lightweight HTTP/1.1 forward proxy that enforces
//! an [`EgressPolicy`] (private / link-local / metadata ranges and blocked
//! domains), swaps surrogate tokens for real credentials just-in-time on
//! plain `http://` requests, and masks real credentials echoed back in
//! responses.
//!
//! * `CONNECT host:port` tunnels are policy-checked, then relayed opaquely
//!   (no swapping inside TLS).
//! * Absolute-form `http://` requests are rewritten to origin-form, stripped
//!   of hop-by-hop headers and `Proxy-Authorization`, and sent with
//!   `Connection: close` (one request per connection).
//! * DNS is resolved once by the proxy and every resolved address must pass
//!   the policy; the connection is made to exactly those checked addresses
//!   (no re-resolution, so DNS rebinding cannot bypass the check).
//! * A surrogate is only swapped when the target host is in its scope
//!   (`surrogate_scopes`), or, for unscoped surrogates, when an
//!   `allowed_hosts` allowlist is configured; otherwise the surrogate is
//!   forwarded untouched and is worthless to the receiver.

use crate::redact::{LeakRedactor, MIN_SECRET_LEN};
use agent_swarm_core::{Result, SwarmError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};

/// Domains blocked by default (restricted example domains, internal service/worker
/// gateways, and generic cloud metadata host names). Subdomains are blocked too.
pub const DEFAULT_BLOCKED_DOMAINS: &[&str] = &[
    "broker.example.com",
    "paper-api.broker.example.com",
    "internal-api.example.com",
    "api-gateway",
    "*-api-gateway",
    "worker-gateway",
    "*-worker-gateway",
    "service-router",
    "*-service-router",
    "metadata",
    "metadata.internal",
    "instance-data",
    "localhost",
];

const MAX_HEAD_BYTES: usize = 64 * 1024;
const MAX_HEADERS: usize = 128;
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authorization",
    "proxy-authenticate",
    "te",
    "trailer",
    "upgrade",
];

// ---------------------------------------------------------------------------
// CIDR + address classification
// ---------------------------------------------------------------------------

/// An IPv4 or IPv6 network in CIDR notation (`10.0.0.0/8`, `::1/128`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// Construct, validating the prefix length.
    pub fn new(addr: IpAddr, prefix: u8) -> Result<Self> {
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return Err(SwarmError::InvalidRequest(format!("invalid prefix /{prefix} for {addr}")));
        }
        Ok(Self { addr, prefix })
    }

    /// Whether `ip` (IPv4-mapped IPv6 is canonicalised) lies in this network.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip.to_canonical()) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = if self.prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(self.prefix)) };
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = if self.prefix == 0 { 0 } else { u128::MAX << (128 - u32::from(self.prefix)) };
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

impl FromStr for Cidr {
    type Err = SwarmError;

    fn from_str(s: &str) -> Result<Self> {
        let s = s.trim();
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr =
            addr.parse().map_err(|_| SwarmError::InvalidRequest(format!("invalid CIDR address `{s}`")))?;
        let prefix = match prefix {
            Some(p) => p.parse().map_err(|_| SwarmError::InvalidRequest(format!("invalid CIDR prefix `{s}`")))?,
            None if addr.is_ipv4() => 32,
            None => 128,
        };
        Self::new(addr, prefix)
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl Serialize for Cidr {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Cidr {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

fn v4_forbidden(ip: Ipv4Addr) -> Option<&'static str> {
    let o = ip.octets();
    match o {
        [0, ..] => Some("this-network range 0.0.0.0/8"),
        [10, ..] => Some("private range 10.0.0.0/8"),
        [100, b, ..] if (b & 0xC0) == 64 => Some("carrier-grade NAT range 100.64.0.0/10"),
        [127, ..] => Some("loopback range 127.0.0.0/8"),
        [169, 254, ..] => Some("link-local / instance-metadata range 169.254.0.0/16"),
        [172, b, ..] if (b & 0xF0) == 16 => Some("private range 172.16.0.0/12"),
        [192, 168, ..] => Some("private range 192.168.0.0/16"),
        [192, 0, 0, _] => Some("protocol-assignment range 192.0.0.0/24"),
        [198, b, ..] if (b & 0xFE) == 18 => Some("benchmarking range 198.18.0.0/15"),
        [a, ..] if a >= 224 => Some("multicast / reserved range"),
        _ => None,
    }
}

fn v6_forbidden(ip: Ipv6Addr) -> Option<&'static str> {
    let seg = ip.segments();
    if ip.is_unspecified() {
        return Some("unspecified address ::");
    }
    if ip.is_loopback() {
        return Some("loopback address ::1");
    }
    if (seg[0] & 0xFE00) == 0xFC00 {
        return Some("unique-local range fc00::/7");
    }
    if (seg[0] & 0xFFC0) == 0xFE80 {
        return Some("link-local range fe80::/10");
    }
    if (seg[0] & 0xFFC0) == 0xFEC0 {
        return Some("site-local range fec0::/10");
    }
    if (seg[0] & 0xFF00) == 0xFF00 {
        return Some("multicast range ff00::/8");
    }
    let embedded = |hi: u16, lo: u16| Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo));
    // NAT64 well-known prefix 64:ff9b::/96 and IPv4-compatible ::/96.
    if (seg[0] == 0x64 && seg[1] == 0xFF9B && seg[2..6].iter().all(|s| *s == 0)) || seg[..6].iter().all(|s| *s == 0) {
        return v4_forbidden(embedded(seg[6], seg[7])).map(|_| "IPv6-embedded forbidden IPv4 address");
    }
    // 6to4 2002::/16 embeds an IPv4 address in bits 16..48.
    if seg[0] == 0x2002 {
        return v4_forbidden(embedded(seg[1], seg[2])).map(|_| "6to4-embedded forbidden IPv4 address");
    }
    None
}

/// Why `ip` is never a legitimate egress target, or `None` when it is public.
///
/// IPv4-mapped IPv6 addresses are classified by their IPv4 address.
pub fn forbidden_ip_reason(ip: IpAddr) -> Option<&'static str> {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4_forbidden(v4),
        IpAddr::V6(v6) => v6_forbidden(v6),
    }
}

// ---------------------------------------------------------------------------
// Egress policy
// ---------------------------------------------------------------------------

/// Trim whitespace, optional `[...]` brackets, and trailing dots without allocating.
fn trim_host_slice(host: &str) -> &str {
    let h = host.trim();
    let h = h.strip_prefix('[').and_then(|x| x.strip_suffix(']')).unwrap_or(h);
    h.trim_end_matches('.')
}

/// Lower-case, strip brackets / trailing dot.
pub fn normalize_host(host: &str) -> String {
    trim_host_slice(host).to_ascii_lowercase()
}

/// Whether `host` equals `pattern`, is a subdomain of it (`*.` prefix
/// optional), or matches a leading-wildcard label suffix (`*-suffix`).
pub fn domain_matches(host: &str, pattern: &str) -> bool {
    let h = trim_host_slice(host);
    let p = trim_host_slice(pattern);
    if h.is_empty() || p.is_empty() {
        return false;
    }
    if let Some(sub) = p.strip_prefix("*.") {
        if sub.is_empty() {
            return false;
        }
        let hb = h.as_bytes();
        let pb = sub.as_bytes();
        return (hb.len() == pb.len() && hb.eq_ignore_ascii_case(pb))
            || (hb.len() > pb.len()
                && hb[hb.len() - pb.len() - 1] == b'.'
                && hb[hb.len() - pb.len()..].eq_ignore_ascii_case(pb));
    }
    if let Some(tail) = p.strip_prefix('*') {
        if tail.is_empty() {
            return false;
        }
        let tb = tail.as_bytes();
        let ends_ic = |s: &str| {
            let sb = s.as_bytes();
            sb.len() >= tb.len() && sb[sb.len() - tb.len()..].eq_ignore_ascii_case(tb)
        };
        return ends_ic(h) || h.split('.').any(ends_ic);
    }
    let hb = h.as_bytes();
    let pb = p.as_bytes();
    (hb.len() == pb.len() && hb.eq_ignore_ascii_case(pb))
        || (hb.len() > pb.len()
            && hb[hb.len() - pb.len() - 1] == b'.'
            && hb[hb.len() - pb.len()..].eq_ignore_ascii_case(pb))
}

/// Pure egress decision function.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressPolicy {
    /// Blocked domains (subdomains included).
    pub blocked_domains: Vec<String>,
    /// Optional allowlist; when set only matching hosts are reachable.
    pub allowed_hosts: Option<Vec<String>>,
    /// Hosts restricted to read-only HTTP methods (`GET`, `HEAD`, `OPTIONS`).
    #[serde(default)]
    pub read_only_hosts: Vec<String>,
    /// Networks exempt from the forbidden-address check (tests only).
    pub allow_private: Vec<Cidr>,
}

impl EgressPolicy {
    /// Policy with [`DEFAULT_BLOCKED_DOMAINS`].
    pub fn with_defaults() -> Self {
        Self { blocked_domains: DEFAULT_BLOCKED_DOMAINS.iter().map(|s| (*s).to_owned()).collect(), ..Self::default() }
    }

    /// Host-name level checks (run before any DNS lookup).
    pub fn check_host(&self, host: &str) -> Result<()> {
        let h = normalize_host(host);
        if h.is_empty() {
            return Err(SwarmError::EgressBlocked("empty host".into()));
        }
        if let Ok(ip) = h.parse::<IpAddr>() {
            self.check_ip(ip)?;
        }
        if let Some(d) = self.blocked_domains.iter().find(|d| domain_matches(&h, d)) {
            return Err(SwarmError::EgressBlocked(format!("host `{h}` matches blocked domain `{d}`")));
        }
        if let Some(allow) = &self.allowed_hosts {
            if !allow.iter().any(|a| domain_matches(&h, a)) {
                return Err(SwarmError::EgressBlocked(format!("host `{h}` is not in the egress allowlist")));
            }
        }
        Ok(())
    }

    /// Address-level check.
    pub fn check_ip(&self, ip: IpAddr) -> Result<()> {
        if self.allow_private.iter().any(|c| c.contains(ip)) {
            return Ok(());
        }
        match forbidden_ip_reason(ip) {
            Some(reason) => Err(SwarmError::EgressBlocked(format!("address {ip} is in {reason}"))),
            None => Ok(()),
        }
    }

    /// Enforce read-only HTTP methods (`GET`, `HEAD`, `OPTIONS`) on any host
    /// listed in `read_only_hosts`.
    pub fn check_method(&self, host: &str, method: &str) -> Result<()> {
        let h = normalize_host(host);
        if self.read_only_hosts.iter().any(|p| domain_matches(&h, p)) {
            let upper = method.to_ascii_uppercase();
            if !matches!(upper.as_str(), "GET" | "HEAD" | "OPTIONS") {
                return Err(SwarmError::EgressBlocked(format!(
                    "host `{h}` is read-only; HTTP method `{upper}` is forbidden"
                )));
            }
        }
        Ok(())
    }

    /// Full decision for `host:port` resolving to `resolved` (all must pass).
    pub fn check(&self, host: &str, port: u16, resolved: &[IpAddr]) -> Result<()> {
        if port == 0 {
            return Err(SwarmError::EgressBlocked("port 0".into()));
        }
        self.check_host(host)?;
        let literal = normalize_host(host).parse::<IpAddr>().ok();
        if resolved.is_empty() && literal.is_none() {
            return Err(SwarmError::EgressBlocked(format!("host `{host}` resolved to no addresses")));
        }
        for ip in resolved {
            self.check_ip(*ip)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Sentinel proxy configuration.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SentinelConfig {
    /// Listen address (`127.0.0.1:0` picks a free port).
    pub listen: SocketAddr,
    /// Surrogate token -> real credential. Redacted from `Debug` and omitted
    /// during serialization.
    #[serde(default, skip_serializing)]
    pub surrogates: BTreeMap<String, String>,
    /// Surrogate token -> hosts (domain suffixes) where it may be swapped.
    pub surrogate_scopes: BTreeMap<String, Vec<String>>,
    /// Blocked domains (subdomains included).
    pub blocked_domains: Vec<String>,
    /// Optional egress allowlist.
    pub allowed_hosts: Option<Vec<String>>,
    /// Hosts restricted to read-only HTTP methods (`GET`, `HEAD`, `OPTIONS`).
    #[serde(default)]
    pub read_only_hosts: Vec<String>,
    /// Networks exempt from the private-address block (tests only).
    pub allow_private_for_tests: Vec<Cidr>,
    /// Upstream connect timeout.
    pub connect_timeout_ms: u64,
    /// Timeout for reading a request head.
    pub header_timeout_ms: u64,
    /// Maximum concurrent client connections.
    pub max_connections: usize,
}

impl Default for SentinelConfig {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            surrogates: BTreeMap::new(),
            surrogate_scopes: BTreeMap::new(),
            blocked_domains: DEFAULT_BLOCKED_DOMAINS.iter().map(|s| (*s).to_owned()).collect(),
            allowed_hosts: None,
            read_only_hosts: Vec::new(),
            allow_private_for_tests: Vec::new(),
            connect_timeout_ms: 10_000,
            header_timeout_ms: 30_000,
            max_connections: 1024,
        }
    }
}

impl fmt::Debug for SentinelConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SentinelConfig")
            .field("listen", &self.listen)
            .field("surrogates", &format_args!("<{} redacted>", self.surrogates.len()))
            .field("surrogate_scopes", &self.surrogate_scopes.keys().count())
            .field("blocked_domains", &self.blocked_domains)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("read_only_hosts", &self.read_only_hosts)
            .field("allow_private_for_tests", &self.allow_private_for_tests)
            .field("connect_timeout_ms", &self.connect_timeout_ms)
            .field("header_timeout_ms", &self.header_timeout_ms)
            .field("max_connections", &self.max_connections)
            .finish()
    }
}

impl SentinelConfig {
    /// Register a surrogate for `real`, swappable only towards `hosts`.
    #[must_use]
    pub fn with_surrogate(
        mut self,
        surrogate: impl Into<String>,
        real: impl Into<String>,
        hosts: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        let surrogate = surrogate.into();
        self.surrogate_scopes.insert(surrogate.clone(), hosts.into_iter().map(Into::into).collect());
        self.surrogates.insert(surrogate, real.into());
        self
    }

    /// The pure egress policy derived from this configuration.
    pub fn policy(&self) -> EgressPolicy {
        EgressPolicy {
            blocked_domains: self.blocked_domains.clone(),
            allowed_hosts: self.allowed_hosts.clone(),
            read_only_hosts: self.read_only_hosts.clone(),
            allow_private: self.allow_private_for_tests.clone(),
        }
    }

    fn validate(&self) -> Result<()> {
        let bad = |s: &str| s.bytes().any(|b| b.is_ascii_control() || b == b' ');
        for (sur, real) in &self.surrogates {
            if sur.len() < MIN_SECRET_LEN || real.len() < MIN_SECRET_LEN {
                return Err(SwarmError::InvalidRequest(format!(
                    "surrogates and credentials must be at least {MIN_SECRET_LEN} bytes"
                )));
            }
            if bad(sur) || bad(real) {
                return Err(SwarmError::InvalidRequest(
                    "surrogates/credentials must not contain whitespace or control bytes".into(),
                ));
            }
            if sur == real {
                return Err(SwarmError::InvalidRequest("surrogate must differ from the real credential".into()));
            }
        }
        if self.max_connections == 0 {
            return Err(SwarmError::InvalidRequest("max_connections must be > 0".into()));
        }
        Ok(())
    }
}

/// Generate a fresh random surrogate token.
pub fn new_surrogate_token() -> String {
    format!("swarm_sur_{}", uuid::Uuid::new_v4().simple())
}

// ---------------------------------------------------------------------------
// Runtime
// ---------------------------------------------------------------------------

/// Counters exposed by a running proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SentinelStats {
    /// Requests / tunnels forwarded upstream.
    pub forwarded: u64,
    /// Requests / tunnels rejected by policy.
    pub blocked: u64,
    /// Surrogate occurrences swapped for real credentials.
    pub swapped: u64,
}

#[derive(Debug, Default)]
struct Counters {
    forwarded: AtomicU64,
    blocked: AtomicU64,
    swapped: AtomicU64,
}

#[derive(Debug)]
struct SwapRule {
    surrogate: Vec<u8>,
    real: Vec<u8>,
    scope: Option<Vec<String>>,
}

#[derive(Debug)]
struct Inner {
    policy: EgressPolicy,
    surrogates: Vec<SwapRule>,
    allowlisted: bool,
    header_redactor: LeakRedactor,
    error_redactor: LeakRedactor,
    reals: Arc<Vec<Vec<u8>>>,
    connect_timeout: Duration,
    header_timeout: Duration,
    counters: Counters,
}

/// Entry point for starting the proxy.
#[derive(Debug, Clone, Copy, Default)]
pub struct SentinelProxy;

/// A running proxy; dropping it also stops the proxy.
#[derive(Debug)]
pub struct SentinelHandle {
    /// Bound listen address.
    pub local_addr: SocketAddr,
    stop: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
    inner: Arc<Inner>,
}

impl SentinelHandle {
    /// `http://host:port` URL for `HTTP_PROXY` / `NetworkMode::ProxyOnly`.
    pub fn proxy_url(&self) -> String {
        format!("http://{}", self.local_addr)
    }

    /// Snapshot of the proxy counters.
    pub fn stats(&self) -> SentinelStats {
        let c = &self.inner.counters;
        SentinelStats {
            forwarded: c.forwarded.load(Ordering::Relaxed),
            blocked: c.blocked.load(Ordering::Relaxed),
            swapped: c.swapped.load(Ordering::Relaxed),
        }
    }

    /// Stop accepting, abort live connections and wait for the accept loop.
    pub async fn shutdown(mut self) {
        let _ = self.stop.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for SentinelHandle {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}

impl SentinelProxy {
    /// Validate `cfg`, bind the listener and start serving.
    pub async fn bind(cfg: SentinelConfig) -> Result<SentinelHandle> {
        cfg.validate()?;
        let listener = TcpListener::bind(cfg.listen).await?;
        Self::serve_listener(cfg, listener)
    }

    /// Synchronous variant of [`SentinelProxy::bind`] for builders running inside
    /// an active Tokio runtime.
    pub fn bind_in_runtime(cfg: SentinelConfig) -> Result<SentinelHandle> {
        cfg.validate()?;
        let std_listener = std::net::TcpListener::bind(cfg.listen)?;
        std_listener.set_nonblocking(true)?;
        let listener = TcpListener::from_std(std_listener)?;
        Self::serve_listener(cfg, listener)
    }

    fn serve_listener(cfg: SentinelConfig, listener: TcpListener) -> Result<SentinelHandle> {
        let local_addr = listener.local_addr()?;
        let reals: Vec<Vec<u8>> = cfg.surrogates.values().map(|r| r.as_bytes().to_vec()).collect();
        let inner = Arc::new(Inner {
            policy: cfg.policy(),
            surrogates: cfg
                .surrogates
                .iter()
                .map(|(s, r)| SwapRule {
                    surrogate: s.as_bytes().to_vec(),
                    real: r.as_bytes().to_vec(),
                    scope: cfg.surrogate_scopes.get(s).cloned(),
                })
                .collect(),
            allowlisted: cfg.allowed_hosts.is_some(),
            header_redactor: LeakRedactor::exact_only(cfg.surrogates.values()),
            error_redactor: LeakRedactor::new(cfg.surrogates.values().chain(cfg.surrogates.keys())),
            reals: Arc::new(reals),
            connect_timeout: Duration::from_millis(cfg.connect_timeout_ms.max(1)),
            header_timeout: Duration::from_millis(cfg.header_timeout_ms.max(1)),
            counters: Counters::default(),
        });
        let (stop, mut stop_rx) = watch::channel(false);
        let limit = Arc::new(Semaphore::new(cfg.max_connections));
        let served = Arc::clone(&inner);
        let task = tokio::spawn(async move {
            let mut conns = JoinSet::new();
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    accepted = listener.accept() => {
                        let Ok((mut stream, _)) = accepted else { continue };
                        let Ok(permit) = Arc::clone(&limit).try_acquire_owned() else {
                            let _ = write_error(&mut stream, 503, "proxy at connection capacity").await;
                            continue;
                        };
                        let inner = Arc::clone(&served);
                        conns.spawn(async move {
                            let _permit = permit;
                            if let Err(e) = handle_conn(&inner, stream).await {
                                let safe = inner.error_redactor.redact(&e.to_string());
                                tracing::debug!(error = %safe, "sentinel connection ended with error");
                            }
                        });
                    }
                    Some(_) = conns.join_next(), if !conns.is_empty() => {}
                }
            }
            conns.shutdown().await;
        });
        Ok(SentinelHandle { local_addr, stop, task: Some(task), inner })
    }
}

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

async fn write_error<W: AsyncWrite + Unpin>(w: &mut W, code: u16, msg: &str) -> std::io::Result<()> {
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
fn split_authority(auth: &str, default_port: Option<u16>) -> Result<(String, u16)> {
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
fn split_http_url(url: &str) -> Result<(String, u16, String)> {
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

fn replace_all(hay: &[u8], needle: &[u8], repl: &[u8]) -> (Vec<u8>, u64) {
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
struct ByteMasker {
    needles: Arc<Vec<Vec<u8>>>,
    pending: Vec<u8>,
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

    fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        let mut buf = std::mem::take(&mut self.pending);
        buf.extend_from_slice(chunk);
        self.mask(&mut buf);
        let view = &buf;
        let keep =
            self.needles.iter().flat_map(|n| (1..n.len()).filter(move |k| view.ends_with(&n[..*k]))).max().unwrap_or(0);
        self.pending = buf.split_off(buf.len() - keep);
        buf
    }

    fn finish(&mut self) -> Vec<u8> {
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

async fn handle_conn(inner: &Inner, mut client: TcpStream) -> Result<()> {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn forbidden_ranges() {
        for bad in [
            "10.0.0.1",
            "172.16.5.4",
            "172.31.255.255",
            "192.168.1.1",
            "100.64.0.1",
            "169.254.169.254",
            "127.0.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "::",
            "fd00::1",
            "fe80::1",
            "::ffff:169.254.169.254",
            "::ffff:10.1.2.3",
            "64:ff9b::a9fe:a9fe",
            "2002:c0a8:0101::1",
        ] {
            assert!(forbidden_ip_reason(ip(bad)).is_some(), "{bad} must be forbidden");
        }
        for good in ["1.1.1.1", "172.32.0.1", "100.128.0.1", "2606:4700::1111", "::ffff:8.8.4.4"] {
            assert!(forbidden_ip_reason(ip(good)).is_none(), "{good} must be allowed");
        }
    }

    #[test]
    fn cidr_parse_and_contains() {
        let c: Cidr = "127.0.0.0/8".parse().unwrap();
        assert!(c.contains(ip("127.1.2.3")));
        assert!(c.contains(ip("::ffff:127.0.0.1")));
        assert!(!c.contains(ip("128.0.0.1")));
        let v6: Cidr = "fd00::/8".parse().unwrap();
        assert!(v6.contains(ip("fd12::1")));
        assert!("10.0.0.0/33".parse::<Cidr>().is_err());
        assert_eq!(serde_json::to_string(&c).unwrap(), "\"127.0.0.0/8\"");
        let back: Cidr = serde_json::from_str("\"10.0.0.0/8\"").unwrap();
        assert!(back.contains(ip("10.9.9.9")));
    }

    #[test]
    fn policy_domains_allowlist_and_exemptions() {
        let p = EgressPolicy::with_defaults();
        assert!(p.check("broker.example.com", 443, &[ip("1.2.3.4")]).is_err());
        assert!(p.check("x.paper-api.broker.example.com.", 443, &[ip("1.2.3.4")]).is_err());
        assert!(p.check("metadata.internal", 80, &[ip("1.2.3.4")]).is_err());
        assert!(p.check("example.com", 443, &[ip("93.184.216.34")]).is_ok());
        assert!(p.check("example.com", 443, &[ip("93.184.216.34"), ip("10.0.0.1")]).is_err());
        assert!(p.check("example.com", 443, &[]).is_err());
        assert!(p.check("example.com", 0, &[ip("93.184.216.34")]).is_err());
        assert!(p.check("notbroker.example.com", 443, &[ip("1.2.3.4")]).is_ok());
        let err = p.check("169.254.169.254", 80, &[]).unwrap_err();
        assert_eq!(err.code(), "EGRESS_BLOCKED");
        let allow = EgressPolicy { allowed_hosts: Some(vec!["example.com".into()]), ..EgressPolicy::with_defaults() };
        assert!(allow.check("api.example.com", 443, &[ip("1.2.3.4")]).is_ok());
        assert!(allow.check("other.org", 443, &[ip("1.2.3.4")]).is_err());
        let exempt = EgressPolicy { allow_private: vec!["127.0.0.0/8".parse().unwrap()], ..EgressPolicy::default() };
        assert!(exempt.check("127.0.0.1", 8080, &[]).is_ok());
        assert!(exempt.check("10.0.0.1", 8080, &[]).is_err());
    }

    #[test]
    fn url_and_authority_parsing() {
        assert_eq!(
            split_http_url("http://Example.com:8080/a?b=1").unwrap(),
            ("Example.com".into(), 8080, "/a?b=1".into())
        );
        assert_eq!(split_http_url("http://h").unwrap(), ("h".into(), 80, "/".into()));
        assert_eq!(split_http_url("http://h?q").unwrap(), ("h".into(), 80, "/?q".into()));
        assert_eq!(split_authority("[::1]:443", None).unwrap(), ("::1".into(), 443));
        assert!(split_http_url("https://h/").is_err());
        assert!(split_http_url("http://user:pw@h/").is_err());
        assert!(split_authority("h", None).is_err());
    }

    #[test]
    fn byte_masker_handles_split_needles() {
        let mut m = ByteMasker { needles: Arc::new(vec![b"REALSECRET".to_vec()]), pending: Vec::new() };
        let mut out = m.push(b"xxREAL");
        out.extend(m.push(b"SECRETyy RE"));
        out.extend(m.push(b"ALSECRET"));
        out.extend(m.finish());
        assert_eq!(out, b"xx**********yy **********".to_vec());
        let mut plain = ByteMasker { needles: Arc::new(vec![b"REALSECRET".to_vec()]), pending: Vec::new() };
        assert_eq!(plain.push(b"data: hello\n\n"), b"data: hello\n\n".to_vec());
    }

    #[test]
    fn config_validation_and_debug_redaction() {
        let cfg = SentinelConfig::default().with_surrogate("swarm_sur_x1", "real-credential-1", ["api.example.com"]);
        assert!(cfg.validate().is_ok());
        assert!(!format!("{cfg:?}").contains("real-credential-1"));
        assert!(!serde_json::to_string(&cfg).unwrap().contains("real-credential-1"));
        let short = SentinelConfig::default().with_surrogate("s", "r", ["x"]);
        assert!(short.validate().is_err());
        let crlf = SentinelConfig::default().with_surrogate("swarm_sur_x1", "abc\r\ndef", ["x"]);
        assert!(crlf.validate().is_err());
    }

    #[test]
    fn domain_matches_zero_alloc_handles_case_wildcards_brackets_dots_and_boundaries() {
        assert!(domain_matches("example.com", "example.com"));
        assert!(domain_matches("API.EXAMPLE.COM.", "  *.Example.Com.  "));
        assert!(domain_matches("sub.api.example.com", "*.example.com"));
        assert!(domain_matches("example.com", "*.example.com"));
        assert!(domain_matches("acme-api-gateway", "*-api-gateway"));
        assert!(domain_matches("ACME-API-GATEWAY.svc.cluster.local.", "*-api-gateway"));
        assert!(!domain_matches("api-gateway-other", "*-api-gateway"));
        assert!(domain_matches("[::1]", " [::1] "));
        assert!(domain_matches("café.example.com", "EXAMPLE.COM"));
        assert!(!domain_matches("notexample.com", "example.com"));
        assert!(!domain_matches("notexample.com", "*.example.com"));
        assert!(!domain_matches("example.com", "*."));
        assert!(!domain_matches("example.com", "   "));
        assert!(!domain_matches("", "example.com"));
        assert!(!domain_matches("com", "example.com"));
    }
}
