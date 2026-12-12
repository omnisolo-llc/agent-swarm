# egress_guard

`egress_guard.so` is an `LD_PRELOAD` shim that adds a last line of defence
against network egress from sandboxed agent processes. It hooks `connect`,
`sendto`, `sendmsg`, `getaddrinfo`, `gethostbyname` and `gethostbyname2`.

## Build

```bash
make -C csrc/egress_guard
# equivalent to:
gcc -shared -fPIC -O2 -Wall -Wextra -Werror -o egress_guard.so egress_guard.c -ldl
```

## Use

```bash
LD_PRELOAD=/opt/agent-swarm/egress_guard.so \
SWARM_EGRESS_REQUIRE_PROXY=1 \
SWARM_EGRESS_PROXY=http://10.0.0.5:3128 \
SWARM_EGRESS_BLOCKED_DOMAINS=broker.example.com,metadata.internal \
  agent-cli ...
```

| Variable | Effect |
| --- | --- |
| `SWARM_EGRESS_REQUIRE_PROXY=1` | Only `AF_UNIX`/`AF_NETLINK` sockets and the proxy address are reachable; everything else (including DNS on port 53) fails with `EACCES`. |
| `SWARM_EGRESS_PROXY` | Comma-separated proxy endpoints as `host:port`, `http://host:port[/]`, `https://host:port[/]`, or `[v6]:port`. Host names are resolved once at load time. |
| `SWARM_EGRESS_BLOCKED_DOMAINS` | Comma-separated domains; the domain and all subdomains fail to resolve (`EAI_FAIL` / `HOST_NOT_FOUND`). |
| `SWARM_EGRESS_ALLOW_PRIVATE_DNS=1` | Outside proxy-required mode, allow port 53 to private resolvers (e.g. cluster DNS). Link-local is never allowed. |

Always blocked (unless the address is the configured proxy):
`0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `169.254.0.0/16` (instance
metadata), `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`, `fe80::/10`, and
IPv4-mapped / NAT64 / 6to4 encodings of those IPv4 ranges.

## Limits

The shim only affects dynamically linked programs that call through libc.
Statically linked binaries, raw `syscall(2)` users and `io_uring` bypass it.
Always pair it with kernel-enforced isolation: `--network none` or a proxy-only
network for containers, a `NetworkPolicy` for Kubernetes pods, and the Sentinel
proxy's own address policy.

## Test

`cargo test -p agent-swarm-sandbox --test egress_guard` builds the shim and a
small probe program with `gcc` (skipped when `gcc` is unavailable) and asserts
that private / metadata destinations fail with `EACCES` and blocked domains do
not resolve.
