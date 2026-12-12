/* SPDX-License-Identifier: Apache-2.0
 *
 * egress_guard.so - LD_PRELOAD network egress guard for sandboxed agents.
 *
 * Hooks connect(2), sendto(2), sendmsg(2), getaddrinfo(3), gethostbyname(3)
 * and gethostbyname2(3).
 *
 * Environment:
 *   SWARM_EGRESS_REQUIRE_PROXY=1   only AF_UNIX/AF_NETLINK sockets and the
 *                                  proxy address may be reached; everything
 *                                  else (including DNS on port 53) fails with
 *                                  EACCES.
 *   SWARM_EGRESS_PROXY=host:port   comma-separated proxy addresses ("http://"
 *                                  or "https://" prefix and a trailing path are
 *                                  accepted; "[v6]:port" for IPv6).
 *   SWARM_EGRESS_BLOCKED_DOMAINS   comma-separated domains; lookups of the
 *                                  domain or any subdomain fail (EAI_FAIL /
 *                                  HOST_NOT_FOUND).
 *   SWARM_EGRESS_ALLOW_PRIVATE_DNS=1
 *                                  outside proxy-required mode, permit port 53
 *                                  to private resolvers (e.g. cluster DNS).
 *
 * Always blocked unless the address is the proxy: 0.0.0.0/8, 10.0.0.0/8,
 * 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, fc00::/7,
 * fe80::/10 and IPv4-mapped / NAT64 / 6to4 forms of those IPv4 ranges.
 *
 * This is defence in depth for dynamically linked programs only; statically
 * linked binaries or raw syscalls bypass it, so pair it with network
 * namespaces / NetworkPolicy.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>

#define EG_MAX_PROXY_ADDRS 16
#define EG_MAX_DOMAINS 64
#define EG_MAX_DOMAIN_LEN 256

typedef int (*connect_fn)(int, const struct sockaddr *, socklen_t);
typedef ssize_t (*sendto_fn)(int, const void *, size_t, int, const struct sockaddr *, socklen_t);
typedef ssize_t (*sendmsg_fn)(int, const struct msghdr *, int);
typedef int (*getaddrinfo_fn)(const char *, const char *, const struct addrinfo *, struct addrinfo **);
typedef void (*freeaddrinfo_fn)(struct addrinfo *);
typedef struct hostent *(*gethostbyname_fn)(const char *);
typedef struct hostent *(*gethostbyname2_fn)(const char *, int);

static connect_fn real_connect;
static sendto_fn real_sendto;
static sendmsg_fn real_sendmsg;
static getaddrinfo_fn real_getaddrinfo;
static freeaddrinfo_fn real_freeaddrinfo;
static gethostbyname_fn real_gethostbyname;
static gethostbyname2_fn real_gethostbyname2;

static int eg_require_proxy;
static int eg_allow_private_dns;
static struct sockaddr_storage eg_proxy[EG_MAX_PROXY_ADDRS];
static size_t eg_proxy_count;
static char eg_domains[EG_MAX_DOMAINS][EG_MAX_DOMAIN_LEN];
static size_t eg_domain_count;

static void *eg_sym(const char *name)
{
    return dlsym(RTLD_NEXT, name);
}

static void eg_resolve_symbols(void)
{
    if (!real_connect)
        *(void **)&real_connect = eg_sym("connect");
    if (!real_sendto)
        *(void **)&real_sendto = eg_sym("sendto");
    if (!real_sendmsg)
        *(void **)&real_sendmsg = eg_sym("sendmsg");
    if (!real_getaddrinfo)
        *(void **)&real_getaddrinfo = eg_sym("getaddrinfo");
    if (!real_freeaddrinfo)
        *(void **)&real_freeaddrinfo = eg_sym("freeaddrinfo");
    if (!real_gethostbyname)
        *(void **)&real_gethostbyname = eg_sym("gethostbyname");
    if (!real_gethostbyname2)
        *(void **)&real_gethostbyname2 = eg_sym("gethostbyname2");
}

static int eg_flag(const char *name)
{
    const char *v = getenv(name);
    return v && (strcmp(v, "1") == 0 || strcasecmp(v, "true") == 0 || strcasecmp(v, "yes") == 0);
}

static void eg_copy_lower(char *dst, size_t cap, const char *src, size_t len)
{
    size_t n = len < cap - 1 ? len : cap - 1;
    for (size_t i = 0; i < n; i++)
        dst[i] = (char)tolower((unsigned char)src[i]);
    while (n > 0 && dst[n - 1] == '.')
        n--;
    dst[n] = '\0';
}

static void eg_parse_domains(void)
{
    const char *list = getenv("SWARM_EGRESS_BLOCKED_DOMAINS");
    if (!list)
        return;
    const char *p = list;
    while (*p && eg_domain_count < EG_MAX_DOMAINS) {
        while (*p == ',' || *p == ' ' || *p == '\t')
            p++;
        const char *start = p;
        while (*p && *p != ',')
            p++;
        const char *end = p;
        while (end > start && (end[-1] == ' ' || end[-1] == '\t'))
            end--;
        if (end > start && (size_t)(end - start) < EG_MAX_DOMAIN_LEN) {
            if (end - start > 2 && start[0] == '*' && start[1] == '.')
                start += 2;
            eg_copy_lower(eg_domains[eg_domain_count], EG_MAX_DOMAIN_LEN, start, (size_t)(end - start));
            if (eg_domains[eg_domain_count][0] != '\0')
                eg_domain_count++;
        }
    }
}

static void eg_parse_one_proxy(const char *start, size_t len)
{
    char buf[512];
    char *host;
    char *port;
    const char *raw;

    if (len == 0 || len >= sizeof(buf) || !real_getaddrinfo)
        return;
    memcpy(buf, start, len);
    buf[len] = '\0';
    raw = buf;
    if (strncasecmp(raw, "http://", 7) == 0)
        raw += 7;
    else if (strncasecmp(raw, "https://", 8) == 0)
        raw += 8;
    memmove(buf, raw, strlen(raw) + 1);
    buf[strcspn(buf, "/?#")] = '\0';
    {
        char *at = strrchr(buf, '@');
        host = at ? at + 1 : buf;
    }
    if (*host == '[') {
        char *close = strchr(host, ']');
        if (!close || close[1] != ':')
            return;
        *close = '\0';
        port = close + 2;
        host++;
    } else {
        port = strrchr(host, ':');
        if (!port)
            return;
        *port++ = '\0';
    }
    if (!*host || !*port)
        return;

    struct addrinfo hints;
    struct addrinfo *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICSERV;
    if (real_getaddrinfo(host, port, &hints, &res) != 0)
        return;
    for (struct addrinfo *ai = res; ai && eg_proxy_count < EG_MAX_PROXY_ADDRS; ai = ai->ai_next) {
        if (ai->ai_addrlen <= sizeof(struct sockaddr_storage)) {
            memcpy(&eg_proxy[eg_proxy_count], ai->ai_addr, ai->ai_addrlen);
            eg_proxy_count++;
        }
    }
    if (res && real_freeaddrinfo)
        real_freeaddrinfo(res);
}

static void eg_parse_proxy(void)
{
    const char *list = getenv("SWARM_EGRESS_PROXY");
    if (!list || !*list)
        return;
    const char *p = list;
    while (*p && eg_proxy_count < EG_MAX_PROXY_ADDRS) {
        while (*p == ',' || *p == ' ' || *p == '\t')
            p++;
        const char *start = p;
        while (*p && *p != ',')
            p++;
        const char *end = p;
        while (end > start && (end[-1] == ' ' || end[-1] == '\t'))
            end--;
        if (end > start)
            eg_parse_one_proxy(start, (size_t)(end - start));
    }
}

__attribute__((constructor)) static void eg_init(void)
{
    eg_resolve_symbols();
    eg_require_proxy = eg_flag("SWARM_EGRESS_REQUIRE_PROXY");
    eg_allow_private_dns = eg_flag("SWARM_EGRESS_ALLOW_PRIVATE_DNS");
    eg_parse_domains();
    eg_parse_proxy();
}

/* Canonical endpoint: IPv4 in host order, or a raw IPv6 address. */
struct eg_endpoint {
    int is_v4;
    uint32_t v4;
    unsigned char v6[16];
    uint16_t port;
};

static int eg_endpoint_from(const struct sockaddr *sa, socklen_t len, struct eg_endpoint *ep)
{
    static const unsigned char mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};

    memset(ep, 0, sizeof(*ep));
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;
        if (len < (socklen_t)sizeof(*sin))
            return -1;
        ep->is_v4 = 1;
        ep->v4 = ntohl(sin->sin_addr.s_addr);
        ep->port = ntohs(sin->sin_port);
        return 0;
    }
    if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)sa;
        if (len < (socklen_t)sizeof(*sin6))
            return -1;
        ep->port = ntohs(sin6->sin6_port);
        if (memcmp(sin6->sin6_addr.s6_addr, mapped, sizeof(mapped)) == 0) {
            uint32_t net;
            memcpy(&net, &sin6->sin6_addr.s6_addr[12], 4);
            ep->is_v4 = 1;
            ep->v4 = ntohl(net);
        } else {
            memcpy(ep->v6, sin6->sin6_addr.s6_addr, 16);
        }
        return 0;
    }
    return -1;
}

static int eg_v4_private(uint32_t a)
{
    return (a & 0xFF000000U) == 0x00000000U    /* 0.0.0.0/8 */
        || (a & 0xFF000000U) == 0x0A000000U    /* 10.0.0.0/8 */
        || (a & 0xFFC00000U) == 0x64400000U    /* 100.64.0.0/10 */
        || (a & 0xFFFF0000U) == 0xA9FE0000U    /* 169.254.0.0/16 */
        || (a & 0xFFF00000U) == 0xAC100000U    /* 172.16.0.0/12 */
        || (a & 0xFFFF0000U) == 0xC0A80000U;   /* 192.168.0.0/16 */
}

static uint32_t eg_load_v4(const unsigned char *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static int eg_v6_private(const unsigned char *a)
{
    static const unsigned char nat64[12] = {0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0};

    if ((a[0] & 0xFE) == 0xFC)                     /* fc00::/7 */
        return 1;
    if (a[0] == 0xFE && (a[1] & 0xC0) == 0x80)     /* fe80::/10 */
        return 1;
    if (memcmp(a, nat64, sizeof(nat64)) == 0)      /* 64:ff9b::/96 */
        return eg_v4_private(eg_load_v4(a + 12));
    if (a[0] == 0x20 && a[1] == 0x02)              /* 2002::/16 */
        return eg_v4_private(eg_load_v4(a + 2));
    return 0;
}

static int eg_is_proxy(const struct eg_endpoint *ep)
{
    for (size_t i = 0; i < eg_proxy_count; i++) {
        struct eg_endpoint px;
        if (eg_endpoint_from((const struct sockaddr *)&eg_proxy[i], sizeof(eg_proxy[i]), &px) != 0)
            continue;
        if (px.port != ep->port || px.is_v4 != ep->is_v4)
            continue;
        if (ep->is_v4 ? px.v4 == ep->v4 : memcmp(px.v6, ep->v6, 16) == 0)
            return 1;
    }
    return 0;
}

/* Returns 1 when the destination may be reached. */
static int eg_allowed(const struct sockaddr *sa, socklen_t len)
{
    struct eg_endpoint ep;

    if (!sa)
        return 1;
    if (len < (socklen_t)sizeof(sa_family_t))
        return 0;
    switch (sa->sa_family) {
    case AF_UNIX:
    case AF_UNSPEC:
    case AF_NETLINK:
        return 1;
    case AF_INET:
    case AF_INET6:
        break;
    default:
        return !eg_require_proxy;
    }
    if (eg_endpoint_from(sa, len, &ep) != 0)
        return 0;
    if (eg_is_proxy(&ep))
        return 1;
    if (eg_require_proxy)
        return 0;
    if (ep.is_v4 ? eg_v4_private(ep.v4) : eg_v6_private(ep.v6)) {
        int link_local = ep.is_v4 && (ep.v4 & 0xFFFF0000U) == 0xA9FE0000U;
        return eg_allow_private_dns && ep.port == 53 && !link_local;
    }
    return 1;
}

static int eg_domain_blocked(const char *name)
{
    char host[EG_MAX_DOMAIN_LEN];
    size_t hl;

    if (!name || eg_domain_count == 0)
        return 0;
    eg_copy_lower(host, sizeof(host), name, strlen(name));
    hl = strlen(host);
    for (size_t i = 0; i < eg_domain_count; i++) {
        size_t dl = strlen(eg_domains[i]);
        if (hl == dl && memcmp(host, eg_domains[i], dl) == 0)
            return 1;
        if (hl > dl && host[hl - dl - 1] == '.' && memcmp(host + hl - dl, eg_domains[i], dl) == 0)
            return 1;
    }
    return 0;
}

int connect(int fd, const struct sockaddr *addr, socklen_t len)
{
    if (!real_connect)
        eg_resolve_symbols();
    if (!eg_allowed(addr, len)) {
        errno = EACCES;
        return -1;
    }
    if (!real_connect) {
        errno = ENOSYS;
        return -1;
    }
    return real_connect(fd, addr, len);
}

ssize_t sendto(int fd, const void *buf, size_t n, int flags, const struct sockaddr *addr, socklen_t len)
{
    if (!real_sendto)
        eg_resolve_symbols();
    if (addr && !eg_allowed(addr, len)) {
        errno = EACCES;
        return -1;
    }
    if (!real_sendto) {
        errno = ENOSYS;
        return -1;
    }
    return real_sendto(fd, buf, n, flags, addr, len);
}

ssize_t sendmsg(int fd, const struct msghdr *msg, int flags)
{
    if (!real_sendmsg)
        eg_resolve_symbols();
    if (msg && msg->msg_name && !eg_allowed((const struct sockaddr *)msg->msg_name, msg->msg_namelen)) {
        errno = EACCES;
        return -1;
    }
    if (!real_sendmsg) {
        errno = ENOSYS;
        return -1;
    }
    return real_sendmsg(fd, msg, flags);
}

int getaddrinfo(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res)
{
    if (!real_getaddrinfo)
        eg_resolve_symbols();
    if (eg_domain_blocked(node))
        return EAI_FAIL;
    if (!real_getaddrinfo)
        return EAI_SYSTEM;
    return real_getaddrinfo(node, service, hints, res);
}

struct hostent *gethostbyname(const char *name)
{
    if (!real_gethostbyname)
        eg_resolve_symbols();
    if (eg_domain_blocked(name) || !real_gethostbyname) {
        h_errno = HOST_NOT_FOUND;
        return NULL;
    }
    return real_gethostbyname(name);
}

struct hostent *gethostbyname2(const char *name, int af)
{
    if (!real_gethostbyname2)
        eg_resolve_symbols();
    if (eg_domain_blocked(name) || !real_gethostbyname2) {
        h_errno = HOST_NOT_FOUND;
        return NULL;
    }
    return real_gethostbyname2(name, af);
}
