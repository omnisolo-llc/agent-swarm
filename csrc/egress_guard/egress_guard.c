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
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>

#define EG_MAX_PROXY_SPECS 8
#define EG_MAX_PROXY_ADDRS 16
#define EG_MAX_DOMAINS 64
#define EG_MAX_DOMAIN_LEN 256
#define EG_PROXY_DNS_TTL_SECS 30

struct sigevent;

typedef int (*connect_fn)(int, const struct sockaddr *, socklen_t);
typedef ssize_t (*sendto_fn)(int, const void *, size_t, int, const struct sockaddr *, socklen_t);
typedef ssize_t (*sendmsg_fn)(int, const struct msghdr *, int);
typedef int (*sendmmsg_fn)(int, struct mmsghdr *, unsigned int, int);
typedef int (*getaddrinfo_fn)(const char *, const char *, const struct addrinfo *, struct addrinfo **);
typedef int (*getaddrinfo_a_fn)(int, struct gaicb *[], int, struct sigevent *);
typedef void (*freeaddrinfo_fn)(struct addrinfo *);
typedef struct hostent *(*gethostbyname_fn)(const char *);
typedef struct hostent *(*gethostbyname2_fn)(const char *, int);
typedef int (*gethostbyname_r_fn)(
    const char *, struct hostent *, char *, size_t, struct hostent **, int *);
typedef int (*gethostbyname2_r_fn)(
    const char *, int, struct hostent *, char *, size_t, struct hostent **, int *);
typedef int (*res_query_fn)(const char *, int, int, unsigned char *, int);
typedef int (*res_send_fn)(const unsigned char *, int, unsigned char *, int);

static connect_fn real_connect;
static sendto_fn real_sendto;
static sendmsg_fn real_sendmsg;
static sendmmsg_fn real_sendmmsg;
static getaddrinfo_fn real_getaddrinfo;
static getaddrinfo_a_fn real_getaddrinfo_a;
static freeaddrinfo_fn real_freeaddrinfo;
static gethostbyname_fn real_gethostbyname;
static gethostbyname2_fn real_gethostbyname2;
static gethostbyname_r_fn real_gethostbyname_r;
static gethostbyname2_r_fn real_gethostbyname2_r;
static res_query_fn real_res_query;
static res_query_fn real_res_search;
static res_send_fn real_res_send;

static pthread_once_t eg_once = PTHREAD_ONCE_INIT;
static pthread_mutex_t eg_proxy_mu = PTHREAD_MUTEX_INITIALIZER;
static _Thread_local int eg_resolving_proxy;

static int eg_require_proxy = 1; /* Fail closed until eg_init_once completes. */
static int eg_allow_private_dns;
static int eg_block_all_domains;

struct eg_proxy_spec {
    char host[EG_MAX_DOMAIN_LEN];
    char port[16];
    int is_literal;
};

static struct eg_proxy_spec eg_proxy_specs[EG_MAX_PROXY_SPECS];
static size_t eg_proxy_spec_count;
static int eg_has_hostname_proxy;
static time_t eg_proxy_resolved_at;
static struct sockaddr_storage eg_proxy[EG_MAX_PROXY_ADDRS];
static size_t eg_proxy_count;

static char eg_domains[EG_MAX_DOMAINS][EG_MAX_DOMAIN_LEN];
static size_t eg_domain_count;

#define EG_LOAD_SYM(dst, name)              \
    do {                                    \
        void *sym_ = dlsym(RTLD_NEXT, name);\
        memcpy(&(dst), &sym_, sizeof(dst)); \
    } while (0)

static void eg_resolve_symbols(void)
{
    EG_LOAD_SYM(real_connect, "connect");
    EG_LOAD_SYM(real_sendto, "sendto");
    EG_LOAD_SYM(real_sendmsg, "sendmsg");
    EG_LOAD_SYM(real_sendmmsg, "sendmmsg");
    EG_LOAD_SYM(real_getaddrinfo, "getaddrinfo");
    EG_LOAD_SYM(real_getaddrinfo_a, "getaddrinfo_a");
    EG_LOAD_SYM(real_freeaddrinfo, "freeaddrinfo");
    EG_LOAD_SYM(real_gethostbyname, "gethostbyname");
    EG_LOAD_SYM(real_gethostbyname2, "gethostbyname2");
    EG_LOAD_SYM(real_gethostbyname_r, "gethostbyname_r");
    EG_LOAD_SYM(real_gethostbyname2_r, "gethostbyname2_r");
    EG_LOAD_SYM(real_res_query, "__res_query");
    if (!real_res_query)
        EG_LOAD_SYM(real_res_query, "res_query");
    EG_LOAD_SYM(real_res_search, "__res_search");
    if (!real_res_search)
        EG_LOAD_SYM(real_res_search, "res_search");
    EG_LOAD_SYM(real_res_send, "__res_send");
    if (!real_res_send)
        EG_LOAD_SYM(real_res_send, "res_send");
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
    while (*p) {
        while (*p == ',' || *p == ' ' || *p == '\t')
            p++;
        if (!*p)
            break;
        const char *start = p;
        while (*p && *p != ',')
            p++;
        const char *end = p;
        while (end > start && (end[-1] == ' ' || end[-1] == '\t'))
            end--;
        if (end <= start)
            continue;
        size_t len = (size_t)(end - start);
        if (len >= EG_MAX_DOMAIN_LEN || eg_domain_count >= EG_MAX_DOMAINS) {
            /* Fail closed rather than silently dropping a blocked-domain entry. */
            eg_block_all_domains = 1;
            return;
        }
        if (len > 2 && start[0] == '*' && start[1] == '.') {
            start += 2;
            len -= 2;
        }
        eg_copy_lower(eg_domains[eg_domain_count], EG_MAX_DOMAIN_LEN, start, len);
        if (eg_domains[eg_domain_count][0] != '\0')
            eg_domain_count++;
    }
}

static void eg_add_proxy_literal(const char *host, const char *port)
{
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    if (!real_getaddrinfo)
        return;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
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

static void eg_parse_one_proxy(const char *start, size_t len)
{
    char buf[512];
    char *host;
    char *port;
    const char *raw;
    struct in_addr v4;
    struct in6_addr v6;

    if (len == 0 || len >= sizeof(buf) || eg_proxy_spec_count >= EG_MAX_PROXY_SPECS)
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
    if (!*host || !*port || strlen(host) >= EG_MAX_DOMAIN_LEN || strlen(port) >= 16)
        return;

    struct eg_proxy_spec *sp = &eg_proxy_specs[eg_proxy_spec_count];
    memcpy(sp->host, host, strlen(host) + 1);
    memcpy(sp->port, port, strlen(port) + 1);
    sp->is_literal = (inet_pton(AF_INET, host, &v4) == 1 || inet_pton(AF_INET6, host, &v6) == 1);
    eg_proxy_spec_count++;
    if (sp->is_literal) {
        eg_add_proxy_literal(sp->host, sp->port);
    } else {
        eg_has_hostname_proxy = 1;
    }
}

static void eg_parse_proxy(void)
{
    const char *list = getenv("SWARM_EGRESS_PROXY");
    if (!list || !*list)
        return;
    const char *p = list;
    while (*p && eg_proxy_spec_count < EG_MAX_PROXY_SPECS) {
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

static void eg_refresh_hostname_proxies_locked(void)
{
    struct timespec ts;
    time_t now;
    if (!eg_has_hostname_proxy || !real_getaddrinfo || eg_resolving_proxy)
        return;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return;
    now = ts.tv_sec;
    if (eg_proxy_resolved_at != 0 && now - eg_proxy_resolved_at < EG_PROXY_DNS_TTL_SECS)
        return;
    eg_resolving_proxy = 1;
    eg_proxy_count = 0;
    for (size_t i = 0; i < eg_proxy_spec_count && eg_proxy_count < EG_MAX_PROXY_ADDRS; i++) {
        struct addrinfo hints;
        struct addrinfo *res = NULL;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_flags = eg_proxy_specs[i].is_literal ? (AI_NUMERICHOST | AI_NUMERICSERV) : AI_NUMERICSERV;
        if (real_getaddrinfo(eg_proxy_specs[i].host, eg_proxy_specs[i].port, &hints, &res) == 0) {
            for (struct addrinfo *ai = res; ai && eg_proxy_count < EG_MAX_PROXY_ADDRS; ai = ai->ai_next) {
                if (ai->ai_addrlen <= sizeof(struct sockaddr_storage)) {
                    memcpy(&eg_proxy[eg_proxy_count], ai->ai_addr, ai->ai_addrlen);
                    eg_proxy_count++;
                }
            }
            if (res && real_freeaddrinfo)
                real_freeaddrinfo(res);
        }
    }
    eg_proxy_resolved_at = now;
    eg_resolving_proxy = 0;
}

static void eg_init_once(void)
{
    eg_resolve_symbols();
    eg_allow_private_dns = eg_flag("SWARM_EGRESS_ALLOW_PRIVATE_DNS");
    eg_parse_domains();
    eg_parse_proxy();
    eg_require_proxy = eg_flag("SWARM_EGRESS_REQUIRE_PROXY");
}

static void eg_ensure_init(void)
{
    pthread_once(&eg_once, eg_init_once);
}

__attribute__((constructor)) static void eg_init(void)
{
    eg_ensure_init();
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
        || (a & 0xFF000000U) == 0x7F000000U    /* 127.0.0.0/8 */
        || (a & 0xFFFF0000U) == 0xA9FE0000U    /* 169.254.0.0/16 */
        || (a & 0xFFF00000U) == 0xAC100000U    /* 172.16.0.0/12 */
        || (a & 0xFFFFFF00U) == 0xC0000000U    /* 192.0.0.0/24 */
        || (a & 0xFFFF0000U) == 0xC0A80000U    /* 192.168.0.0/16 */
        || (a & 0xFFFE0000U) == 0xC6120000U    /* 198.18.0.0/15 */
        || a >= 0xE0000000U;                   /* 224.0.0.0/4+ */
}

static int eg_v4_rfc1918(uint32_t a)
{
    return (a & 0xFF000000U) == 0x0A000000U
        || (a & 0xFFF00000U) == 0xAC100000U
        || (a & 0xFFFF0000U) == 0xC0A80000U;
}

static uint32_t eg_load_v4(const unsigned char *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static int eg_v6_is_zero(const unsigned char *a, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (a[i] != 0)
            return 0;
    }
    return 1;
}

static int eg_v6_private(const unsigned char *a)
{
    static const unsigned char nat64[12] = {0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0};

    if (eg_v6_is_zero(a, 12))                      /* ::/96 incl. :: and ::1 */
        return 1;
    if ((a[0] & 0xFE) == 0xFC)                     /* fc00::/7 */
        return 1;
    if (a[0] == 0xFE && (a[1] & 0xC0) == 0x80)     /* fe80::/10 */
        return 1;
    if (a[0] == 0xFE && (a[1] & 0xC0) == 0xC0)     /* fec0::/10 */
        return 1;
    if (a[0] == 0xFF)                              /* ff00::/8 */
        return 1;
    if (a[0] == 0x00 && a[1] == 0x64 && a[2] == 0xFF && a[3] == 0x9B && a[4] == 0x00 && a[5] == 0x01)
        return 1;                                  /* 64:ff9b:1::/48 */
    if (a[0] == 0x20 && a[1] == 0x01 && a[2] == 0x00 && a[3] == 0x00)
        return 1;                                  /* 2001::/32 Teredo */
    if (a[0] == 0x20 && a[1] == 0x01 && a[2] == 0x0D && a[3] == 0xB8)
        return 1;                                  /* 2001:db8::/32 */
    if (a[0] == 0x01 && a[1] == 0x00 && eg_v6_is_zero(a + 2, 6))
        return 1;                                  /* 100::/64 */
    if (memcmp(a, nat64, sizeof(nat64)) == 0)      /* 64:ff9b::/96 */
        return eg_v4_private(eg_load_v4(a + 12));
    if (a[0] == 0x20 && a[1] == 0x02)              /* 2002::/16 */
        return eg_v4_private(eg_load_v4(a + 2));
    return 0;
}

static int eg_v6_is_ec2_imds(const unsigned char *a)
{
    static const unsigned char imds[16] = {
        0xfd, 0x00, 0x0e, 0xc2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x54
    };
    return memcmp(a, imds, sizeof(imds)) == 0;
}

static int eg_is_stream_socket(int fd)
{
    int stype = 0;
    socklen_t slen = (socklen_t)sizeof(stype);
    if (fd < 0)
        return 0;
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &stype, &slen) != 0)
        return 0;
    return stype == SOCK_STREAM;
}

static int eg_is_proxy(int fd, const struct eg_endpoint *ep)
{
    int found = 0;
    if (!eg_is_stream_socket(fd))
        return 0;
    if (eg_has_hostname_proxy) {
        pthread_mutex_lock(&eg_proxy_mu);
        eg_refresh_hostname_proxies_locked();
        for (size_t i = 0; i < eg_proxy_count; i++) {
            struct eg_endpoint px;
            if (eg_endpoint_from((const struct sockaddr *)&eg_proxy[i], sizeof(eg_proxy[i]), &px) != 0)
                continue;
            if (px.port != ep->port || px.is_v4 != ep->is_v4)
                continue;
            if (ep->is_v4 ? px.v4 == ep->v4 : memcmp(px.v6, ep->v6, 16) == 0) {
                found = 1;
                break;
            }
        }
        pthread_mutex_unlock(&eg_proxy_mu);
        return found;
    }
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
static int eg_allowed(int fd, const struct sockaddr *sa, socklen_t len)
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
    if (eg_is_proxy(fd, &ep))
        return 1;
    if (eg_require_proxy)
        return 0;
    if (ep.is_v4 ? eg_v4_private(ep.v4) : eg_v6_private(ep.v6)) {
        if (!eg_allow_private_dns || ep.port != 53)
            return 0;
        if (ep.is_v4)
            return eg_v4_rfc1918(ep.v4);
        /* Deny IPv6 link-local (fe80::/10) and EC2 IPv6 IMDS (fd00:ec2::254). */
        if ((ep.v6[0] == 0xFE && (ep.v6[1] & 0xC0) == 0x80) || eg_v6_is_ec2_imds(ep.v6))
            return 0;
        return (ep.v6[0] & 0xFE) == 0xFC;
    }
    return 1;
}

static int eg_ends_with(const char *s, size_t sl, const char *suf, size_t sufl)
{
    return sl >= sufl && memcmp(s + sl - sufl, suf, sufl) == 0;
}

static int eg_domain_blocked(const char *name)
{
    char host[EG_MAX_DOMAIN_LEN];
    size_t raw_len;
    size_t hl;

    if (!name)
        return 0;
    if (eg_block_all_domains)
        return 1;
    if (eg_domain_count == 0)
        return 0;
    raw_len = strlen(name);
    if (raw_len >= EG_MAX_DOMAIN_LEN)
        return 1; /* Fail closed on overlong domain names instead of truncating. */
    eg_copy_lower(host, sizeof(host), name, raw_len);
    hl = strlen(host);
    for (size_t i = 0; i < eg_domain_count; i++) {
        const char *pat = eg_domains[i];
        size_t dl = strlen(pat);
        if (dl > 1 && pat[0] == '*') {
            const char *tail = pat + 1;
            size_t tl = dl - 1;
            if (eg_ends_with(host, hl, tail, tl))
                return 1;
            const char *lbl = host;
            for (const char *c = host; ; c++) {
                if (*c == '.' || *c == '\0') {
                    if (eg_ends_with(lbl, (size_t)(c - lbl), tail, tl))
                        return 1;
                    if (*c == '\0')
                        break;
                    lbl = c + 1;
                }
            }
            continue;
        }
        if (hl == dl && memcmp(host, pat, dl) == 0)
            return 1;
        if (hl > dl && host[hl - dl - 1] == '.' && memcmp(host + hl - dl, pat, dl) == 0)
            return 1;
    }
    return 0;
}

int connect(int fd, const struct sockaddr *addr, socklen_t len)
{
    eg_ensure_init();
    if (!eg_resolving_proxy && !eg_allowed(fd, addr, len)) {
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
    eg_ensure_init();
    if (!eg_resolving_proxy && addr && !eg_allowed(fd, addr, len)) {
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
    eg_ensure_init();
    if (!eg_resolving_proxy && msg && msg->msg_name
        && !eg_allowed(fd, (const struct sockaddr *)msg->msg_name, msg->msg_namelen)) {
        errno = EACCES;
        return -1;
    }
    if (!real_sendmsg) {
        errno = ENOSYS;
        return -1;
    }
    return real_sendmsg(fd, msg, flags);
}

int sendmmsg(int fd, struct mmsghdr *msgvec, unsigned int vlen, int flags)
{
    eg_ensure_init();
    if (!eg_resolving_proxy && msgvec) {
        for (unsigned int i = 0; i < vlen; i++) {
            const struct msghdr *m = &msgvec[i].msg_hdr;
            if (m->msg_name && !eg_allowed(fd, (const struct sockaddr *)m->msg_name, m->msg_namelen)) {
                errno = EACCES;
                return -1;
            }
        }
    }
    if (!real_sendmmsg) {
        errno = ENOSYS;
        return -1;
    }
    return real_sendmmsg(fd, msgvec, vlen, flags);
}

int getaddrinfo(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res)
{
    eg_ensure_init();
    if (eg_domain_blocked(node))
        return EAI_FAIL;
    if (!real_getaddrinfo)
        return EAI_SYSTEM;
    return real_getaddrinfo(node, service, hints, res);
}

int getaddrinfo_a(int mode, struct gaicb *list[restrict], int nitems, struct sigevent *restrict sevp)
{
    eg_ensure_init();
    if (list && nitems > 0) {
        for (int i = 0; i < nitems; i++) {
            if (list[i] && eg_domain_blocked(list[i]->ar_name))
                return EAI_FAIL;
        }
    }
    if (!real_getaddrinfo_a)
        return EAI_SYSTEM;
    return real_getaddrinfo_a(mode, list, nitems, sevp);
}

struct hostent *gethostbyname(const char *name)
{
    eg_ensure_init();
    if (eg_domain_blocked(name) || !real_gethostbyname) {
        h_errno = HOST_NOT_FOUND;
        return NULL;
    }
    return real_gethostbyname(name);
}

struct hostent *gethostbyname2(const char *name, int af)
{
    eg_ensure_init();
    if (eg_domain_blocked(name) || !real_gethostbyname2) {
        h_errno = HOST_NOT_FOUND;
        return NULL;
    }
    return real_gethostbyname2(name, af);
}

int gethostbyname_r(
    const char *name,
    struct hostent *ret,
    char *buf,
    size_t buflen,
    struct hostent **result,
    int *h_errnop)
{
    eg_ensure_init();
    if (eg_domain_blocked(name) || !real_gethostbyname_r) {
        if (result)
            *result = NULL;
        if (h_errnop)
            *h_errnop = HOST_NOT_FOUND;
        return real_gethostbyname_r ? 0 : ENOSYS;
    }
    return real_gethostbyname_r(name, ret, buf, buflen, result, h_errnop);
}

int gethostbyname2_r(
    const char *name,
    int af,
    struct hostent *ret,
    char *buf,
    size_t buflen,
    struct hostent **result,
    int *h_errnop)
{
    eg_ensure_init();
    if (eg_domain_blocked(name) || !real_gethostbyname2_r) {
        if (result)
            *result = NULL;
        if (h_errnop)
            *h_errnop = HOST_NOT_FOUND;
        return real_gethostbyname2_r ? 0 : ENOSYS;
    }
    return real_gethostbyname2_r(name, af, ret, buf, buflen, result, h_errnop);
}

int __res_query(const char *dname, int class, int type, unsigned char *answer, int anslen)
{
    eg_ensure_init();
    if (eg_require_proxy || eg_domain_blocked(dname) || !real_res_query) {
        errno = EACCES;
        return -1;
    }
    return real_res_query(dname, class, type, answer, anslen);
}

int res_query(const char *dname, int class, int type, unsigned char *answer, int anslen)
{
    return __res_query(dname, class, type, answer, anslen);
}

int __res_search(const char *dname, int class, int type, unsigned char *answer, int anslen)
{
    eg_ensure_init();
    if (eg_require_proxy || eg_domain_blocked(dname) || !real_res_search) {
        errno = EACCES;
        return -1;
    }
    return real_res_search(dname, class, type, answer, anslen);
}

int res_search(const char *dname, int class, int type, unsigned char *answer, int anslen)
{
    return __res_search(dname, class, type, answer, anslen);
}

int __res_send(const unsigned char *msg, int msglen, unsigned char *answer, int anslen)
{
    eg_ensure_init();
    if (eg_require_proxy || eg_block_all_domains || eg_domain_count > 0 || !real_res_send) {
        errno = EACCES;
        return -1;
    }
    return real_res_send(msg, msglen, answer, anslen);
}

int res_send(const unsigned char *msg, int msglen, unsigned char *answer, int anslen)
{
    return __res_send(msg, msglen, answer, anslen);
}
