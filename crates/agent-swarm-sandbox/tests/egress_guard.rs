//! Builds `csrc/egress_guard` and a probe program, then checks the shim's
//! decisions under `LD_PRELOAD`. Skipped when `gcc` is unavailable.

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;

const PROBE_C: &str = r#"
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int fill(const char *ip, int port, struct sockaddr_storage *ss, socklen_t *len) {
    memset(ss, 0, sizeof(*ss));
    if (strchr(ip, ':')) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)ss;
        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons((unsigned short)port);
        if (inet_pton(AF_INET6, ip, &s6->sin6_addr) != 1) return -1;
        *len = sizeof(*s6);
    } else {
        struct sockaddr_in *s4 = (struct sockaddr_in *)ss;
        s4->sin_family = AF_INET;
        s4->sin_port = htons((unsigned short)port);
        if (inet_pton(AF_INET, ip, &s4->sin_addr) != 1) return -1;
        *len = sizeof(*s4);
    }
    return 0;
}

static void report(int rc) {
    if (rc == 0 || errno == EINPROGRESS) puts("OK");
    else if (errno == EACCES) puts("EACCES");
    else printf("ERR%d\n", errno);
}

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    if (strcmp(argv[1], "connect") == 0 || strcmp(argv[1], "udp") == 0) {
        struct sockaddr_storage ss; socklen_t len;
        if (argc < 4 || fill(argv[2], atoi(argv[3]), &ss, &len) != 0) return 2;
        int udp = strcmp(argv[1], "udp") == 0;
        int fd = socket(ss.ss_family, (udp ? SOCK_DGRAM : SOCK_STREAM) | SOCK_NONBLOCK, 0);
        if (fd < 0) { printf("ERR%d\n", errno); return 0; }
        int rc = udp ? (int)sendto(fd, "x", 1, 0, (struct sockaddr *)&ss, len)
                     : connect(fd, (struct sockaddr *)&ss, len);
        if (udp && rc == 1) rc = 0;
        report(rc);
        close(fd);
        return 0;
    }
    if (strcmp(argv[1], "resolve") == 0) {
        struct addrinfo *res = NULL;
        int rc = getaddrinfo(argv[2], "80", NULL, &res);
        if (rc == 0) { puts("OK"); freeaddrinfo(res); }
        else if (rc == EAI_FAIL) puts("EAI_FAIL");
        else printf("EAI%d\n", rc);
        return 0;
    }
    if (strcmp(argv[1], "gethost") == 0) {
        puts(gethostbyname(argv[2]) ? "OK" : "NULL");
        return 0;
    }
    return 2;
}
"#;

fn have_gcc() -> bool {
    Command::new("gcc").arg("--version").output().map(|o| o.status.success()).unwrap_or(false)
}

fn build(dir: &Path) -> (PathBuf, PathBuf) {
    std::fs::create_dir_all(dir).unwrap();
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../csrc/egress_guard/egress_guard.c");
    let so = dir.join("egress_guard.so");
    let out = Command::new("gcc")
        .args([
            "-shared",
            "-fPIC",
            "-O2",
            "-fstack-protector-strong",
            "-U_FORTIFY_SOURCE",
            "-D_FORTIFY_SOURCE=2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wl,-z,relro,-z,now",
            "-o",
        ])
        .arg(&so)
        .arg(&src)
        .args(["-ldl", "-pthread"])
        .output()
        .unwrap();
    assert!(out.status.success(), "egress_guard build failed: {}", String::from_utf8_lossy(&out.stderr));
    assert!(out.stderr.is_empty(), "egress_guard must build without warnings");
    let probe_src = dir.join("probe.c");
    std::fs::write(&probe_src, PROBE_C).unwrap();
    let probe = dir.join("probe");
    let out = Command::new("gcc").args(["-O1", "-o"]).arg(&probe).arg(&probe_src).output().unwrap();
    assert!(out.status.success(), "probe build failed: {}", String::from_utf8_lossy(&out.stderr));
    (so, probe)
}

struct Guard {
    so: PathBuf,
    probe: PathBuf,
    env: Vec<(String, String)>,
}

impl Guard {
    fn run(&self, args: &[&str]) -> String {
        let out = Command::new(&self.probe)
            .args(args)
            .env_clear()
            .env("LD_PRELOAD", &self.so)
            .envs(self.env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
            .output()
            .unwrap();
        assert!(out.status.success(), "probe {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }
}

#[test]
fn egress_guard_blocks_private_metadata_and_domains() {
    if !have_gcc() {
        eprintln!("skipping: gcc not available");
        return;
    }
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("egress_guard-{}", std::process::id()));
    let (so, probe) = build(&dir);

    let open = Guard {
        so: so.clone(),
        probe: probe.clone(),
        env: vec![("SWARM_EGRESS_BLOCKED_DOMAINS".into(), "broker.example.com, metadata.internal".into())],
    };
    for ip in [
        "10.0.0.1",
        "169.254.169.254",
        "192.168.1.1",
        "172.16.0.1",
        "100.64.0.1",
        "fd00::1",
        "fe80::1",
        "::ffff:169.254.169.254",
    ] {
        assert_eq!(open.run(&["connect", ip, "80"]), "EACCES", "connect to {ip}");
    }
    assert_eq!(open.run(&["udp", "169.254.169.254", "53"]), "EACCES");
    assert_eq!(open.run(&["resolve", "broker.example.com"]), "EAI_FAIL");
    assert_eq!(open.run(&["resolve", "Sub.API.broker.example.com."]), "EAI_FAIL");
    assert_eq!(open.run(&["resolve", "metadata.internal"]), "EAI_FAIL");
    assert_eq!(open.run(&["gethost", "broker.example.com"]), "NULL");
    assert_eq!(open.run(&["resolve", "127.0.0.1"]), "OK");
    assert_ne!(open.run(&["resolve", "notbroker.example.invalid"]), "EAI_FAIL");

    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let other = TcpListener::bind("127.0.0.1:0").unwrap();
    let pport = proxy.local_addr().unwrap().port().to_string();
    let p2port = proxy2.local_addr().unwrap().port().to_string();
    let oport = other.local_addr().unwrap().port().to_string();
    let strict = Guard {
        so: so.clone(),
        probe: probe.clone(),
        env: vec![
            ("SWARM_EGRESS_REQUIRE_PROXY".into(), "1".into()),
            ("SWARM_EGRESS_PROXY".into(), format!("http://127.0.0.1:{pport}/")),
        ],
    };
    assert_eq!(strict.run(&["connect", "127.0.0.1", &pport]), "OK");
    assert_eq!(strict.run(&["connect", "127.0.0.1", &oport]), "EACCES");
    assert_eq!(strict.run(&["connect", "1.1.1.1", "443"]), "EACCES");
    assert_eq!(strict.run(&["udp", "1.1.1.1", "53"]), "EACCES");
    assert_eq!(strict.run(&["connect", "10.0.0.1", "80"]), "EACCES");

    let multi = Guard {
        so,
        probe,
        env: vec![
            ("SWARM_EGRESS_REQUIRE_PROXY".into(), "1".into()),
            ("SWARM_EGRESS_PROXY".into(), format!("https://127.0.0.1:{pport}, 127.0.0.1:{p2port}")),
        ],
    };
    assert_eq!(multi.run(&["connect", "127.0.0.1", &pport]), "OK");
    assert_eq!(multi.run(&["connect", "127.0.0.1", &p2port]), "OK");
    assert_eq!(multi.run(&["connect", "127.0.0.1", &oport]), "EACCES");
    assert_eq!(multi.run(&["connect", "169.254.169.254", "80"]), "EACCES");
    let _ = std::fs::remove_dir_all(&dir);
}
