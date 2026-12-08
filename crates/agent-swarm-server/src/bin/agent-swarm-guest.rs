//! `agent-swarm-guest` — lightweight in-sandbox shim.
//!
//! * `agent-swarm-guest health` — print a JSON health report (pid, uid,
//!   writable `HOME`/`TMPDIR`, egress-proxy settings) and exit 0/1.
//! * `agent-swarm-guest exec [--keep VAR]... -- <program> [args...]` — reset
//!   `umask` to `077`, apply conservative resource limits, ask the kernel to
//!   kill the child when the supervisor dies, scrub the environment down to a
//!   safe allowlist (plus `--keep` vars), then `exec` the program.

use std::collections::BTreeMap;
use std::os::unix::process::CommandExt;
use std::process::Command;

const BASE_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "TERM",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "SWARM_EGRESS_REQUIRE_PROXY",
    "SWARM_EGRESS_PROXY",
    "SWARM_EGRESS_BLOCKED_DOMAINS",
    "SWARM_SURROGATE_TOKEN",
    "SWARM_AUTH_SLOT",
    "AGENT_SWARM_SESSION_ID",
    "AGENT_SWARM_SANDBOX_ID",
    "LD_PRELOAD",
];

fn usage() -> ! {
    eprintln!("usage: agent-swarm-guest health | exec [--keep VAR]... -- <program> [args...]");
    std::process::exit(2);
}

fn writable(dir: Option<String>) -> bool {
    let Some(dir) = dir else { return false };
    let probe = std::path::Path::new(&dir).join(format!(".agent-swarm-probe-{}", std::process::id()));
    let ok = std::fs::write(&probe, b"ok").is_ok();
    let _ = std::fs::remove_file(&probe);
    ok
}

fn health() -> i32 {
    // SAFETY: getuid has no preconditions.
    let uid = unsafe { libc::getuid() };
    let home_ok = writable(std::env::var("HOME").ok());
    let tmp_ok = writable(std::env::var("TMPDIR").ok());
    let report = serde_json::json!({
        "ok": home_ok && tmp_ok,
        "pid": std::process::id(),
        "uid": uid,
        "home_writable": home_ok,
        "tmpdir_writable": tmp_ok,
        "egress_require_proxy": std::env::var("SWARM_EGRESS_REQUIRE_PROXY").map(|v| v == "1").unwrap_or(false),
        "egress_proxy_configured": std::env::var("SWARM_EGRESS_PROXY").is_ok(),
        "version": env!("CARGO_PKG_VERSION"),
    });
    println!("{report}");
    if home_ok && tmp_ok { 0 } else { 1 }
}

fn exec(args: &[String]) -> i32 {
    let mut keep: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--keep" => {
                let Some(v) = args.get(i + 1) else { usage() };
                keep.push(v.clone());
                i += 2;
            }
            "--" => {
                i += 1;
                break;
            }
            _ => usage(),
        }
    }
    let Some((program, rest)) = args.get(i..).and_then(<[String]>::split_first) else { usage() };
    let env: BTreeMap<String, String> = std::env::vars()
        .filter(|(k, _)| BASE_ALLOWLIST.contains(&k.as_str()) || keep.iter().any(|kk| kk == k))
        .collect();
    // SAFETY: umask has no preconditions.
    unsafe {
        libc::umask(0o077);
    }
    let no_core = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: `no_core` is a valid, initialised rlimit; failure is non-fatal.
    unsafe {
        libc::setrlimit(libc::RLIMIT_CORE, &raw const no_core);
    }
    let mut cmd = Command::new(program);
    cmd.args(rest).env_clear().envs(&env);
    #[cfg(target_os = "linux")]
    // SAFETY: the pre_exec closure only calls the async-signal-safe `prctl`.
    unsafe {
        cmd.pre_exec(|| {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            Ok(())
        });
    }
    let err = cmd.exec();
    eprintln!("agent-swarm-guest: exec `{program}` failed: {err}");
    127
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        Some("health") => health(),
        Some("exec") => exec(&args[1..]),
        Some("--version") => {
            println!("agent-swarm-guest {}", env!("CARGO_PKG_VERSION"));
            0
        }
        _ => usage(),
    };
    std::process::exit(code);
}
