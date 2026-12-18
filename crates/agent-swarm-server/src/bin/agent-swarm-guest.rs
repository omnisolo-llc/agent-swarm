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
    "no_proxy",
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
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let Some(dir) = dir else { return false };
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)
        ^ u128::from(std::process::id()).rotate_left(32);
    let mut rand_buf = [0u8; 8];
    if let Ok(mut urandom) = std::fs::File::open("/dev/urandom") {
        let _ = std::io::Read::read_exact(&mut urandom, &mut rand_buf);
    }
    let rand_u64 = u64::from_le_bytes(rand_buf);
    let probe =
        std::path::Path::new(&dir).join(format!(".agent-swarm-probe-{}-{nonce:x}-{rand_u64:016x}", std::process::id()));
    let opened = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&probe);
    let ok = match opened {
        Ok(mut f) => f.write_all(b"ok").is_ok(),
        Err(_) => return false,
    };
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
    // SAFETY: `no_core` is a valid, initialised rlimit.
    let rlimit_rc = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raw const no_core) };
    if rlimit_rc != 0 {
        eprintln!("agent-swarm-guest: warning: setrlimit(RLIMIT_CORE, 0) failed: {}", std::io::Error::last_os_error());
    }
    #[cfg(target_os = "linux")]
    // SAFETY: `getppid` is async-signal-safe and has no preconditions.
    let orig_ppid = unsafe { libc::getppid() };
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `prctl` and `getppid` have no aliasing/memory preconditions.
        // Note: `CommandExt::exec` replaces the current process in place without
        // forking, so set PR_SET_PDEATHSIG and verify `getppid() == orig_ppid`
        // directly before `exec`.
        let rc = unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) };
        if rc != 0 {
            eprintln!("agent-swarm-guest: prctl(PR_SET_PDEATHSIG) failed: {}", std::io::Error::last_os_error());
            return 126;
        }
        let cur_ppid = unsafe { libc::getppid() };
        if cur_ppid != orig_ppid {
            eprintln!("agent-swarm-guest: parent exited before exec (ppid {orig_ppid} -> {cur_ppid})");
            return 126;
        }
    }
    let mut cmd = Command::new(program);
    cmd.args(rest).env_clear().envs(&env);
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
