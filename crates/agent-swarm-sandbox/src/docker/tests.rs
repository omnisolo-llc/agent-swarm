use super::*;
use agent_swarm_core::ResourceLimits;

fn provider() -> DockerProvider {
    DockerProvider::new(DockerConfig::default())
}

fn pair(args: &[String], flag: &str) -> Vec<String> {
    args.windows(2).filter(|w| w[0] == flag).map(|w| w[1].clone()).collect()
}

#[test]
fn run_args_are_hardened() {
    let p = provider();
    let spec = SandboxSpec {
        limits: ResourceLimits { memory_mb: 1024, cpu_millis: 1500, pids: 256 },
        tenant_id: Some("acme".into()),
        labels: BTreeMap::from([("team".into(), "x".into()), ("agent-swarm.sandbox".into(), "spoof".into())]),
        network: NetworkMode::None,
        ..SandboxSpec::default()
    };
    let a = p.build_run_args(&spec, "sbx-1");
    assert_eq!(&a[..2], ["run", "-d"]);
    assert_eq!(pair(&a, "--cap-drop"), ["ALL"]);
    assert_eq!(pair(&a, "--security-opt"), ["no-new-privileges"]);
    assert!(a.contains(&"--read-only".to_owned()));
    assert_eq!(pair(&a, "--pids-limit"), ["256"]);
    assert_eq!(pair(&a, "--memory"), ["1024m"]);
    assert_eq!(pair(&a, "--cpus"), ["1.500"]);
    assert_eq!(pair(&a, "--network"), ["none"]);
    assert_eq!(pair(&a, "--user"), ["65534:65534"]);
    let tmpfs = pair(&a, "--tmpfs");
    assert!(tmpfs.iter().any(|t| t.starts_with("/tmp:")));
    assert!(tmpfs.iter().any(|t| t.starts_with("/home/agent:") && t.contains("uid=65534")));
    let labels = pair(&a, "--label");
    assert!(labels.contains(&"agent-swarm.sandbox=sbx-1".to_owned()));
    assert!(labels.iter().any(|l| l.starts_with("agent-swarm.owner-pid=")));
    assert!(labels.contains(&"agent-swarm.tenant=acme".to_owned()));
    assert!(labels.contains(&"team=x".to_owned()));
    assert!(!labels.contains(&"agent-swarm.sandbox=spoof".to_owned()));
    assert_eq!(a[a.len() - 3..], ["debian:stable-slim", "sleep", "infinity"]);
}

#[test]
fn proxy_only_uses_proxy_network_or_fails_closed() {
    let spec = SandboxSpec {
        network: NetworkMode::ProxyOnly { proxy_url: "http://10.9.0.2:3128".into() },
        ..SandboxSpec::default()
    };
    assert_eq!(pair(&provider().build_run_args(&spec, "s"), "--network"), ["none"]);
    let p = DockerProvider::new(DockerConfig { proxy_network: Some("swarm-egress".into()), ..DockerConfig::default() });
    assert_eq!(pair(&p.build_run_args(&spec, "s"), "--network"), ["swarm-egress"]);
    let env = baseline_env(&spec, "s", "/home/agent", "/tmp", "/bin").unwrap();
    assert_eq!(env["HTTPS_PROXY"], "http://10.9.0.2:3128");
    assert_eq!(env["SWARM_EGRESS_REQUIRE_PROXY"], "1");
}

#[test]
fn workspace_modes_mount_correctly() {
    let p = provider();
    let ro = SandboxSpec {
        source_workspace: Some("/srv/repo".into()),
        workspace_mode: WorkspaceIsolation::SharedReadOnly,
        ..SandboxSpec::default()
    };
    assert_eq!(pair(&p.build_run_args(&ro, "s"), "--mount"), ["type=bind,source=/srv/repo,target=/workspace,readonly"]);
    let eph = SandboxSpec { workspace_mode: WorkspaceIsolation::EphemeralWorktree, ..ro };
    let a = p.build_run_args(&eph, "s");
    assert_eq!(pair(&a, "--mount"), [format!("type=bind,source=/srv/repo,target={SOURCE_MOUNT},readonly")]);
    assert!(pair(&a, "--tmpfs").iter().any(|t| t.starts_with("/workspace:")));
    assert!(path_ok(Path::new("/a,b")).is_err());
}

#[test]
fn wrap_process_merges_env_and_protects_keys() {
    let p = provider();
    let spec = SandboxSpec { env: BTreeMap::from([("FOO".into(), "bar".into())]), ..SandboxSpec::default() };
    let handle = SandboxHandle {
        id: "sbx-9".into(),
        tier: SandboxTier::Container,
        provider: "docker".into(),
        root: PathBuf::new(),
        home: "/home/agent".into(),
        tmp: "/tmp".into(),
        workdir: "/workspace".into(),
        env: baseline_env(&spec, "sbx-9", "/home/agent", "/tmp", "/usr/bin:/bin").unwrap(),
        native_id: None,
        created_at_ms: 0,
    };
    let w = p
        .wrap_process(
            &handle,
            ProcessSpec::new("claude")
                .arg("--print")
                .env("HOME", "/etc")
                .env("EXTRA", "1")
                .env("SECRET_CANARY", "sk-canary-docker-secret-01"),
        )
        .unwrap();
    assert_eq!(w.program, "docker");
    assert_eq!(&w.args[..2], ["exec", "-i"]);
    let envs = pair(&w.args, "-e");
    assert!(envs.contains(&"HOME=/home/agent".to_owned()));
    assert!(!envs.contains(&"HOME=/etc".to_owned()));
    assert!(!envs.contains(&"FOO".to_owned()));
    assert!(!envs.contains(&"FOO=bar".to_owned()));
    assert!(!w.env.contains_key("FOO"));
    assert_eq!(w.guest_env_stdin.get("FOO").map(String::as_str), Some("bar"));
    assert!(!w.env.contains_key("EXTRA"));
    assert_eq!(w.guest_env_stdin.get("EXTRA").map(String::as_str), Some("1"));
    assert!(!w.env.contains_key("SECRET_CANARY"));
    assert!(!w.args.iter().any(|a| a.contains("sk-canary-docker-secret-01")));
    assert_eq!(w.guest_env_stdin.get("SECRET_CANARY").map(String::as_str), Some("sk-canary-docker-secret-01"));
    assert!(!format!("{w:?}").contains("sk-canary-docker-secret-01"));
    assert_eq!(pair(&w.args, "-w"), ["/workspace"]);
    assert_eq!(w.args[w.args.len() - 2..], ["claude", "--print"]);
    assert!(p.wrap_process(&handle, ProcessSpec::new("x").env("BAD=KEY", "1")).is_err());
    let foreign = SandboxHandle { provider: "local".into(), ..handle };
    assert!(p.wrap_process(&foreign, ProcessSpec::new("x")).is_err());
}

#[test]
fn ps_parsing_and_tier_checks() {
    let row = parse_ps_line("abc123\tsbx-1\t4242\thost-a").unwrap();
    assert_eq!(row.owner_pid, Some(4242));
    assert_eq!(row.owner_host, "host-a");
    assert!(parse_ps_line("\t\t").is_none());
    assert!(DockerProvider::ps_args().iter().any(|a| a.contains("{{.Label \"agent-swarm.owner-pid\"}}")));
    let strong = SandboxSpec { min_tier: SandboxTier::MicroVm, ..SandboxSpec::default() };
    assert!(matches!(check_min_tier(&strong, SandboxTier::Container), Err(SwarmError::TierPolicyViolation { .. })));
    let mt_host = SandboxSpec { multi_tenant: true, network: NetworkMode::Host, ..SandboxSpec::default() };
    assert!(check_min_tier(&mt_host, SandboxTier::Container).is_err());
    assert!(validate_id("../x").is_err());
    assert!(validate_id("-rm").is_err());
}
