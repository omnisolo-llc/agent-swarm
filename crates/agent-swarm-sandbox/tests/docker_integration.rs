//! Real container round-trip; runs only with `AGENT_SWARM_DOCKER_TESTS=1`.
//! Image: `AGENT_SWARM_DOCKER_IMAGE` (default `busybox:1.36`); CLI:
//! `AGENT_SWARM_DOCKER_CLI` (default `docker`).

use agent_swarm_core::{NetworkMode, ProcessSpec, SandboxSpec, SandboxTier};
use agent_swarm_sandbox::SandboxProvider;
use agent_swarm_sandbox::docker::{DockerConfig, DockerProvider};
use std::time::Duration;

fn enabled() -> bool {
    std::env::var("AGENT_SWARM_DOCKER_TESTS").is_ok_and(|v| v == "1")
}

#[tokio::test]
async fn docker_round_trip() {
    if !enabled() {
        eprintln!("skipping: set AGENT_SWARM_DOCKER_TESTS=1 to run");
        return;
    }
    let cli = std::env::var("AGENT_SWARM_DOCKER_CLI").unwrap_or_else(|_| "docker".into());
    let image = std::env::var("AGENT_SWARM_DOCKER_IMAGE").unwrap_or_else(|_| "busybox:1.36".into());
    let cfg = DockerConfig {
        default_image: image,
        keepalive: vec!["sleep".into(), "86400".into()],
        ..DockerConfig::new(cli)
    };
    let p = DockerProvider::new(cfg);
    let h = p.create(&SandboxSpec { network: NetworkMode::None, ..SandboxSpec::default() }).await.unwrap();
    assert_eq!(h.tier, SandboxTier::Container);
    let t = Duration::from_secs(30);

    let sh = |script: &str| ProcessSpec::new("/bin/sh").args(["-c", script]);
    let out = p
        .exec(&h, sh("id -u; echo $HOME; touch /rootfs-write 2>/dev/null && echo writable || echo ro"), t)
        .await
        .unwrap();
    let lines: Vec<&str> = out.stdout.lines().collect();
    assert_eq!(lines, ["65534", "/home/agent", "ro"], "stderr: {}", out.stderr);

    let out =
        p.exec(&h, sh("echo hi > $HOME/f && echo x > /tmp/g && echo y > /workspace/h && echo ok"), t).await.unwrap();
    assert_eq!(out.stdout.trim(), "ok", "stderr: {}", out.stderr);
    p.reset_slot(&h).await.unwrap();
    let out = p.exec(&h, sh("ls -A $HOME /tmp /workspace | grep -v ':$' | grep -c . || true"), t).await.unwrap();
    assert_eq!(out.stdout.trim(), "0", "reset must wipe session state: {}", out.stdout);

    let out =
        p.exec(&h, sh("wget -q -T 2 -O- http://1.1.1.1 >/dev/null 2>&1 && echo net || echo nonet"), t).await.unwrap();
    assert_eq!(out.stdout.trim(), "nonet");

    p.pause(&h).await.unwrap();
    p.resume(&h).await.unwrap();
    p.destroy(&h).await.unwrap();
    assert_eq!(p.live_count(), 0);
}
