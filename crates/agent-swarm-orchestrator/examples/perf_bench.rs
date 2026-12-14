//! Zero-mock `--release` benchmark harness for `agent-swarm-orchestrator`.
//!
//! Emits generic JSON compatible with `compare-benchmarks.mjs`:
//! `{ "meta": {...}, "benchmarks": [{ "name", "unit", "direction", "samples", "memoryBytes" }] }`.

use agent_swarm_core::{
    HarnessKind, IsolationMode, SandboxTier, SessionId, SessionPolicy, TaskRequest, WorkspaceIsolation,
};
use agent_swarm_harnesses::HarnessRegistry;
use agent_swarm_harnesses::custom::{CustomCliConfig, CustomCliDriver, DEFAULT_DONE_MARKER};
use agent_swarm_orchestrator::{OrchestratorConfig, SwarmOrchestrator, WarmPoolSpec};
use agent_swarm_sandbox::{LocalProcessConfig, LocalProcessProvider, reap_orphan_zombies};
use serde_json::json;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

const WORKER: &str = "bench-worker";

fn worker_kind() -> HarnessKind {
    HarnessKind::Custom(WORKER.into())
}

fn read_rss_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(statm) = std::fs::read_to_string("/proc/self/statm") {
            if let Some(res_pages) = statm.split_ascii_whitespace().nth(1).and_then(|s| s.parse::<u64>().ok()) {
                // SAFETY: `sysconf(_SC_PAGESIZE)` is thread-safe and reads OS page size.
                let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
                if page > 0 {
                    return res_pages.saturating_mul(page as u64);
                }
            }
        }
    }
    0
}

fn count_proc_zombies() -> usize {
    #[cfg(target_os = "linux")]
    {
        let my_pid = std::process::id();
        let Ok(entries) = std::fs::read_dir("/proc") else { return 0 };
        let mut z = 0usize;
        for e in entries.flatten() {
            let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
            if pid <= 1 {
                continue;
            }
            let Ok(stat) = std::fs::read_to_string(e.path().join("stat")) else { continue };
            let Some(rparen) = stat.rfind(')') else { continue };
            let mut fields = stat.get(rparen + 2..).unwrap_or("").split_ascii_whitespace();
            let state = fields.next().unwrap_or("");
            let ppid = fields.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
            if state == "Z" && ppid == my_pid {
                z += 1;
            }
        }
        z
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

fn write_worker_script(dir: &Path) -> PathBuf {
    let path = dir.join("bench_worker.sh");
    let script = format!(
        r#"#!/bin/sh
while IFS= read -r line; do
  case "$line" in
    "hold "*)
      gate="${{line#hold }}"
      while [ ! -f "$gate" ]; do
        sleep 0.015
      done
      echo "released"
      ;;
    "sleep "*)
      sleep "${{line#sleep }}"
      echo "slept"
      ;;
    *)
      echo "ok"
      ;;
  esac
  printf '%s\n' '{DEFAULT_DONE_MARKER}'
done
"#
    );
    std::fs::write(&path, script).expect("write bench worker script");
    let mut perms = std::fs::metadata(&path).expect("stat script").permissions();
    perms.set_mode(0o700);
    std::fs::set_permissions(&path, perms).expect("chmod script");
    path
}

fn build_orch(
    work_root: &Path,
    cfg_override: impl FnOnce(&mut OrchestratorConfig),
) -> (tempfile::TempDir, Arc<SwarmOrchestrator>) {
    std::fs::create_dir_all(work_root).expect("create bench work root");
    let dir = tempfile::Builder::new().prefix("perf-").tempdir_in(work_root).expect("create bench tempdir");
    let script = write_worker_script(dir.path());
    let mut reg = HarnessRegistry::new();
    reg.register(Arc::new(CustomCliDriver::new(CustomCliConfig::line_delimited(
        WORKER,
        "/bin/sh",
        vec![script.to_string_lossy().into_owned()],
    ))));
    let provider =
        Arc::new(LocalProcessProvider::new(LocalProcessConfig::new(dir.path().join("sandboxes"))).expect("provider"));
    let mut cfg = OrchestratorConfig {
        warm_pools: vec![WarmPoolSpec {
            harness: worker_kind(),
            tier: SandboxTier::LocalProcess,
            min_warm: 2,
            max_slots: 8,
        }],
        slot_wait_timeout_ms: 15_000,
        default_task_timeout_ms: 30_000,
        ..OrchestratorConfig::default()
    };
    cfg_override(&mut cfg);
    let orch = SwarmOrchestrator::builder().registry(reg).provider(provider).config(cfg).build().expect("build orch");
    (dir, orch)
}

fn percentile_sorted(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    if sorted.len() == 1 {
        return sorted[0];
    }
    let idx = (sorted.len() - 1) as f64 * p;
    let lo = idx.floor() as usize;
    let hi = idx.ceil() as usize;
    if lo == hi { sorted[lo] } else { sorted[lo] + (sorted[hi] - sorted[lo]) * (idx - lo as f64) }
}

async fn bench_dispatch(work_root: &Path, samples: usize) -> (Vec<f64>, Vec<f64>, Vec<f64>, u64) {
    let (_dir, orch) = build_orch(work_root, |cfg| {
        cfg.warm_pools =
            vec![WarmPoolSpec { harness: worker_kind(), tier: SandboxTier::LocalProcess, min_warm: 4, max_slots: 4 }];
        cfg.max_concurrent = 4;
    });
    orch.warm_up().await.expect("warm up");

    let mut p50s = Vec::with_capacity(samples);
    let mut p95s = Vec::with_capacity(samples);
    let mut p99s = Vec::with_capacity(samples);
    for round in 0..(samples + 4) {
        let mut futs = Vec::with_capacity(16);
        for i in 0..16 {
            let mut req = TaskRequest::new(worker_kind(), format!("ok-{i}"));
            req.policy = SessionPolicy::FreshSession {
                reuse_warm_sandbox: true,
                workspace_mode: WorkspaceIsolation::CleanScratch,
            };
            let t0 = Instant::now();
            let handle = orch.submit(req).expect("submit dispatch");
            futs.push(async move {
                handle.wait().await.expect("dispatch wait");
                t0.elapsed().as_secs_f64() * 1000.0
            });
        }
        let mut lats = Vec::with_capacity(16);
        for fut in futs {
            lats.push(fut.await);
        }
        lats.sort_by(|a, b| a.total_cmp(b));
        if round >= 4 {
            p50s.push(percentile_sorted(&lats, 0.50));
            p95s.push(percentile_sorted(&lats, 0.95));
            p99s.push(percentile_sorted(&lats, 0.99));
        }
    }
    let rss = read_rss_bytes();
    orch.shutdown(Duration::from_secs(2)).await;
    (p50s, p95s, p99s, rss)
}

async fn bench_quiet_tenant_wait(work_root: &Path, samples: usize) -> (Vec<f64>, u64) {
    let mut p99s = Vec::with_capacity(samples);
    let mut rss = 0u64;
    for round in 0..(samples + 1) {
        let (_dir, orch) = build_orch(work_root, |cfg| {
            cfg.warm_pools = vec![WarmPoolSpec {
                harness: worker_kind(),
                tier: SandboxTier::LocalProcess,
                min_warm: 2,
                max_slots: 2,
            }];
            cfg.max_concurrent = 2;
            cfg.queue_capacity = 64;
        });
        orch.warm_up().await.expect("warm up");

        let mut noisy = Vec::with_capacity(14);
        for _ in 0..14 {
            let mut req = TaskRequest::new(worker_kind(), "sleep 0.04");
            req.tenant_id = Some("noisy-tenant".into());
            let h = orch.submit(req).expect("submit noisy");
            noisy.push(h);
        }
        let mut quiet = Vec::with_capacity(4);
        for _ in 0..4 {
            let mut req = TaskRequest::new(worker_kind(), "ok");
            req.tenant_id = Some("quiet-tenant".into());
            let t0 = Instant::now();
            let h = orch.submit(req).expect("submit quiet");
            quiet.push((t0, h));
        }
        let mut q_lats = Vec::with_capacity(4);
        for (t0, h) in quiet {
            h.wait().await.expect("quiet wait");
            q_lats.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
        for h in noisy {
            h.wait().await.expect("noisy wait");
        }
        q_lats.sort_by(|a, b| a.total_cmp(b));
        if round >= 1 {
            p99s.push(percentile_sorted(&q_lats, 0.99));
            rss = rss.max(read_rss_bytes());
        }
        orch.shutdown(Duration::from_secs(2)).await;
    }
    (p99s, rss)
}

async fn bench_shared_bin_pack(work_root: &Path, samples: usize) -> (Vec<f64>, u64) {
    let mut counts = Vec::with_capacity(samples);
    let mut rss = 0u64;
    for round in 0..(samples + 1) {
        let (dir, orch) = build_orch(work_root, |cfg| {
            cfg.warm_pools = vec![WarmPoolSpec {
                harness: worker_kind(),
                tier: SandboxTier::LocalProcess,
                min_warm: 0,
                max_slots: 4,
            }];
            cfg.max_concurrent = 8;
            cfg.max_sessions_per_shared_sandbox = 3;
            cfg.session_idle_ttl_ms = 120;
        });

        let gate1 = dir.path().join(format!("pack1-{round}.gate"));
        let mut init_handles = Vec::with_capacity(4);
        for _ in 0..4 {
            let mut req = TaskRequest::new(worker_kind(), format!("hold {}", gate1.display()));
            req.tenant_id = Some("shared-tenant".into());
            req.isolation_mode = Some(IsolationMode::SharedSandbox);
            init_handles.push(orch.submit(req).expect("submit initial shared"));
        }
        for _ in 0..100 {
            if orch.pool_status().slots.len() >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        std::fs::write(&gate1, "go").expect("release gate1");
        let mut sids: Vec<SessionId> = Vec::with_capacity(4);
        for h in init_handles {
            sids.push(h.wait().await.expect("initial shared wait").session_id);
        }
        // Wait briefly for `SlotGuard` turn completion on all 4 sessions, then close 1
        // session from slot 0 so slot 0 has 2/3 sessions and slot 1 has 1/3.
        let mut slot_groups: std::collections::BTreeMap<String, Vec<SessionId>> = std::collections::BTreeMap::new();
        for sid in &sids {
            let mut ping = TaskRequest::new(worker_kind(), "ok");
            ping.tenant_id = Some("shared-tenant".into());
            ping.policy = SessionPolicy::reuse(sid.clone());
            let r = orch.run(ping).await.expect("identify slot");
            slot_groups.entry(r.slot_id.to_string()).or_default().push(sid.clone());
        }
        assert_eq!(slot_groups.len(), 2, "expected 2 shared slots before packing");
        let mut iter = slot_groups.into_values();
        let g_a = iter.next().unwrap();
        let g_b = iter.next().unwrap();
        let (slot0_sids, slot1_sids) = if g_a.len() >= g_b.len() { (g_a, g_b) } else { (g_b, g_a) };
        assert_eq!(slot0_sids.len(), 3);
        assert_eq!(slot1_sids.len(), 1);

        orch.close_session(&slot0_sids[0]).await.expect("close 1 on slot0");

        // Hold the remaining 3 sessions (`slot0[1], slot0[2], slot1[0]`) busy so
        // `packed` cannot evict any of them and must pick slot0 (MostAllocated) vs
        // slot1 (LeastAllocated).
        let gate2 = dir.path().join(format!("pack2-{round}.gate"));
        let mut busy_handles = Vec::with_capacity(3);
        for sid in [&slot0_sids[1], &slot0_sids[2], &slot1_sids[0]] {
            let mut hold = TaskRequest::new(worker_kind(), format!("hold {}", gate2.display()));
            hold.tenant_id = Some("shared-tenant".into());
            hold.policy = SessionPolicy::reuse(sid.clone());
            busy_handles.push(orch.submit(hold).expect("hold active session"));
        }
        for _ in 0..100 {
            let busy_slots = orch.pool_status().slots.len();
            if busy_slots >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;

        let mut req_new = TaskRequest::new(worker_kind(), "ok-pack");
        req_new.tenant_id = Some("shared-tenant".into());
        req_new.isolation_mode = Some(IsolationMode::SharedSandbox);
        let packed_handle = orch.submit(req_new).expect("submit packed");
        let packed = packed_handle.wait().await.expect("packed shared wait");

        std::fs::write(&gate2, "go").expect("release gate2");
        for h in busy_handles {
            h.wait().await.expect("busy wait");
        }
        orch.close_session(&slot1_sids[0]).await.expect("close lone session on slot1");

        // Keep remaining sessions (`slot0[1]`, `slot0[2]`, `packed`) fresher than `120ms`
        // while letting an unowned empty slot age >165ms past TTL.
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_millis(55)).await;
            for sid in [&slot0_sids[1], &slot0_sids[2], &packed.session_id] {
                let mut touch = TaskRequest::new(worker_kind(), "ok-touch");
                touch.tenant_id = Some("shared-tenant".into());
                touch.policy = SessionPolicy::reuse(sid.clone());
                let _ = orch.run(touch).await;
            }
        }
        orch.run_maintenance().await.expect("maintenance bin pack");

        let live_slots = orch.pool_status().slots.len() as f64;
        if round >= 1 {
            counts.push(live_slots);
            rss = rss.max(read_rss_bytes());
        }
        orch.shutdown(Duration::from_secs(2)).await;
    }
    (counts, rss)
}

async fn bench_trim_tasks(work_root: &Path, samples: usize) -> (Vec<f64>, u64) {
    let mut times = Vec::with_capacity(samples);
    let mut rss = 0u64;
    for round in 0..(samples + 1) {
        let (_dir, orch) = build_orch(work_root, |cfg| {
            cfg.warm_pools = vec![WarmPoolSpec {
                harness: worker_kind(),
                tier: SandboxTier::LocalProcess,
                min_warm: 2,
                max_slots: 2,
            }];
            cfg.finished_task_retention = 16;
            cfg.queue_capacity = 256;
        });
        orch.warm_up().await.expect("warm up");

        let t0 = Instant::now();
        for batch in 0..8 {
            let mut futs = Vec::with_capacity(16);
            for i in 0..16 {
                let h = orch.submit(TaskRequest::new(worker_kind(), format!("trim-{batch}-{i}"))).expect("submit");
                futs.push(h);
            }
            for h in futs {
                h.wait().await.expect("wait");
            }
        }
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        if round >= 1 {
            times.push(elapsed_ms);
            rss = rss.max(read_rss_bytes());
        }
        orch.shutdown(Duration::from_secs(2)).await;
    }
    (times, rss)
}

async fn bench_idle_scale_down(work_root: &Path, samples: usize) -> (Vec<f64>, u64) {
    let mut times = Vec::with_capacity(samples);
    let mut rss = 0u64;
    for round in 0..(samples + 1) {
        let (_dir, orch) = build_orch(work_root, |cfg| {
            cfg.warm_pools = vec![WarmPoolSpec {
                harness: worker_kind(),
                tier: SandboxTier::LocalProcess,
                min_warm: 1,
                max_slots: 4,
            }];
            cfg.session_idle_ttl_ms = 20;
        });
        orch.warm_up().await.expect("warm up");

        let mut handles = Vec::with_capacity(4);
        for _ in 0..4 {
            handles.push(orch.submit(TaskRequest::new(worker_kind(), "sleep 0.05")).expect("submit"));
        }
        let mut sids = Vec::with_capacity(4);
        for h in handles {
            sids.push(h.wait().await.expect("wait").session_id);
        }
        for sid in &sids {
            let _ = orch.close_session(sid).await;
        }
        tokio::time::sleep(Duration::from_millis(35)).await;

        let t0 = Instant::now();
        orch.run_maintenance().await.expect("maintenance scale down");
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let _ = reap_orphan_zombies(&[]);
        assert_eq!(count_proc_zombies(), 0, "zombie children detected after idle scale down");
        assert_eq!(orch.pool_status().slots.len(), 1, "expected scale down to min_warm=1");
        if round >= 1 {
            times.push(elapsed_ms);
            rss = rss.max(read_rss_bytes());
        }
        orch.shutdown(Duration::from_secs(2)).await;
    }
    (times, rss)
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut out_path: Option<PathBuf> = None;
    let mut work_root = PathBuf::from("target/perf-bench-work");
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--out" if i + 1 < args.len() => {
                out_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--work-dir" if i + 1 < args.len() => {
                work_root = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            other => panic!("unknown argument: {other}"),
        }
    }

    let (disp_p50, disp_p95, disp_p99, disp_rss) = bench_dispatch(&work_root, 7).await;
    let (quiet_p99, quiet_rss) = bench_quiet_tenant_wait(&work_root, 7).await;
    let (pack_counts, pack_rss) = bench_shared_bin_pack(&work_root, 5).await;
    let (trim_ms, trim_rss) = bench_trim_tasks(&work_root, 7).await;
    let (scale_ms, scale_rss) = bench_idle_scale_down(&work_root, 5).await;

    let payload = json!({
        "meta": {
            "profile": "release",
            "zombies": count_proc_zombies()
        },
        "benchmarks": [
            { "name": "dispatch_latency_p50", "unit": "ms", "direction": "lower", "samples": disp_p50, "memoryBytes": disp_rss },
            { "name": "dispatch_latency_p95", "unit": "ms", "direction": "lower", "samples": disp_p95, "memoryBytes": disp_rss },
            { "name": "dispatch_latency_p99", "unit": "ms", "direction": "lower", "samples": disp_p99, "memoryBytes": disp_rss },
            { "name": "quiet_tenant_wait_p99", "unit": "ms", "direction": "lower", "samples": quiet_p99, "memoryBytes": quiet_rss },
            { "name": "shared_slot_bin_pack_slots", "unit": "slots", "direction": "lower", "samples": pack_counts, "memoryBytes": pack_rss },
            { "name": "trim_tasks_eviction", "unit": "ms", "direction": "lower", "samples": trim_ms, "memoryBytes": trim_rss },
            { "name": "idle_scale_down", "unit": "ms", "direction": "lower", "samples": scale_ms, "memoryBytes": scale_rss }
        ]
    });

    let rendered = serde_json::to_string_pretty(&payload).expect("serialize benchmark payload");
    if let Some(path) = out_path {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create out dir");
        }
        std::fs::write(&path, format!("{rendered}\n")).expect("write out json");
    } else {
        println!("{rendered}");
    }
}
