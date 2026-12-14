//! Regression tests for leak-redaction overflow safety and orphan zombie reaping.

use agent_swarm_sandbox::{LeakRedactor, REDACTED, is_pid1_or_subreaper, reap_orphan_zombies};

#[test]
fn with_secrets_handles_regex_size_overflow_without_panic_and_still_redacts() {
    // Generate enough distinct secrets to blow past regex's 10 MiB compiled-size
    // ceiling so `build_exact` falls back to exact `match_indices` scanning.
    let count = 65_000usize;
    let mut secrets = Vec::with_capacity(count);
    for i in 0..count {
        secrets.push(format!(
            "secret_{i:06}_{:016x}_{}",
            (i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15),
            "z".repeat(220)
        ));
    }
    let first = secrets[0].clone();
    let last = secrets[count - 1].clone();

    let redactor = LeakRedactor::default().with_secrets(&secrets);
    let sample = format!("head {first} middle {last} tail");
    let cleaned = redactor.redact(&sample);

    assert!(!cleaned.contains(&first), "first secret must be redacted via fallback");
    assert!(!cleaned.contains(&last), "last secret must be redacted via fallback");
    assert_eq!(cleaned, format!("head {REDACTED} middle {REDACTED} tail"));
}

#[test]
fn reap_orphan_zombies_is_safe_and_reaps_untracked_zombies() {
    // Baseline call must be safe even when no orphan zombies exist.
    let _ = is_pid1_or_subreaper();
    let _ = reap_orphan_zombies(&[]);

    #[cfg(target_os = "linux")]
    {
        // Spawn a real child via `fork` + `_exit(0)` that is NOT wrapped in
        // `tokio::process::Child`, let it enter zombie state ('Z'), verify
        // `exclude_pids` shields it, and then verify `reap_orphan_zombies` reaps it.
        // SAFETY: child immediately calls `_exit(0)` with no allocations or locks.
        let child_pid = unsafe { libc::fork() };
        assert!(child_pid >= 0, "fork failed");
        if child_pid == 0 {
            // SAFETY: async-signal-safe immediate exit.
            unsafe { libc::_exit(0) };
        }
        let pid_u32 = child_pid as u32;

        let stat_path = format!("/proc/{pid_u32}/stat");
        let mut became_zombie = false;
        for _ in 0..100 {
            if let Ok(stat) = std::fs::read_to_string(&stat_path) {
                if let Some(rparen) = stat.rfind(')') {
                    let state = stat.get(rparen + 2..rparen + 3);
                    if state == Some("Z") {
                        became_zombie = true;
                        break;
                    }
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(became_zombie, "child {pid_u32} never transitioned to zombie state");

        // Excluding `pid_u32` must leave the child untouched for its real owner.
        let _ = reap_orphan_zombies(&[pid_u32]);
        assert!(std::fs::read_to_string(&stat_path).is_ok(), "excluded pid must not be reaped");

        // Reaping without exclusion must reap the orphan zombie cleanly.
        let reaped = reap_orphan_zombies(&[]);
        assert!(reaped >= 1, "expected orphan zombie {pid_u32} to be reaped");
        let mut status: libc::c_int = 0;
        // SAFETY: checking that waitpid reports ECHILD after reaping.
        let rc = unsafe { libc::waitpid(child_pid, &mut status, libc::WNOHANG) };
        assert_eq!(rc, -1, "reaped child should no longer be waitable");
    }
}
