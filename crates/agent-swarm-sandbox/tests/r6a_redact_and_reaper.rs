//! Regression tests for leak-redaction overflow safety and orphan zombie reaping.

use agent_swarm_sandbox::{
    LeakRedactor, REDACTED, TrackedChildGuard, is_pid1_or_subreaper, reap_orphan_zombies, tracked_child_pids,
};
#[cfg(target_os = "linux")]
use std::sync::Mutex;

#[cfg(target_os = "linux")]
static REAPER_TEST_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn with_secrets_handles_regex_size_overflow_without_panic_and_still_redacts() {
    // Generate enough distinct secrets to blow past the 64 MiB compiled-size
    // ceiling in `build_exact` so `LeakRedactor` falls back to exact `match_indices`.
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
        let _reaper_lock = REAPER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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

#[cfg(target_os = "linux")]
#[test]
fn tracked_child_guard_protects_live_zombie_exit_status_from_orphan_reaper() {
    let _reaper_lock = REAPER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // Spawn a child exiting with code 42, register it with TrackedChildGuard,
    // verify `reap_orphan_zombies(&[])` leaves it intact for its real owner,
    // and verify `waitpid` still observes exit code 42.
    // SAFETY: child immediately calls `_exit(42)`.
    let child_pid = unsafe { libc::fork() };
    assert!(child_pid >= 0, "fork failed");
    if child_pid == 0 {
        // SAFETY: async-signal-safe immediate exit.
        unsafe { libc::_exit(42) };
    }
    let pid_u32 = child_pid as u32;
    let mut guard = TrackedChildGuard::new(Some(pid_u32));
    assert!(tracked_child_pids().contains(&pid_u32));

    let stat_path = format!("/proc/{pid_u32}/stat");
    for _ in 0..100 {
        if let Ok(stat) = std::fs::read_to_string(&stat_path) {
            if stat.rfind(')').is_some_and(|i| stat.get(i + 2..i + 3) == Some("Z")) {
                break;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }

    let _ = reap_orphan_zombies(&[]);
    let mut status: libc::c_int = 0;
    // SAFETY: `child_pid` is still owned and waitable because `TrackedChildGuard` protected it.
    let rc = unsafe { libc::waitpid(child_pid, &mut status, libc::WNOHANG) };
    assert_eq!(rc, child_pid, "tracked zombie child must remain waitable by owner");
    assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 42);
    guard.disarm();
    assert!(!tracked_child_pids().contains(&pid_u32));
}
