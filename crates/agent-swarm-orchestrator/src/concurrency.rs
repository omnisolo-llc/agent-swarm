//! Adaptive cgroup-v2/RSS + AIMD/Gradient2 concurrency limiter.
//!
//! Dynamically scales active task concurrency up to `max_concurrent` using:
//! 1. **Linux memory pressure** (`/sys/fs/cgroup/.../memory.{current,max}` and
//!    `/proc/meminfo` + `/proc/self/statm`) to throttle before OOM kills.
//! 2. **AIMD** multiplicative decrease on capacity/timeout saturation and
//!    additive increase under healthy throughput.
//! 3. **Gradient2** short/long RTT EWMA ratio to detect queueing delay before
//!    overload manifests as failures.

use parking_lot::Mutex;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Notify;

const MEM_REFRESH_INTERVAL: Duration = Duration::from_millis(100);
const ELEVATED_MEM_PCT: u8 = 80;
const CRITICAL_MEM_PCT: u8 = 90;

#[derive(Debug)]
struct LimiterState {
    min_limit: usize,
    max_limit: usize,
    current_limit: usize,
    in_flight: usize,
    in_flight_high_water: usize,
    short_rtt_ms: f64,
    long_rtt_ms: f64,
    samples: u64,
    last_mem_check: Option<Instant>,
    cached_mem_pct: u8,
    refreshing_mem: bool,
    low_gradient_streak: u8,
    closed: bool,
}

#[derive(Debug)]
struct LimiterInner {
    state: Mutex<LimiterState>,
    notify: Notify,
}

impl LimiterInner {
    fn apply_mem_pct(&self, pct: u8) {
        let notify = {
            let mut st = self.state.lock();
            let prev_eff = effective_limit_locked(&st);
            st.cached_mem_pct = pct;
            st.last_mem_check = Some(Instant::now());
            st.refreshing_mem = false;
            effective_limit_locked(&st) > prev_eff
        };
        if notify {
            self.notify.notify_waiters();
        }
    }

    fn maybe_refresh_memory(self: &Arc<Self>) {
        let should_run = {
            let mut st = self.state.lock();
            let stale = st.last_mem_check.is_none_or(|t| t.elapsed() >= MEM_REFRESH_INTERVAL);
            if stale && !st.refreshing_mem {
                st.refreshing_mem = true;
                true
            } else {
                false
            }
        };
        if !should_run {
            return;
        }
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let inner = Arc::clone(self);
            rt.spawn_blocking(move || {
                let pct = probe_linux_memory_pressure_pct();
                inner.apply_mem_pct(pct);
            });
        } else {
            let pct = probe_linux_memory_pressure_pct();
            self.apply_mem_pct(pct);
        }
    }
}

/// Adaptive concurrency limiter replacing a static `Semaphore`.
#[derive(Debug)]
pub struct AdaptiveConcurrencyLimiter {
    inner: Arc<LimiterInner>,
}

/// RAII concurrency permit released back to [`AdaptiveConcurrencyLimiter`] on drop.
#[derive(Debug)]
pub struct AdaptivePermit {
    limiter: Arc<AdaptiveConcurrencyLimiter>,
}

impl Drop for AdaptivePermit {
    fn drop(&mut self) {
        let mut st = self.limiter.inner.state.lock();
        st.in_flight = st.in_flight.saturating_sub(1);
        drop(st);
        self.limiter.inner.notify.notify_waiters();
    }
}

impl AdaptiveConcurrencyLimiter {
    /// Create a limiter bounded within `1..=max_concurrent.max(1)`.
    #[must_use]
    pub fn new(max_concurrent: usize) -> Arc<Self> {
        let max_limit = max_concurrent.max(1);
        Arc::new(Self {
            inner: Arc::new(LimiterInner {
                state: Mutex::new(LimiterState {
                    min_limit: 1,
                    max_limit,
                    current_limit: max_limit,
                    in_flight: 0,
                    in_flight_high_water: 0,
                    short_rtt_ms: 0.0,
                    long_rtt_ms: 0.0,
                    samples: 0,
                    last_mem_check: None,
                    cached_mem_pct: 0,
                    refreshing_mem: false,
                    low_gradient_streak: 0,
                    closed: false,
                }),
                notify: Notify::new(),
            }),
        })
    }

    /// Acquire a concurrency permit, returning `None` once closed.
    pub async fn acquire(self: &Arc<Self>) -> Option<AdaptivePermit> {
        loop {
            self.inner.maybe_refresh_memory();
            let notified = self.inner.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let mem_throttled = {
                let mut st = self.inner.state.lock();
                if st.closed {
                    return None;
                }
                let eff = effective_limit_locked(&st);
                if st.in_flight < eff {
                    st.in_flight += 1;
                    st.in_flight_high_water = st.in_flight_high_water.max(st.in_flight);
                    return Some(AdaptivePermit { limiter: Arc::clone(self) });
                }
                st.cached_mem_pct >= ELEVATED_MEM_PCT || st.refreshing_mem
            };
            if mem_throttled {
                tokio::select! {
                    biased;
                    () = notified => {}
                    () = tokio::time::sleep(MEM_REFRESH_INTERVAL) => {}
                }
            } else {
                notified.await;
            }
        }
    }

    /// Feed a completed task latency sample (`ms`) and overload signal (`NoCapacity`/`Timeout`)
    /// into the AIMD + Gradient2 controller.
    pub fn record_sample(&self, latency_ms: f64, overloaded: bool) {
        self.inner.maybe_refresh_memory();
        let mut st = self.inner.state.lock();
        if overloaded {
            let next = (st.current_limit.saturating_mul(3) / 4).min(st.current_limit.saturating_sub(1));
            st.current_limit = next.max(st.min_limit);
            st.in_flight_high_water = st.in_flight;
            drop(st);
            self.inner.notify.notify_waiters();
            return;
        }

        let rtt = if latency_ms.is_finite() && latency_ms > 0.0 { latency_ms.max(0.1) } else { 0.1 };
        if st.samples == 0 {
            st.short_rtt_ms = rtt;
            st.long_rtt_ms = rtt;
        } else {
            st.short_rtt_ms = 0.25 * rtt + 0.75 * st.short_rtt_ms;
            st.long_rtt_ms = 0.05 * rtt + 0.95 * st.long_rtt_ms;
        }
        st.samples += 1;

        if st.samples >= 4 {
            let gradient = (st.long_rtt_ms / st.short_rtt_ms.max(0.1)).clamp(0.5, 1.5);
            if gradient < 0.72 && st.cached_mem_pct < ELEVATED_MEM_PCT {
                st.low_gradient_streak = st.low_gradient_streak.saturating_add(1);
                if st.low_gradient_streak >= 3 {
                    st.current_limit = st.current_limit.saturating_sub(1).max(st.min_limit);
                    st.low_gradient_streak = 0;
                }
            } else {
                st.low_gradient_streak = 0;
                if gradient >= 0.90
                    && st.cached_mem_pct < ELEVATED_MEM_PCT
                    && st.in_flight_high_water >= (st.current_limit / 2).max(1)
                {
                    st.current_limit = (st.current_limit + 1).min(st.max_limit);
                    st.in_flight_high_water = st.in_flight;
                }
            }
        }
        drop(st);
        self.inner.notify.notify_waiters();
    }

    /// Return `(in_flight, effective_limit, current_limit, memory_pressure_pct)`.
    #[must_use]
    pub fn snapshot(&self) -> (usize, usize, usize, u8) {
        self.inner.maybe_refresh_memory();
        let st = self.inner.state.lock();
        (st.in_flight, effective_limit_locked(&st), st.current_limit, st.cached_mem_pct)
    }

    /// Close the limiter so pending `acquire()` waiters exit cleanly.
    pub fn close(&self) {
        self.inner.state.lock().closed = true;
        self.inner.notify.notify_waiters();
    }
}

fn effective_limit_locked(st: &LimiterState) -> usize {
    let mem_cap = if st.cached_mem_pct >= CRITICAL_MEM_PCT {
        st.min_limit
    } else if st.cached_mem_pct >= ELEVATED_MEM_PCT {
        (st.max_limit / 2).max(st.min_limit)
    } else {
        st.max_limit
    };
    st.current_limit.min(mem_cap).clamp(st.min_limit, st.max_limit)
}

/// Probe Linux cgroup v2 and host `/proc/meminfo` memory pressure percentage (`0..=100`).
#[must_use]
pub fn probe_linux_memory_pressure_pct() -> u8 {
    #[cfg(target_os = "linux")]
    {
        let mut max_pct = 0u8;
        if let Some(cg_pct) = read_cgroup_v2_memory_pct() {
            max_pct = max_pct.max(cg_pct);
        }
        if let Some(host_pct) = read_host_meminfo_used_pct() {
            max_pct = max_pct.max(host_pct);
        }
        max_pct
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

#[cfg(target_os = "linux")]
fn parse_inactive_file_bytes(memory_stat: &str) -> u64 {
    memory_stat
        .lines()
        .find_map(|line| {
            let mut parts = line.split_ascii_whitespace();
            match (parts.next(), parts.next()) {
                (Some("inactive_file"), Some(val)) => val.parse::<u64>().ok(),
                _ => None,
            }
        })
        .unwrap_or(0)
}

#[cfg(target_os = "linux")]
fn compute_cgroup_v2_working_set_pct(limit: u64, current: u64, memory_stat: Option<&str>) -> Option<u8> {
    if limit == 0 {
        return None;
    }
    let inactive_file = memory_stat.map_or(0, parse_inactive_file_bytes);
    let working_set = current.saturating_sub(inactive_file);
    let pct = ((u128::from(working_set).saturating_mul(100)) / u128::from(limit)).min(100);
    Some(pct as u8)
}

#[cfg(target_os = "linux")]
fn read_cgroup_v2_memory_pct_at(cg_dir: &std::path::Path) -> Option<u8> {
    let max_raw = std::fs::read_to_string(cg_dir.join("memory.max")).ok()?;
    let limit = max_raw.trim().parse::<u64>().ok()?;
    let cur_raw = std::fs::read_to_string(cg_dir.join("memory.current")).ok()?;
    let current = cur_raw.trim().parse::<u64>().ok()?;
    let stat_raw = std::fs::read_to_string(cg_dir.join("memory.stat")).ok();
    compute_cgroup_v2_working_set_pct(limit, current, stat_raw.as_deref())
}

#[cfg(target_os = "linux")]
fn read_cgroup_v2_memory_pct() -> Option<u8> {
    let cg_rel = std::fs::read_to_string("/proc/self/cgroup").ok().and_then(|raw| {
        raw.lines().find_map(|line| line.strip_prefix("0::").map(|p| p.trim_start_matches('/').to_owned()))
    });
    let cg_dir = match cg_rel {
        Some(rel) if !rel.is_empty() => {
            let p = std::path::Path::new("/sys/fs/cgroup").join(&rel);
            if p.join("memory.max").exists() { p } else { std::path::PathBuf::from("/sys/fs/cgroup") }
        }
        _ => std::path::PathBuf::from("/sys/fs/cgroup"),
    };
    read_cgroup_v2_memory_pct_at(&cg_dir)
}

#[cfg(target_os = "linux")]
fn read_host_meminfo_used_pct() -> Option<u8> {
    let raw = std::fs::read_to_string("/proc/meminfo").ok()?;
    let mut total_kb = None;
    let mut avail_kb = None;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kb = rest.split_ascii_whitespace().next().and_then(|s| s.parse::<u64>().ok());
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kb = rest.split_ascii_whitespace().next().and_then(|s| s.parse::<u64>().ok());
        }
    }
    let total = total_kb.filter(|&v| v > 0)?;
    let avail = avail_kb.unwrap_or(total).min(total);
    let used = total.saturating_sub(avail);
    Some(((used.saturating_mul(100)) / total).min(100) as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn aimd_backs_off_on_overload_and_recovers_additively_on_healthy_samples() {
        let lim = AdaptiveConcurrencyLimiter::new(8);
        assert_eq!(lim.snapshot().2, 8);
        lim.record_sample(50.0, true);
        assert!(lim.snapshot().2 < 8, "overload must multiplicatively reduce concurrency limit");
        let after_drop = lim.snapshot().2;

        // Drive high-water mark up via real permits, then feed steady RTT samples.
        let mut held = Vec::new();
        for _ in 0..after_drop {
            held.push(lim.acquire().await.unwrap());
        }
        drop(held);
        for _ in 0..8 {
            lim.record_sample(10.0, false);
        }
        assert!(lim.snapshot().2 > after_drop, "healthy samples should trigger AIMD additive recovery");
    }

    #[tokio::test]
    async fn gradient2_throttles_when_short_rtt_spikes_above_long_ewma() {
        let lim = AdaptiveConcurrencyLimiter::new(6);
        for _ in 0..6 {
            lim.record_sample(10.0, false);
        }
        let baseline = lim.snapshot().2;
        // Latency jump >3x causes short EWMA to overtake long EWMA -> gradient < 0.72.
        for _ in 0..4 {
            lim.record_sample(80.0, false);
        }
        assert!(lim.snapshot().2 < baseline, "Gradient2 must trim concurrency on rising queueing delay");
    }

    #[test]
    fn linux_memory_pressure_probe_parses_real_proc_and_bounds_limit() {
        let pct = probe_linux_memory_pressure_pct();
        assert!(pct <= 100);
        let lim = AdaptiveConcurrencyLimiter::new(8);
        {
            let mut st = lim.inner.state.lock();
            st.last_mem_check = Some(Instant::now());
            st.cached_mem_pct = 92;
            assert_eq!(effective_limit_locked(&st), 1);
            st.cached_mem_pct = 82;
            assert_eq!(effective_limit_locked(&st), 4);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cgroup_v2_working_set_excludes_reclaimable_inactive_file_cache() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("memory.max"), "16000000000\n").unwrap();
        std::fs::write(dir.path().join("memory.current"), "15360000000\n").unwrap();
        std::fs::write(
            dir.path().join("memory.stat"),
            "anon 2560000000\nfile 11200000000\ninactive_file 10080000000\nactive_file 1120000000\n",
        )
        .unwrap();
        // 15.36 GB total minus 10.08 GB reclaimable inactive_file = 5.28 GB working set (33%), not 96%.
        assert_eq!(read_cgroup_v2_memory_pct_at(dir.path()), Some(33));

        // High non-reclaimable anon working set (92%) must still register critical pressure.
        std::fs::write(dir.path().join("memory.current"), "15000000000\n").unwrap();
        std::fs::write(dir.path().join("memory.stat"), "anon 14720000000\ninactive_file 280000000\n").unwrap();
        assert_eq!(read_cgroup_v2_memory_pct_at(dir.path()), Some(92));

        // Missing memory.stat safely falls back to memory.current without underflow/panic.
        std::fs::remove_file(dir.path().join("memory.stat")).unwrap();
        assert_eq!(read_cgroup_v2_memory_pct_at(dir.path()), Some(93));
    }
}
