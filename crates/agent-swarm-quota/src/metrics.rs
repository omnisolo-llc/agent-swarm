//! Lock-light metrics registry and Prometheus text exposition.

use crate::ledger::ScopeSnapshot;
use crate::payer_wire;
use crate::pool::SlotStatus;
use parking_lot::RwLock;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

type LabelSet = Vec<(String, String)>;
type Family = BTreeMap<LabelSet, AtomicU64>;

#[derive(Debug, Default)]
struct Inner {
    counters: BTreeMap<String, Family>,
    gauges: BTreeMap<String, Family>,
    help: BTreeMap<String, String>,
}

/// Registry of labelled counters (`u64`) and gauges (`f64`).
///
/// Updates to an existing series take a shared read lock plus one atomic
/// operation; only the first observation of a new series takes the write lock.
#[derive(Debug, Default)]
pub struct MetricsRegistry {
    inner: RwLock<Inner>,
}

fn sanitize_name(name: &str, allow_colon: bool) -> String {
    let mut out: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' || (allow_colon && c == ':') { c } else { '_' })
        .collect();
    if out.is_empty() || out.starts_with(|c: char| c.is_ascii_digit()) {
        out.insert(0, '_');
    }
    out
}

fn label_set(labels: &[(&str, &str)]) -> LabelSet {
    let mut set: LabelSet = labels.iter().map(|(k, v)| (sanitize_name(k, false), (*v).to_owned())).collect();
    set.sort();
    set.dedup_by(|a, b| a.0 == b.0);
    set
}

fn update(families: &RwLock<Inner>, gauge: bool, name: &str, labels: &[(&str, &str)], f: impl Fn(&AtomicU64)) {
    let name = sanitize_name(name, true);
    let labels = label_set(labels);
    {
        let inner = families.read();
        let map = if gauge { &inner.gauges } else { &inner.counters };
        if let Some(cell) = map.get(&name).and_then(|fam| fam.get(&labels)) {
            f(cell);
            return;
        }
    }
    let mut inner = families.write();
    let map = if gauge { &mut inner.gauges } else { &mut inner.counters };
    let initial = if gauge { 0.0_f64.to_bits() } else { 0 };
    let fam = map.entry(name).or_default();
    if !fam.contains_key(&labels) && fam.len() >= MAX_SERIES_PER_FAMILY {
        return;
    }
    let cell = fam.entry(labels).or_insert_with(|| AtomicU64::new(initial));
    f(cell);
}

impl MetricsRegistry {
    /// Empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the `# HELP` text of a metric family.
    pub fn describe(&self, name: &str, help: &str) {
        self.inner.write().help.insert(sanitize_name(name, true), help.to_owned());
    }

    /// Add `by` to a counter (saturating at `u64::MAX`).
    pub fn inc_counter(&self, name: &str, labels: &[(&str, &str)], by: u64) {
        update(&self.inner, false, name, labels, |cell| {
            let mut current = cell.load(Ordering::Relaxed);
            while let Err(actual) =
                cell.compare_exchange_weak(current, current.saturating_add(by), Ordering::Relaxed, Ordering::Relaxed)
            {
                current = actual;
            }
        });
    }

    /// Set a gauge.
    pub fn set_gauge(&self, name: &str, labels: &[(&str, &str)], value: f64) {
        update(&self.inner, true, name, labels, |cell| cell.store(value.to_bits(), Ordering::Relaxed));
    }

    /// Current counter value (0 when absent).
    pub fn counter(&self, name: &str, labels: &[(&str, &str)]) -> u64 {
        let inner = self.inner.read();
        inner
            .counters
            .get(&sanitize_name(name, true))
            .and_then(|f| f.get(&label_set(labels)))
            .map_or(0, |c| c.load(Ordering::Relaxed))
    }

    /// Current gauge value (`None` when absent).
    pub fn gauge(&self, name: &str, labels: &[(&str, &str)]) -> Option<f64> {
        let inner = self.inner.read();
        inner
            .gauges
            .get(&sanitize_name(name, true))
            .and_then(|f| f.get(&label_set(labels)))
            .map(|c| f64::from_bits(c.load(Ordering::Relaxed)))
    }
}

const MAX_SERIES_PER_FAMILY: usize = 4096;

fn escape_label_value(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for c in v.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn escape_help(v: &str) -> String {
    v.replace('\\', "\\\\").replace('\n', "\\n").replace('\r', "\\r")
}

fn format_f64(v: f64) -> String {
    if v.is_nan() {
        "NaN".into()
    } else if v == f64::INFINITY {
        "+Inf".into()
    } else if v == f64::NEG_INFINITY {
        "-Inf".into()
    } else {
        format!("{v}")
    }
}

fn write_labels(out: &mut String, labels: &[(String, String)]) {
    if labels.is_empty() {
        return;
    }
    out.push('{');
    for (i, (k, v)) in labels.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(out, "{k}=\"{}\"", escape_label_value(v));
    }
    out.push('}');
}

/// Accumulates one metric family before it is written.
struct FamilyWriter<'o> {
    out: &'o mut String,
}

impl FamilyWriter<'_> {
    fn family(&mut self, name: &str, kind: &str, help: &str, samples: &[(LabelSet, String)]) {
        if samples.is_empty() {
            return;
        }
        let _ = writeln!(self.out, "# HELP {name} {}", escape_help(help));
        let _ = writeln!(self.out, "# TYPE {name} {kind}");
        for (labels, value) in samples {
            self.out.push_str(name);
            write_labels(self.out, labels);
            let _ = writeln!(self.out, " {value}");
        }
    }
}

fn slot_labels(s: &SlotStatus) -> LabelSet {
    vec![
        ("account".into(), s.account.clone()),
        ("payer".into(), payer_wire(s.payer).into()),
        ("provider".into(), s.provider.clone()),
        ("slot".into(), s.slot_id.clone()),
    ]
}

fn scope_labels(s: &ScopeSnapshot) -> LabelSet {
    vec![("payer".into(), payer_wire(s.scope.payer).into()), ("tenant".into(), s.scope.tenant.clone())]
}

/// Render the registry plus pool and ledger snapshots in the Prometheus text
/// exposition format (version 0.0.4).
pub fn render_prometheus(registry: &MetricsRegistry, pool: &[SlotStatus], ledger: &[ScopeSnapshot]) -> String {
    let mut out = String::new();
    let mut w = FamilyWriter { out: &mut out };

    type SlotMetric = (&'static str, &'static str, &'static str, fn(&SlotStatus) -> String);
    let slot_metrics: [SlotMetric; 7] = [
        ("agent_swarm_auth_slot_used_pct", "gauge", "Reported usage of the current quota window (percent).", |s| {
            format_f64(s.used_pct)
        }),
        ("agent_swarm_auth_slot_cooldown", "gauge", "1 when the slot is cooling down after exhaustion.", |s| {
            u8::from(s.cooldown_until_ms.is_some()).to_string()
        }),
        (
            "agent_swarm_auth_slot_cooldown_until_ms",
            "gauge",
            "Cooldown end in milliseconds since the Unix epoch (0 when none).",
            |s| s.cooldown_until_ms.unwrap_or(0).to_string(),
        ),
        ("agent_swarm_auth_slot_healthy", "gauge", "1 when the slot can be leased now.", |s| {
            u8::from(s.healthy).to_string()
        }),
        ("agent_swarm_auth_slot_in_flight", "gauge", "Outstanding leases on the slot.", |s| s.in_flight.to_string()),
        ("agent_swarm_auth_slot_leases_total", "counter", "Leases granted by the slot.", |s| {
            s.total_leases.to_string()
        }),
        ("agent_swarm_auth_slot_exhaustions_total", "counter", "Exhaustion signals received by the slot.", |s| {
            s.exhaustions.to_string()
        }),
    ];
    for (name, kind, help, value) in slot_metrics {
        let samples: Vec<(LabelSet, String)> = pool.iter().map(|s| (slot_labels(s), value(s))).collect();
        w.family(name, kind, help, &samples);
    }

    type ScopeMetric = (&'static str, &'static str, &'static str, fn(&ScopeSnapshot) -> Option<u64>);
    let scope_metrics: [ScopeMetric; 8] = [
        ("agent_swarm_budget_limit_micro_usd", "gauge", "Configured budget in micro-USD.", |s| s.budget_micro_usd),
        ("agent_swarm_budget_remaining_micro_usd", "gauge", "Remaining budget in micro-USD.", |s| {
            s.remaining_micro_usd
        }),
        ("agent_swarm_budget_reserved_micro_usd", "gauge", "Budget held by outstanding reservations.", |s| {
            Some(s.reserved_micro_usd)
        }),
        ("agent_swarm_budget_spent_micro_usd", "counter", "Committed spend in micro-USD.", |s| Some(s.spent_micro_usd)),
        ("agent_swarm_usage_input_tokens_total", "counter", "Committed prompt tokens.", |s| Some(s.input_tokens)),
        ("agent_swarm_usage_output_tokens_total", "counter", "Committed completion tokens.", |s| Some(s.output_tokens)),
        ("agent_swarm_usage_cached_input_tokens_total", "counter", "Committed cached prompt tokens.", |s| {
            Some(s.cached_input_tokens)
        }),
        ("agent_swarm_usage_tasks_total", "counter", "Committed tasks.", |s| Some(s.tasks)),
    ];
    for (name, kind, help, value) in scope_metrics {
        let samples: Vec<(LabelSet, String)> =
            ledger.iter().filter_map(|s| value(s).map(|v| (scope_labels(s), v.to_string()))).collect();
        w.family(name, kind, help, &samples);
    }

    let inner = registry.inner.read();
    for (gauge, map) in [(false, &inner.counters), (true, &inner.gauges)] {
        for (name, family) in map {
            let help = inner.help.get(name).cloned().unwrap_or_else(|| format!("agent-swarm metric {name}"));
            let samples: Vec<(LabelSet, String)> = family
                .iter()
                .map(|(labels, cell)| {
                    let raw = cell.load(Ordering::Relaxed);
                    let value = if gauge { format_f64(f64::from_bits(raw)) } else { raw.to_string() };
                    (labels.clone(), value)
                })
                .collect();
            w.family(name, if gauge { "gauge" } else { "counter" }, &help, &samples);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::{BudgetScope, UsageLedger};
    use crate::pool::{AuthPool, AuthSlot, PoolStrategy};
    use agent_swarm_core::{PayerMode, Usage};
    use std::sync::Arc;

    /// Minimal validator for the text exposition format.
    fn assert_valid_exposition(text: &str) {
        let mut typed = std::collections::HashSet::new();
        for line in text.lines() {
            assert!(!line.is_empty(), "blank line in exposition");
            if let Some(rest) = line.strip_prefix("# TYPE ") {
                let mut it = rest.split(' ');
                let name = it.next().unwrap();
                assert!(matches!(it.next(), Some("counter" | "gauge")), "{line}");
                assert!(typed.insert(name.to_owned()), "duplicate TYPE for {name}");
                continue;
            }
            if line.starts_with("# HELP ") {
                continue;
            }
            assert!(!line.starts_with('#'), "{line}");
            let (series, value) = line.rsplit_once(' ').unwrap();
            assert!(value.parse::<f64>().is_ok() || ["NaN", "+Inf", "-Inf"].contains(&value), "{line}");
            let name = series.split('{').next().unwrap();
            assert!(typed.contains(name), "sample before TYPE: {line}");
            assert!(name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':'), "{name}");
            if let Some(labels) = series.strip_prefix(name) {
                if !labels.is_empty() {
                    assert!(labels.starts_with('{') && labels.ends_with('}'), "{line}");
                }
            }
        }
    }

    #[test]
    fn counters_and_gauges() {
        let r = MetricsRegistry::new();
        r.inc_counter("tasks_total", &[("harness", "codex"), ("status", "ok")], 2);
        r.inc_counter("tasks_total", &[("status", "ok"), ("harness", "codex")], 3);
        assert_eq!(r.counter("tasks_total", &[("harness", "codex"), ("status", "ok")]), 5);
        r.inc_counter("tasks_total", &[], u64::MAX);
        r.inc_counter("tasks_total", &[], 1);
        assert_eq!(r.counter("tasks_total", &[]), u64::MAX);
        r.set_gauge("queue_depth", &[], 3.5);
        r.set_gauge("queue_depth", &[], 4.0);
        assert_eq!(r.gauge("queue_depth", &[]), Some(4.0));
        assert_eq!(r.gauge("missing", &[]), None);
        assert_eq!(r.counter("missing", &[]), 0);
    }

    #[test]
    fn concurrent_counter_increments_are_exact() {
        let r = Arc::new(MetricsRegistry::new());
        let hs: Vec<_> = (0..8)
            .map(|i| {
                let r = r.clone();
                std::thread::spawn(move || {
                    for _ in 0..1_000 {
                        r.inc_counter("hits", &[("shard", if i % 2 == 0 { "even" } else { "odd" })], 1);
                    }
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
        assert_eq!(r.counter("hits", &[("shard", "even")]) + r.counter("hits", &[("shard", "odd")]), 8_000);
    }

    #[test]
    fn renders_valid_prometheus_text() {
        const NOW: u64 = 1_764_000_000_000;
        let pool = AuthPool::new(
            PoolStrategy::MaxQuota,
            vec![
                AuthSlot::new("a", "codex", "ops \"team\"\nA\\B", PayerMode::NativeSubscription)
                    .with_env("API_TOKEN", "sk-supersecret"),
                AuthSlot::new("b", "codex", "b", PayerMode::ManagedApi),
            ],
        );
        pool.record_usage("a", 42.5, Some(NOW + 1_000));
        pool.mark_exhausted("b", &crate::frames::QuotaFrame::from_delay(60_000, NOW, "test"), NOW);
        let lease = pool.acquire("codex", NOW).unwrap();
        assert_eq!(lease.slot_id, "a");
        let ledger = UsageLedger::new();
        let scope = BudgetScope::new("acme", PayerMode::ManagedApi);
        ledger.set_budget(scope.clone(), 5_000_000);
        let res = ledger.reserve(&scope, 1_000).unwrap();
        let res2 = ledger.reserve(&scope, 2_000).unwrap();
        ledger.commit(res, &Usage { input_tokens: 10, output_tokens: 20, cached_input_tokens: 0, cost_micro_usd: 900 });
        ledger.reserve(&BudgetScope::new("acme", PayerMode::Local), 5).unwrap();

        let reg = MetricsRegistry::new();
        reg.describe("agent_swarm_tasks_total", "Tasks by status.\nMultiline \\ help");
        reg.inc_counter("agent_swarm_tasks_total", &[("status", "ok")], 7);
        reg.set_gauge("agent swarm-queue.depth", &[("bad-label", "x")], f64::NAN);
        reg.set_gauge("agent_swarm_ratio", &[], f64::INFINITY);

        let text = render_prometheus(&reg, &pool.status(NOW), &ledger.snapshot());
        assert_valid_exposition(&text);
        assert!(!text.contains("sk-supersecret"));
        assert!(!text.contains("API_TOKEN"));
        assert!(text.contains("# TYPE agent_swarm_auth_slot_used_pct gauge"));
        assert!(text.contains(
            "agent_swarm_auth_slot_used_pct{account=\"ops \\\"team\\\"\\nA\\\\B\",payer=\"native_subscription\",provider=\"codex\",slot=\"a\"} 42.5"
        ));
        assert!(text.contains(
            "agent_swarm_auth_slot_cooldown{account=\"b\",payer=\"managed_api\",provider=\"codex\",slot=\"b\"} 1"
        ));
        assert!(text.contains(&format!(
            "agent_swarm_auth_slot_cooldown_until_ms{{account=\"b\",payer=\"managed_api\",provider=\"codex\",slot=\"b\"}} {}",
            NOW + 60_000
        )));
        assert!(text.contains("agent_swarm_auth_slot_in_flight{account=\"ops \\\"team\\\"\\nA\\\\B\",payer=\"native_subscription\",provider=\"codex\",slot=\"a\"} 1"));
        assert!(text.contains("agent_swarm_budget_spent_micro_usd{payer=\"managed_api\",tenant=\"acme\"} 900"));
        assert!(text.contains("agent_swarm_budget_reserved_micro_usd{payer=\"managed_api\",tenant=\"acme\"} 2000"));
        assert!(text.contains("agent_swarm_budget_limit_micro_usd{payer=\"managed_api\",tenant=\"acme\"} 5000000"));
        assert!(text.contains("agent_swarm_budget_remaining_micro_usd{payer=\"managed_api\",tenant=\"acme\"} 4997100"));
        assert!(!text.contains("agent_swarm_budget_limit_micro_usd{payer=\"local\""));
        assert!(text.contains("agent_swarm_usage_tasks_total{payer=\"managed_api\",tenant=\"acme\"} 1"));
        assert!(text.contains("# HELP agent_swarm_tasks_total Tasks by status.\\nMultiline \\\\ help"));
        assert!(text.contains("agent_swarm_tasks_total{status=\"ok\"} 7"));
        assert!(text.contains("agent_swarm_queue_depth{bad_label=\"x\"} NaN"));
        assert!(text.contains("agent_swarm_ratio +Inf"));
        assert!(text.ends_with('\n'));
        pool.release(&lease);
        ledger.release(res2);
    }

    #[test]
    fn empty_render_is_empty() {
        assert_eq!(render_prometheus(&MetricsRegistry::new(), &[], &[]), "");
        assert_eq!(sanitize_name("9lives", true), "_9lives");
        assert_eq!(sanitize_name("", false), "_");
        assert_eq!(sanitize_name("a:b", false), "a_b");
    }
}
