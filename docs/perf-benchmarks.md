# Release Performance Benchmarks (`agent-swarm-orchestrator`)

Run the zero-mock `--release` benchmark harness against a scratch directory:

```bash
cargo run --locked --release -p agent-swarm-orchestrator --example perf_bench \
  -- --work-dir target/perf-bench-work --out target/perf-bench-results.json
```

## Baseline vs. Candidate (`--release`, Linux `x86_64`)

Baseline commit: `efbf4ef` (`main`), compared with `--strict` Mann-Whitney U gating (`alpha = 0.05`, `minSamples = 5`, `maxRegressionPct = 5%`):

| Benchmark | Baseline (p50 / p95) | Candidate (p50 / p95) | Delta p50 | Delta p95 | p-value | Memory | Verdict |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `dispatch_latency_p50` | 2.269 / 2.298 ms (n=7) | 2.188 / 2.510 ms (n=7) | -3.59% | +9.25% | 0.3176 | 13.55 MiB (+0.32%) | unchanged |
| `dispatch_latency_p95` | 3.933 / 4.028 ms (n=7) | 3.660 / 3.986 ms (n=7) | -6.93% | -1.04% | 0.2086 | 13.55 MiB (+0.32%) | inconclusive |
| `dispatch_latency_p99` | 3.940 / 4.203 ms (n=7) | 3.701 / 4.120 ms (n=7) | -6.05% | -1.98% | 0.1649 | 13.55 MiB (+0.32%) | inconclusive |
| `quiet_tenant_wait_p99` | 310.2 / 312.9 ms (n=7) | 130.9 / 132.2 ms (n=7) | -57.80% | -57.76% | 0.0006 | 13.93 MiB (+1.65%) | improved |
| `shared_slot_bin_pack_slots` | 2.000 / 2.000 slots (n=5) | 1.000 / 1.000 slots (n=5) | -50.00% | -50.00% | 0.0079 | 13.96 MiB (+1.19%) | improved |
| `trim_tasks_eviction` | 54.502 / 56.231 ms (n=7) | 51.108 / 53.281 ms (n=7) | -6.23% | -5.25% | 0.1282 | 18.52 MiB (+1.46%) | inconclusive |
| `idle_scale_down` | 2.398 / 2.714 ms (n=5) | 2.322 / 2.539 ms (n=5) | -3.18% | -6.46% | 0.4206 | 18.66 MiB (+1.44%) | unchanged |

- Summary: `7 total — 2 improved, 0 regressed, 2 unchanged, 3 inconclusive, 0 added, 0 removed (gate: PASS, strict)`.
- Process hygiene: `zombies: 0` after `shutdown`.
