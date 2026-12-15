# Contributing to agent-swarm

Thanks for helping! This document covers how to contribute code, the
license policy every change must respect, and the build rules for this
repository.

## Developer Certificate of Origin (DCO)

All contributions are accepted under the [Developer Certificate of Origin
1.1](https://developercertificate.org/). By signing off a commit you certify
that you wrote the change (or otherwise have the right to submit it) under the
project's `Apache-2.0` license.

Sign off every commit:

```bash
git commit -s -m "orchestrator: honour expected_fence on reuse"
```

This appends a trailer such as:

```text
Signed-off-by: Jane Doe <jane@example.com>
```

Pull requests with unsigned commits cannot be merged. Fix with
`git rebase --signoff main` and force-push your branch.

No contributor license agreement (CLA) is required. Inbound contributions are
licensed under `Apache-2.0` ("inbound = outbound"), per Section 5 of the
Apache-2.0 License.

## License policy

- The project is licensed under **Apache-2.0** (see `LICENSE` and `NOTICE`).
- New **runtime** dependencies in any language (Rust `Cargo.toml`,
  TypeScript `package.json`, Python `pyproject.toml`) must use one of:
  `MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`,
  `Unicode-3.0`.
- **Prohibited:** `GPL-*`, `AGPL-*`, `LGPL-*`, `BSL`/`BUSL-*`, `SSPL-*`,
  `CC-BY-NC-*`, Commons Clause riders and any other source-available or
  non-commercial terms.
- Rust dependencies are enforced in CI with `cargo deny check` (`deny.toml`).
  For the SDKs, state the license of any new dependency in your PR
  description.
- **Never bundle proprietary agent binaries** (or their container images) in
  this repository, its releases or its default images. Third-party CLI agents
  are operator-installed under the vendor's own terms (BYOK). Drivers may only
  launch a binary that already exists on the operator's `PATH` or that the
  operator configured explicitly.
- Prefer well-maintained, permissively licensed libraries over bespoke code
  for standard concerns (HTTP, CLI parsing, serialization, caching).

## Build rules

### Rust workspace

```bash
# Keep build output OFF tmpfs (/tmp, /dev/shm, /run are not allowed).
export CARGO_TARGET_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/agent-swarm/cargo-target"

cargo fmt --all -- --check
cargo clippy --workspace --all-targets -j 16 -- -D warnings
cargo test --workspace -j 16
cargo deny check
```

- Edition 2024, MSRV `1.95` (see root `Cargo.toml`; guarded by `crates/agent-swarm-core/tests/workspace_msrv.rs` and the `msrv` CI job).
- Keep `cargo` jobs `<= 16`.
- Non-Rust SDKs (`sdks/python`, `sdks/ts`) are thin Protobuf wire adapters over `proto/agent_swarm/v1/swarm.proto`.
- Tests must be hermetic: no network, no real third-party agent binaries.
  Use the deterministic mock agent from `agent-swarm-harnesses`.

### Python SDK (`sdks/python`)

```bash
python3 -m venv .venv            # or a venv outside the repo
.venv/bin/pip install -e 'sdks/python[test]'
.venv/bin/pytest -q sdks/python
```

Tests use `httpx.MockTransport` and must not open sockets.

### TypeScript SDK (`sdks/ts`)

```bash
npm --prefix sdks/ts install
npm --prefix sdks/ts run typecheck
npm --prefix sdks/ts test
npm --prefix sdks/ts run build
```

The TS SDK has **zero runtime dependencies**; dev dependencies only.

### Protobuf (`proto/`)

`proto/agent_swarm/v1/swarm.proto` defines the canonical wire contract (`application/x-protobuf` and JSON mirror). Field
numbers are append-only: never renumber or reuse a removed field (mark it
`reserved`). If `protoc` is installed, validate with:

```bash
protoc -I proto --descriptor_set_out=/dev/null proto/agent_swarm/v1/swarm.proto
```

## Wire-contract changes

The Rust serde types in `crates/agent-swarm-core` are the source of truth.
Any change to them must update, in the same PR:

1. `proto/agent_swarm/v1/swarm.proto`
2. `sdks/python/src/agent_swarm/types.py` (and tests)
3. `sdks/ts/src/types.ts` (and tests)
4. The README if user-visible semantics change.

Additive, optional fields only within `v1`. Breaking changes require a new
API version.

## Security

Do not open public issues for vulnerabilities. Report privately via the
repository's security advisory form. Never commit secrets, tokens or real
credentials; tests must use obviously fake values.

## Pull request checklist

- [ ] Commits are signed off (DCO).
- [ ] `cargo fmt`, `clippy -D warnings`, `cargo test`, `cargo deny check` pass.
- [ ] SDK tests pass if SDKs or the wire contract changed.
- [ ] New dependencies are permissively licensed (listed above).
- [ ] No proprietary binaries, secrets or vendor-internal references added.
