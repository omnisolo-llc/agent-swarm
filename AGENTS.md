# agent-swarm Contributor & Agent Guidelines (`AGENTS.md`)

All contributors and coding agents working in this repository MUST follow the
rules below.

## 1. Zero Internal Code & Confidential Leak Policy

- It is strictly forbidden to reference any private or internal repositories,
  internal domains, private deployment configurations, personal host paths,
  real secrets/credentials, or proprietary vendor-internal tooling anywhere in
  source code, tests, comments, documentation, CI workflows, or commit
  messages.
- Keep all code, test fixtures, examples, and documentation 100% generic,
  vendor-neutral open source. Use RFC 2606 example domains (e.g.
  `example.com`, `broker.example.com`, `metadata.internal`) and obviously fake
  canary tokens in tests.
- Run `bash scripts/check_public_hygiene.sh` before every commit and pull
  request. Any hit is a hard blocker.

## 2. Rust-First Core + Thin Protobuf-Only SDKs

- **ALL** orchestration, warm-pool scheduling, session routing, fence tokens,
  harness supervision, sandbox provisioning, egress proxy enforcement, secret
  redaction, and quota/ledger accounting MUST live in compiled Rust crates under
  `crates/` (plus the Linux preload shim in `csrc/egress_guard/`).
- Non-Rust SDKs (`sdks/python`, `sdks/ts`, and any future language bindings)
  MUST remain **thin Protobuf wire adapters** communicating with `agent-swarmd`
  exclusively over the canonical contract in `proto/agent_swarm/v1/swarm.proto`
  (`application/x-protobuf` primary wire format, with optional JSON/SSE
  interoperability).
- Never duplicate orchestration, quota, sandbox, or security business logic
  in non-Rust SDKs.
- Keep `proto/agent_swarm/v1/swarm.proto` self-contained `proto3` with zero
  external `.proto` imports; field numbers are append-only (`reserved` on
  removal).

## 3. `Apache-2.0` & Permissive-Dependency License Policy

- This repository and its SDKs are licensed under **`Apache-2.0`**
  (`LICENSE` and `NOTICE`).
- All runtime dependencies across Rust (`Cargo.toml`), Python
  (`sdks/python/pyproject.toml`), and TypeScript (`sdks/ts/package.json`) MUST
  use commercial-friendly permissive licenses allowed in `deny.toml`:
  `MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`,
  `Unicode-3.0`.
- Copyleft, network-copyleft, source-available, and non-commercial licenses
  (`GPL-*`, `AGPL-*`, `LGPL-*`, `BSL`/`BUSL-*`, `SSPL-*`, `CC-BY-NC-*`,
  Commons Clause riders) are strictly prohibited.
- Never bundle or redistribute proprietary third-party CLI agent binaries or
  credentials.

## 4. Verification & PR Merge Gate

All four CI checks on `main` MUST pass before merging any pull request:

1. `rust-check-test-clippy`: `cargo fmt --all -- --check`,
   `cargo clippy --workspace --all-targets -- -D warnings`, and
   `cargo test --workspace --locked`.
2. `egress-guard-c`: `make -C csrc/egress_guard` (`-Wall -Wextra -Werror`) and
   `cargo test -p agent-swarm-sandbox --test egress_guard`.
3. `proto-and-sdks`: `protoc` schema validation on
   `proto/agent_swarm/v1/swarm.proto`, Python SDK `pytest`, and TypeScript SDK
   `npm run typecheck && npm test && npm run build`.
4. `security-leak-and-license-gate`: `bash scripts/check_public_hygiene.sh`
   and `cargo deny check licenses bans sources` (via `deny.toml`).

Keep local `CARGO_TARGET_DIR` off tmpfs (`/tmp`, `/dev/shm`, `/run`), e.g.
`CARGO_TARGET_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/agent-swarm/cargo-target"`,
keep build jobs bounded, and keep all tests hermetic (no live network or real
third-party binaries).
