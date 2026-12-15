# syntax=docker/dockerfile:1.7
# Hardened multi-stage, multi-arch (linux/amd64, linux/arm64) runtime image
# for `agent-swarmd` (plus `agent-swarm-guest` and `egress_guard.so`).
#
# glibc parity: Debian 12 bookworm builder (`rust:1-slim-bookworm`) ->
# `debian:bookworm-slim` runtime.
#
# Never bundles third-party proprietary agent CLIs or credentials.

ARG RUST_VERSION=1-slim-bookworm

FROM --platform=$BUILDPLATFORM rust:${RUST_VERSION} AS builder
ARG BUILDARCH
ARG TARGETARCH
ARG CARGO_BUILD_JOBS=4
WORKDIR /build

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       ca-certificates \
       gcc \
       libc6-dev \
       make \
       pkg-config \
       $( [ "${TARGETARCH}" = "arm64" ] && [ "${BUILDARCH}" != "arm64" ] && echo "gcc-aarch64-linux-gnu libc6-dev-arm64-cross" || true ) \
       $( [ "${TARGETARCH}" = "amd64" ] && [ "${BUILDARCH}" != "amd64" ] && echo "gcc-x86-64-linux-gnu libc6-dev-amd64-cross" || true ) \
    && rm -rf /var/lib/apt/lists/* \
    && if [ "${TARGETARCH}" = "arm64" ] && [ "${BUILDARCH}" != "arm64" ]; then rustup target add aarch64-unknown-linux-gnu; \
       elif [ "${TARGETARCH}" = "amd64" ] && [ "${BUILDARCH}" != "amd64" ]; then rustup target add x86_64-unknown-linux-gnu; \
       elif [ "${TARGETARCH}" != "${BUILDARCH}" ]; then echo "Unsupported cross-compile: ${BUILDARCH} -> ${TARGETARCH}" >&2; exit 1; fi

COPY Cargo.toml Cargo.lock LICENSE NOTICE README.md ./
COPY proto ./proto
COPY crates ./crates
COPY csrc ./csrc

ENV CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS}
RUN --mount=type=cache,id=cargo-reg-agent-swarm-${TARGETARCH},target=/usr/local/cargo/registry \
    --mount=type=cache,id=cargo-target-agent-swarm-${TARGETARCH},target=/build/target \
    set -eu; \
    if [ "${TARGETARCH}" = "arm64" ] && [ "${BUILDARCH}" != "arm64" ]; then \
      export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc; \
      export CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc; \
      TARGET_CC="aarch64-linux-gnu-gcc"; \
      cargo build --release --locked --target aarch64-unknown-linux-gnu \
        -p agent-swarm-server --bin agent-swarmd --bin agent-swarm-guest; \
      BIN_DIR="/build/target/aarch64-unknown-linux-gnu/release"; \
    elif [ "${TARGETARCH}" = "amd64" ] && [ "${BUILDARCH}" != "amd64" ]; then \
      export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc; \
      export CC_x86_64_unknown_linux_gnu=x86_64-linux-gnu-gcc; \
      TARGET_CC="x86_64-linux-gnu-gcc"; \
      cargo build --release --locked --target x86_64-unknown-linux-gnu \
        -p agent-swarm-server --bin agent-swarmd --bin agent-swarm-guest; \
      BIN_DIR="/build/target/x86_64-unknown-linux-gnu/release"; \
    elif [ "${TARGETARCH}" = "${BUILDARCH}" ]; then \
      TARGET_CC="gcc"; \
      cargo build --release --locked \
        -p agent-swarm-server --bin agent-swarmd --bin agent-swarm-guest; \
      BIN_DIR="/build/target/release"; \
    else \
      echo "Unsupported cross-compile: ${BUILDARCH} -> ${TARGETARCH}" >&2; \
      exit 1; \
    fi; \
    make -C csrc/egress_guard clean; \
    make -C csrc/egress_guard CC="${TARGET_CC}"; \
    install -Dm0755 "${BIN_DIR}/agent-swarmd" /out/usr/local/bin/agent-swarmd; \
    install -Dm0755 "${BIN_DIR}/agent-swarm-guest" /out/usr/local/bin/agent-swarm-guest; \
    install -Dm0755 csrc/egress_guard/egress_guard.so /out/opt/agent-swarm/egress_guard.so; \
    install -Dm0644 LICENSE /out/usr/share/doc/agent-swarm/LICENSE; \
    install -Dm0644 NOTICE /out/usr/share/doc/agent-swarm/NOTICE

FROM debian:bookworm-slim AS runtime

LABEL org.opencontainers.image.title="agent-swarmd" \
      org.opencontainers.image.description="Sandboxed multi-agent orchestration control-plane daemon" \
      org.opencontainers.image.url="https://github.com/omnisolo-llc/omni-agent-swarm" \
      org.opencontainers.image.source="https://github.com/omnisolo-llc/omni-agent-swarm" \
      org.opencontainers.image.vendor="OmniSolo LLC" \
      org.opencontainers.image.licenses="Apache-2.0"

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 1000 --system agent \
    && useradd --uid 1000 --gid 1000 --system --home-dir /var/lib/agent-swarm --shell /usr/sbin/nologin agent \
    && mkdir -p /etc/agent-swarm /opt/agent-swarm /var/lib/agent-swarm /var/tmp/agent-swarm \
    && chown 1000:1000 /var/lib/agent-swarm /var/tmp/agent-swarm \
    && chmod 0755 /etc/agent-swarm /opt/agent-swarm /var/lib/agent-swarm /var/tmp/agent-swarm

COPY --from=builder /out/usr/local/bin/agent-swarmd /usr/local/bin/agent-swarmd
COPY --from=builder /out/usr/local/bin/agent-swarm-guest /usr/local/bin/agent-swarm-guest
COPY --from=builder /out/opt/agent-swarm/egress_guard.so /opt/agent-swarm/egress_guard.so
COPY --from=builder /out/usr/share/doc/agent-swarm/LICENSE /usr/share/doc/agent-swarm/LICENSE
COPY --from=builder /out/usr/share/doc/agent-swarm/NOTICE /usr/share/doc/agent-swarm/NOTICE

ENV MALLOC_ARENA_MAX=2 \
    HOME=/tmp \
    TMPDIR=/tmp \
    RUST_LOG=info

EXPOSE 7878
USER 1000:1000
ENTRYPOINT ["/usr/local/bin/agent-swarmd"]
