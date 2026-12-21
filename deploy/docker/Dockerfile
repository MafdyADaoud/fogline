# syntax=docker/dockerfile:1.7
# Multi-stage Dockerfile for self-hosted and air-gapped Fogline deployments.
# Requires Rust 1.95 (workspace MSRV).
#
# Standard build:
#   docker build -f deploy/docker/Dockerfile -t fogline:0.1.0 .
#
# Air-gapped build (with pre-vendored crates via `cargo vendor`):
#   docker build -f deploy/docker/Dockerfile --build-arg CARGO_OFFLINE=--offline -t fogline:0.1.0 .

FROM rust:1.95-bookworm AS builder

WORKDIR /src

# Optional flag for offline/air-gapped builds with a vendored `.cargo/config.toml`.
ARG CARGO_OFFLINE=""

# Install build dependencies required by bundled SQLite / TLS crates if needed.
RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config \
    && rm -rf /var/lib/apt/lists/*

# Copy workspace manifests, crates, and committed policy schemas.
COPY Cargo.toml Cargo.lock rust-toolchain.toml rustfmt.toml ./
COPY crates ./crates
COPY schemas ./schemas

RUN cargo build --release --locked ${CARGO_OFFLINE} -p fogline --bin fogline

# Minimal non-root runtime image.
FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    git \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 65532 fogline \
    && useradd --uid 65532 --gid 65532 --home-dir /nonexistent --shell /usr/sbin/nologin fogline \
    && mkdir -p /data /workspace /etc/fogline \
    && chown -R 65532:65532 /data /workspace

COPY --from=builder /src/target/release/fogline /usr/local/bin/fogline

USER 65532:65532
WORKDIR /workspace

ENV FOGLINE_AIRGAPPED=0

EXPOSE 8787

ENTRYPOINT ["/usr/local/bin/fogline"]
CMD ["--help"]
