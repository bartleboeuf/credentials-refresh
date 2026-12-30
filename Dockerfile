# syntax=docker/dockerfile:1
#
# Multi-stage build for the Rust credential broker.
# The final image contains only the broker binary, its license notices, and
# the state/runtime mount points. No shell, package manager, Python, or Rust
# toolchain is present.

ARG RUST_VERSION=1.100.1

# Pinned by digest for supply-chain integrity. Update deliberately.
FROM rust:1.100.1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS builder

# Install build dependencies. The optional CA secret is mounted only for this
# step; it is never copied into the runtime image.
# Example:
#   docker build --secret id=ca_bundle,src=/etc/ssl/certs/ca-certificates.crt .
RUN --mount=type=secret,id=ca_bundle,target=/run/secrets/ca_bundle,required=false \
    if [ -s /run/secrets/ca_bundle ]; then \
        cp /run/secrets/ca_bundle /usr/local/share/ca-certificates/corporate-ca.crt; \
    fi && \
    apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    cmake \
    perl \
    pkg-config \
    ca-certificates \
    && update-ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Use the toolchain preinstalled in the base image. Do not copy
# rust-toolchain.toml into the build context: it is for local development and
# would make rustup attempt a network sync.
ENV RUSTUP_TOOLCHAIN=${RUST_VERSION}

WORKDIR /build

# Copy only the files required to compile the broker. Never `COPY . .`.
COPY Cargo.toml Cargo.lock ./
COPY src ./src

RUN --mount=type=secret,id=ca_bundle,target=/run/secrets/ca_bundle,required=false \
    --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/build/target \
    if [ -s /run/secrets/ca_bundle ]; then \
        export CARGO_HTTP_CAINFO=/run/secrets/ca_bundle SSL_CERT_FILE=/run/secrets/ca_bundle; \
    fi && \
    cargo build --release --locked && \
    cp /build/target/release/credentials-refresh /usr/local/bin/credentials-refresh && \
    strip /usr/local/bin/credentials-refresh

# Runtime filesystem skeleton. Created in the builder so the final image does
# not need a shell or `mkdir`.
RUN mkdir -p /runtime/rootfs/var/lib/credentials-refresh \
             /runtime/rootfs/run/credentials-refresh \
             /runtime/rootfs/run/secrets \
             /runtime/rootfs/usr/local/bin \
             /runtime/rootfs/usr/share/doc/credentials-refresh && \
    cp /usr/local/bin/credentials-refresh /runtime/rootfs/usr/local/bin/ && \
    chown -R 10001:10001 /runtime/rootfs/var/lib/credentials-refresh \
                         /runtime/rootfs/run/credentials-refresh \
                         /runtime/rootfs/run/secrets && \
    chmod 0700 /runtime/rootfs/var/lib/credentials-refresh \
               /runtime/rootfs/run/credentials-refresh \
               /runtime/rootfs/run/secrets && \
    chmod 0755 /runtime/rootfs/usr/local/bin/credentials-refresh

# License notices for the broker and its third-party dependencies.
COPY LICENSE THIRD-PARTY-LICENSES.md /runtime/rootfs/usr/share/doc/credentials-refresh/

# Distroless glibc runtime: no shell, no package manager, no Python, no Rust.
# It contains only the shared libraries and CA certificates required to run
# the broker. The broker binary is the only application artifact copied.
FROM gcr.io/distroless/cc-debian13@sha256:d3060f1f46d2e4b2e11b5dfc1244df4402ec9f3e3cc2ecca5eae6bd1ee76890a AS runtime

COPY --from=builder /runtime/rootfs/ /

USER 10001:10001

# No shell is available, so health checks must use exec form.
HEALTHCHECK --interval=5s --timeout=2s --retries=12 \
    CMD ["/usr/local/bin/credentials-refresh", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/credentials-refresh"]
CMD ["serve"]
