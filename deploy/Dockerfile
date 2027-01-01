# syntax=docker/dockerfile:1
# Portable multi-stage container build (Linux ARM64 and AMD64).
# Generalized from DayPlan Dockerfile (94deebbcaaaf79d67d512f35be256eb49cdb6151).
# Single binary with embedded web UI, non-root distroless runtime, read-only rootfs compatible.
# Host-only recovery tool (foundry-admin) is intentionally NOT copied into the runtime image.
ARG RUST_VERSION=1.100.0
ARG NODE_MAJOR=24
ARG WEB_DIR=web-template
ARG CARGO_PKG=foundry-server
ARG BIN_NAME=foundry-server

FROM node:${NODE_MAJOR}-bookworm-slim AS web
ARG WEB_DIR
ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0 CI=true
RUN corepack enable
WORKDIR /src/web
COPY ${WEB_DIR}/package.json ${WEB_DIR}/pnpm-lock.yaml ${WEB_DIR}/.npmrc ./
RUN --mount=type=cache,id=foundry-pnpm,target=/root/.local/share/pnpm/store \
    pnpm install --frozen-lockfile
COPY ${WEB_DIR}/ ./
RUN pnpm build

FROM rust:${RUST_VERSION}-bookworm AS build
ARG TARGETARCH
ARG CARGO_BUILD_JOBS=2
ARG CARGO_PKG
ARG BIN_NAME
ARG WEB_DIR
ENV CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS}
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY --from=web /src/web/dist ${WEB_DIR}/dist
RUN --mount=type=cache,id=foundry-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=foundry-target-${TARGETARCH},target=/src/target \
    cargo build --release --locked -p ${CARGO_PKG} \
    && cp target/release/${BIN_NAME} /app-server

RUN mkdir -p /rootfs/data/db /rootfs/data/storage

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /app-server /usr/local/bin/app-server
COPY --from=build --chown=65532:65532 /rootfs/data /data
ENV FOUNDRY_BIND=0.0.0.0:8080 \
    FOUNDRY_DATA_DIR=/data
VOLUME /data
EXPOSE 8080
USER nonroot
ENTRYPOINT ["/usr/local/bin/app-server"]
