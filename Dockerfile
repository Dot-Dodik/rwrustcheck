# --- Stage 1: Build Frontend Statis (Web UI Checkmk-Parity) ---
FROM node:22-alpine AS ui-builder
WORKDIR /ui
COPY web-ui/package*.json ./
RUN npm ci
COPY web-ui/ ./
RUN npm run build

# --- Stage 2: Build Rust Server Binary ---
FROM rust:alpine AS rust-builder
RUN apk add --no-cache musl-dev pkgconfig
WORKDIR /app

COPY Cargo.toml Cargo.lock* ./
COPY crates ./crates
# Salin hasil build UI agar langsung di-embed ke binary lewat build.rs (include_bytes!)
COPY --from=ui-builder /ui/dist ./crates/web-api/static

RUN cargo build --release --bin rustmon-server

# --- Stage 3: Minimal Production Runtime (< 45 MB) ---
FROM alpine:3.21 AS runtime
RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -g 1000 rustmon \
    && adduser -D -u 1000 -G rustmon rustmon

WORKDIR /app
COPY --from=rust-builder /app/target/release/rustmon-server /usr/local/bin/rustmon-server
COPY templates/snmp /app/templates/snmp

RUN mkdir -p /data && chown -R rustmon:rustmon /data /app
USER rustmon

ENV RUSTMON_DB_PATH=/data/rustmon.db \
    RUSTMON_TEMPLATES_DIR=/app/templates/snmp \
    RUSTMON_BIND_ADDR=0.0.0.0:8080 \
    RUSTMON_RECEIVER_BIND_ADDR=0.0.0.0:8000 \
    RUST_LOG=info

EXPOSE 8080 8000
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1

ENTRYPOINT ["/usr/local/bin/rustmon-server"]
