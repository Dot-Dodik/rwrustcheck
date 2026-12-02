#!/usr/bin/env bash
set -euo pipefail

HOSTS="${HOSTS:-500}"
SERVICES_PER_HOST="${SERVICES_PER_HOST:-10}"
DURATION_SEC="${DURATION_SEC:-600}"
INTERVAL_SEC="${INTERVAL_SEC:-10}"
CONCURRENCY="${CONCURRENCY:-64}"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
echo "Running RustMon stress test (${HOSTS} hosts, $((HOSTS * SERVICES_PER_HOST)) services, ${DURATION_SEC}s)..."

exec cargo run --release --offline --manifest-path "${ROOT_DIR}/Cargo.toml" --example stress_load -p server -- \
  --hosts "${HOSTS}" \
  --services-per-host "${SERVICES_PER_HOST}" \
  --duration-sec "${DURATION_SEC}" \
  --interval-sec "${INTERVAL_SEC}" \
  --concurrency "${CONCURRENCY}"
