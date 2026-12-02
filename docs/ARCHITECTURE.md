# RustMon Architecture Specification

## 1. High-Level Topology

RustMon (`rwrustcheck`) uses a **Modular Monolith** Rust workspace producing two binaries:

1. **`rustmon-server`**: Central monitoring server deployed as a single static-UI-embedded container on OpenMediaVault (OMV).
2. **`rustmon-proxy`**: Lightweight branch satellite proxy (Mode 2) running SNMP/ICMP/TCP/UniFi pollers locally on branch LAN and pushing compressed batches to `rustmon-server` with an offline ring buffer.

```
[Push Agents: Linux / Windows / Android (cmkagent-rust)]
        │  POST /api/v1/push/agent (text/plain or JSON)
        ▼
┌──────────────────────────────────────────────────────────┐
│                     rustmon-server                       │
│  ┌──────────────┐   mpsc(4096)   ┌────────────────────┐  │
│  │ ingest-push  ├───────────────►│    state-engine    │  │
│  └──────────────┘                │  - DashMap Live    │  │
│  ┌──────────────┐   mpsc(4096)   │  - Soft/Hard/Flap  │  │
│  │ poller-snmp  ├───────────────►│  - Parent-Child    │  │
│  │ poller-net   │                │  - Branch Failover │  │
│  └──────────────┘                └─────────┬──────────┘  │
│                                            │             │
│           ┌────────────────┬───────────────┴──────────┐  │
│           ▼                ▼                          ▼  │
│   ┌──────────────┐  ┌─────────────┐         ┌──────────┐ │
│   │   storage    │  │  notifier   │         │ web-api  │ │
│   │ SQLite WAL + │  │ TG/WA/SMTP  │         │ REST+SSE │ │
│   │ Batch Writer │  │ + Spooler   │         │ + UI     │ │
│   └──────────────┘  └─────────────┘         └──────────┘ │
└──────────────────────────────────────────────────────────┘
        ▲
        │  POST /api/v1/push/batch (JSON + optional gzip)
[Satellite Proxy: rustmon-proxy at Branch LAN]
```

---

## 2. Workspace Crate Boundaries

| Crate | Responsibility | Key Dependencies |
| :--- | :--- | :--- |
| `shared-proto` | Wire DTOs (`CheckSource`, `CheckBatch`, `CheckResult`, `MetricPoint`, `AgentPushPayload`, Checkmk text payload parser), shared state enums (`HostState`, `ServiceState`, `StateType`, `BranchMode`). | `serde`, `serde_json`, `chrono`, `thiserror` |
| `storage` | SQLite WAL pool (`sqlx`), `0001_init.sql` migrations, AES-256-GCM credential cipher, CRUD repositories, bounded async metric batch writer (5s / 100 metrics), hourly compaction (`metrics_raw` -> `metrics_hourly`). | `sqlx`, `aes-gcm`, `sha2`, `tokio`, `thiserror` |
| `state-engine` | In-memory live state (`DashMap`), Soft/Hard transitions, flapping detection, stale TTL checker, parent-child suppression, branch hybrid failover state machine (`ACTIVE_PROXY` / `FALLBACK_DIRECT` / `RECOVERY_STABILIZING`), bounded `mpsc(4096)` pipeline. | `shared-proto`, `storage`, `dashmap`, `tokio` |
| `ingest-push` | Axum router for `POST /api/v1/push/agent` (512 KB) and `POST /api/v1/push/batch` (4 MB + gzip), Bearer SHA-256 token verification, offline historical timestamp guard, dual payload parsing (JSON + `cmkagent-rust` text). | `shared-proto`, `storage`, `axum`, `flate2`, `sha2` |
| `poller-snmp` | Generic YAML OID template loader (`templates/snmp/*.yaml`), async SNMPv2c/v3 poller with `Semaphore` concurrency limit, 64-bit counter wrap/reboot rate cache, RFC 3805 printer supplies mode. | `shared-proto`, `serde_yaml`, `tokio` |
| `poller-net` | Async ICMP ping, TCP/HTTP probe, UniFi Network Controller REST API client (`/api/s/{site}/stat/device`). | `shared-proto`, `reqwest`, `tokio` |
| `notifier` | Telegram Bot, WhatsApp Webhook Adapter, SMTP (`lettre`), notification rule matcher, bulk grouping, escalation timers, persistent SQLite retry spooler. | `storage`, `reqwest`, `lettre` |
| `web-api` | Argon2id + JWT HttpOnly RBAC middleware, Monitor & Setup REST APIs, SSE `/api/v1/events/stream`, atomic `Activate Changes` coordinator, embedded `web-ui` (`rust-embed`). | `axum`, `argon2`, `jsonwebtoken`, `rust-embed` |
| `server` | Binary `rustmon-server`: wires config, storage, state-engine, pollers, notifier, web-api + `/healthz` + `SIGTERM`/`SIGINT` graceful flush. | all internal crates, `anyhow` |
| `proxy` | Binary `rustmon-proxy`: runs `poller-snmp` & `poller-net` on branch LAN, buffers up to 500 batches offline, pushes gzip batches to central `ingest-push`. | `shared-proto`, `poller-snmp`, `poller-net`, `reqwest` |

---

## 3. Architectural Guardrails

1. **Zero Panic Policy:** No `.unwrap()`, `.expect()`, or `panic!()` in non-test code. Library crates use `thiserror`; binaries use `anyhow`.
2. **Non-Blocking Runtime:** No blocking I/O or CPU-heavy crypto/parsing on Tokio worker threads without `spawn_blocking` when appropriate. All inter-crate channels are bounded (`mpsc(4096)` for state ingestion, bounded metric batch channel).
3. **SQLite Contention Control:** Single write-friendly WAL pool (`max_connections=5`, `synchronous=NORMAL`, `busy_timeout=5000`, `cache_size=-16000`, `foreign_keys=ON`). Metrics are buffered and flushed in single transactions every 5 seconds or 100 metrics.
4. **Offline Buffer Safety:** Historical buffered checks (`timestamp_utc <= host.last_seen_utc`) are persisted to `metrics_raw` for gap-free graphs, while live state evaluation and alerting only process newer timestamps.
5. **Credential Hygiene:** Secrets are encrypted via AES-256-GCM before DB persistence and masked in logs and API responses. API push tokens are stored exclusively as SHA-256 hex digests.
