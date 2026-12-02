# RustMon Push Protocol Specification (`PUSH_PROTOCOL.md`)

Version: `1.0`  
Applies to: `crates/shared-proto`, `crates/ingest-push`, `crates/proxy`, and existing `cmkagent-rust` Push Agents.

---

## 1. Authentication & Security

All push endpoints require an HTTP `Authorization` header:

```
Authorization: Bearer <raw_token>
```

- The server computes `SHA-256` lowercase hex of `<raw_token>` and looks up `api_tokens` where `is_active = 1`.
- Token scopes:
  - `agent_push`: Allowed on `POST /api/v1/push/agent`. If `bound_host_id` is set on the token, the payload `host_id` **must** match `bound_host_id` (otherwise HTTP `403 Forbidden`).
  - `satellite_proxy`: Allowed on `POST /api/v1/push/batch` (and `POST /api/v1/push/agent` if proxying local agents). If `branch_id` is set on the token, `CheckBatch.branch_id` **must** match.
  - `enrollment`: Reserved for host auto-registration workflows.
- On valid authentication, `api_tokens.last_used_utc` is updated asynchronously/non-blockingly.

---

## 2. Core Data Model (`shared-proto`)

### 2.1 Enums

- **`CheckSource`**:
  - `AgentPush`
  - `SatelliteProxy`
  - `CentralFallback`
- **`HostState`** (`u8` wire/DB compatible):
  - `0` = `Up`
  - `1` = `Down`
  - `2` = `Unreachable`
  - `4` = `Pending`
- **`ServiceState`** (`u8` Checkmk-compatible):
  - `0` = `Ok`
  - `1` = `Warn`
  - `2` = `Crit`
  - `3` = `Unknown`
  - `4` = `Pending`

### 2.2 `MetricPoint`

```json
{
  "key": "cpu_pct",
  "value": 42.5,
  "unit": "%",
  "warn": 80.0,
  "crit": 95.0,
  "min": 0.0,
  "max": 100.0
}
```

### 2.3 `CheckResult`

Represents either a host-level check (`service_name: null`) or a service-level check (`service_name: "CPU_Utilization"`).

```json
{
  "host_id": "depo-sby-kasir-01",
  "service_name": "CPU_Utilization",
  "state": 0,
  "summary": "Total CPU: 42.5%",
  "metrics": [
    {
      "key": "cpu_pct",
      "value": 42.5,
      "unit": "%",
      "warn": 80.0,
      "crit": 95.0,
      "min": 0.0,
      "max": 100.0
    }
  ],
  "timestamp_utc": "2026-12-02T02:50:00Z",
  "ttl_sec": 180
}
```

### 2.4 `CheckBatch`

Envelope routed from `ingest-push` / `poller-snmp` / `poller-net` into `state-engine` via `mpsc(4096)` and sent over HTTP by `rustmon-proxy`.

```json
{
  "batch_id": "b-01J...",
  "source": "SatelliteProxy",
  "branch_id": "depo-surabaya",
  "proxy_host_id": "depo-sby-proxy-01",
  "sent_at_utc": "2026-12-02T02:50:01Z",
  "is_historical_replay": false,
  "results": [ /* CheckResult[] */ ]
}
```

---

## 3. Endpoints

### 3.1 `POST /api/v1/push/agent`

- **Payload size limit:** `512 KB` (`524_288` bytes). Exceeding returns `413 Payload Too Large`.
- **Supported `Content-Type` formats:**

#### Format A: `application/json` (`AgentPushPayload`)

```json
{
  "host_id": "depo-sby-kasir-01",
  "hostname": "KASIR-SBY-01",
  "agent_os": "windows",
  "agent_version": "1.0.2",
  "branch_id": "depo-surabaya",
  "timestamp_utc": "2026-12-02T02:50:00Z",
  "ttl_sec": 180,
  "services": [
    {
      "service_name": "CPU_Utilization",
      "state": 0,
      "summary": "CPU 12%",
      "metrics": [{ "key": "load", "value": 12.0, "unit": "%", "warn": 85.0, "crit": 95.0 }]
    }
  ]
}
```

#### Format B: `text/plain` (Legacy/Existing `cmkagent-rust` Compatibility)

Compatible directly with `cmkagent-rust` (`Content-Type: text/plain; charset=utf-8`):

- Optional headers: `X-CMK-Hostname`, `X-CMK-Agent-Version`, `X-CMK-Transport`, `X-CMK-Timestamp`.
- Sections parsed:
  - `<<<check_mk>>>`: reads `Hostname:`, `AgentOS:`, `Version:`.
  - `<<<local:sep(0)>>>` and `<<<local:cached(epoch,ttl):sep(0)>>>`:
    `<state> "<service_name>" <perfdata_or_dash> <summary>`
    - Perfdata supports Checkmk semicolon format (`key=value[unit];warn;crit;min;max`) separated by spaces or `|` (as emitted by `cmkagent-rust`, e.g., `connections=5|rejected=0`).
    - Escaped literal `\n` in summary is preserved/normalized.
  - `<<<uptime>>>`: optional host uptime check extraction if present.
- Normalized into a `CheckBatch` with `source = CheckSource::AgentPush`.

- **Response (`202 Accepted`):**
  ```json
  {
    "status": "accepted",
    "host_id": "depo-sby-kasir-01",
    "accepted_results": 12,
    "historical_metrics_only": 0
  }
  ```

### 3.2 `POST /api/v1/push/batch`

- **Payload size limit:** `4 MB` (`4_194_304` bytes) compressed or uncompressed body. Decompressed output is also capped at `16 MB` to prevent zip-bomb OOM.
- **Compression:** Supports `Content-Encoding: gzip` (decompressed via `flate2::read::GzDecoder` inside `spawn_blocking` or bounded buffer).
- **Body:** JSON `CheckBatch` (`source` forced/validated as `SatelliteProxy` when coming from proxy token).
- **Response (`202 Accepted`):**
  ```json
  {
    "status": "accepted",
    "batch_id": "b-01J...",
    "branch_id": "depo-surabaya",
    "accepted_results": 148,
    "historical_metrics_only": 12
  }
  ```

---

## 4. Offline Historical Buffer Protection

When an agent or `rustmon-proxy` replays buffered data collected during an internet outage:

1. If `result.timestamp_utc <= host.last_seen_utc` (from DB/live state) **or** `batch.is_historical_replay == true && result.timestamp_utc <= host.last_seen_utc`:
   - `metrics` are still written to `metrics_raw` via the async batch writer so historical graphs remain continuous.
   - The result is **NOT** forwarded for live state transition or alerting (preventing false alerts from past outages).
2. Results with `timestamp_utc > host.last_seen_utc` (or when the host has no prior `last_seen_utc`) are forwarded into the `mpsc(4096)` pipeline to `state-engine` **and** their metrics are recorded in `metrics_raw`.
