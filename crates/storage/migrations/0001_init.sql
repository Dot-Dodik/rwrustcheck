-- =============================================================================
-- RustMon Initial Schema (SQLite WAL)
-- =============================================================================

-- -----------------------------------------------------------------------------
-- 1. RBAC, Users & Contact Groups (User, Admin, SysAdmin, Operator, SuperAdmin)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
    id                  TEXT PRIMARY KEY,
    username            TEXT NOT NULL UNIQUE,
    display_name        TEXT NOT NULL,
    password_hash       TEXT NOT NULL, -- Argon2id
    role                TEXT NOT NULL CHECK (role IN ('SuperAdmin', 'SysAdmin', 'BranchAdmin', 'Operator', 'User')),
    is_active           INTEGER NOT NULL DEFAULT 1,
    -- Profil Kontak Notifikasi
    email               TEXT,
    telegram_chat_id    TEXT,
    whatsapp_target     TEXT, -- Nomor 628xxx atau Group ID WA
    personal_timeperiod TEXT NOT NULL DEFAULT '24x7',
    notify_telegram     INTEGER NOT NULL DEFAULT 1,
    notify_whatsapp     INTEGER NOT NULL DEFAULT 0,
    notify_email        INTEGER NOT NULL DEFAULT 1,
    created_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE TABLE IF NOT EXISTS contact_groups (
    id          TEXT PRIMARY KEY, -- misal: 'cg-sysadmin-core', 'cg-admin-surabaya'
    name        TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE TABLE IF NOT EXISTS contact_group_members (
    group_id TEXT NOT NULL REFERENCES contact_groups(id) ON DELETE CASCADE,
    user_id  TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, user_id)
);

-- -----------------------------------------------------------------------------
-- 2. Timeperiods (Untuk Notifikasi & Escalation)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS timeperiods (
    id          TEXT PRIMARY KEY, -- misal: '24x7', 'jam_kerja'
    name        TEXT NOT NULL UNIQUE,
    rules_json  TEXT NOT NULL,    -- JSON jadwal per hari: {"mon": ["08:00-17:00"], ...}
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

INSERT OR IGNORE INTO timeperiods (id, name, rules_json) VALUES
('24x7', '24x7 Always', '{"mon":["00:00-24:00"],"tue":["00:00-24:00"],"wed":["00:00-24:00"],"thu":["00:00-24:00"],"fri":["00:00-24:00"],"sat":["00:00-24:00"],"sun":["00:00-24:00"]}'),
('jam_kerja', 'Jam Kerja (Senin-Sabtu 08:00-17:00)', '{"mon":["08:00-17:00"],"tue":["08:00-17:00"],"wed":["08:00-17:00"],"thu":["08:00-17:00"],"fri":["08:00-17:00"],"sat":["08:00-15:00"],"sun":[]}');

-- -----------------------------------------------------------------------------
-- 3. Branches (Cabang/Depo) & Hybrid Failover State (Mode 2 -> Mode 1)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS branches (
    id                      TEXT PRIMARY KEY, -- misal: 'depo-surabaya'
    name                    TEXT NOT NULL UNIQUE,
    polling_strategy        TEXT NOT NULL DEFAULT 'HYBRID_PROXY_FIRST'
                            CHECK (polling_strategy IN ('HYBRID_PROXY_FIRST', 'PROXY_ONLY', 'DIRECT_ONLY')),
    vpn_fallback_enabled    INTEGER NOT NULL DEFAULT 1,
    proxy_host_id           TEXT,             -- ID host mini-PC/Satellite Proxy cabang
    proxy_ttl_sec           INTEGER NOT NULL DEFAULT 90,
    recovery_confirm_count  INTEGER NOT NULL DEFAULT 2,
    -- Runtime State Failover
    current_mode            TEXT NOT NULL DEFAULT 'ACTIVE_PROXY'
                            CHECK (current_mode IN ('ACTIVE_PROXY', 'FALLBACK_DIRECT', 'RECOVERY_STABILIZING')),
    consecutive_proxy_ok    INTEGER NOT NULL DEFAULT 0,
    last_proxy_seen_utc     TEXT,
    last_mode_change_utc    TEXT,
    created_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

-- -----------------------------------------------------------------------------
-- 4. Folders (WATO Hierarchy & Attribute Inheritance)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS folders (
    id                        TEXT PRIMARY KEY,
    parent_folder_id          TEXT REFERENCES folders(id) ON DELETE CASCADE,
    name                      TEXT NOT NULL,
    branch_id                 TEXT REFERENCES branches(id) ON DELETE SET NULL,
    -- Atribut yang diwariskan ke sub-folder & host (NULL = warisi dari induk)
    default_parent_host_id    TEXT,
    default_check_interval    INTEGER,
    default_contact_group_id  TEXT REFERENCES contact_groups(id) ON DELETE SET NULL,
    default_snmp_cred_id      TEXT,
    tags_json                 TEXT NOT NULL DEFAULT '{}', -- {"vendor":"ruijie","tier":"branch"}
    created_at                TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    UNIQUE (parent_folder_id, name)
);

INSERT OR IGNORE INTO folders (id, parent_folder_id, name, default_check_interval)
VALUES ('root', NULL, 'Main', 60);

-- Scope akses BranchAdmin / User ke folder tertentu
CREATE TABLE IF NOT EXISTS user_folder_scopes (
    user_id   TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    folder_id TEXT NOT NULL REFERENCES folders(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, folder_id)
);

-- -----------------------------------------------------------------------------
-- 5. Kredensial Terenkripsi (AES-256-GCM) & API Tokens Agen Push
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS encrypted_credentials (
    id                  TEXT PRIMARY KEY,
    name                TEXT NOT NULL UNIQUE,
    cred_type           TEXT NOT NULL CHECK (cred_type IN ('snmp_v2c', 'snmp_v3', 'unifi_api', 'mikrotik_api')),
    -- Payload JSON terenkripsi AES-256-GCM (base64 nonce + ciphertext)
    ciphertext_b64      TEXT NOT NULL,
    created_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE TABLE IF NOT EXISTS api_tokens (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    token_hash      TEXT NOT NULL UNIQUE, -- SHA-256 hex dari Bearer Token
    scope           TEXT NOT NULL CHECK (scope IN ('agent_push', 'satellite_proxy', 'enrollment')),
    branch_id       TEXT REFERENCES branches(id) ON DELETE CASCADE,
    bound_host_id   TEXT,                 -- Opsional: kunci token ke 1 host_id spesifik
    is_active       INTEGER NOT NULL DEFAULT 1,
    last_used_utc   TEXT,
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

-- -----------------------------------------------------------------------------
-- 6. Hosts & Live Services State
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS hosts (
    id                  TEXT PRIMARY KEY, -- host_id unik, misal 'depo-sby-sw-poe-01'
    display_name        TEXT NOT NULL,
    folder_id           TEXT NOT NULL DEFAULT 'root' REFERENCES folders(id) ON DELETE RESTRICT,
    branch_id           TEXT REFERENCES branches(id) ON DELETE SET NULL,
    parent_host_id      TEXT REFERENCES hosts(id) ON DELETE SET NULL,
    host_type           TEXT NOT NULL CHECK (host_type IN ('push_agent', 'snmp_device', 'unifi_ap', 'icmp_only', 'satellite_proxy')),
    ip_address          TEXT,
    os_or_vendor        TEXT,             -- 'windows', 'linux', 'android', 'mikrotik', 'ruijie', 'unifi', 'printer'
    snmp_template       TEXT,             -- Nama file YAML di templates/snmp/, misal 'ruijie-switch-poe'
    credential_id       TEXT REFERENCES encrypted_credentials(id) ON DELETE SET NULL,
    check_interval_sec  INTEGER NOT NULL DEFAULT 60,
    ttl_sec             INTEGER NOT NULL DEFAULT 180,
    max_check_attempts  INTEGER NOT NULL DEFAULT 3,
    tags_json           TEXT NOT NULL DEFAULT '{}',
    -- Live Host State
    state               INTEGER NOT NULL DEFAULT 4, -- 0=UP, 1=DOWN, 2=UNREACH, 4=PENDING
    state_type          TEXT NOT NULL DEFAULT 'HARD' CHECK (state_type IN ('SOFT', 'HARD')),
    current_attempt     INTEGER NOT NULL DEFAULT 1,
    is_flapping         INTEGER NOT NULL DEFAULT 0,
    is_acknowledged     INTEGER NOT NULL DEFAULT 0,
    ack_by              TEXT,
    ack_comment         TEXT,
    last_source         TEXT, -- 'AgentPush', 'SatelliteProxy', 'CentralFallback'
    last_seen_utc       TEXT,
    last_state_change   TEXT,
    summary             TEXT NOT NULL DEFAULT 'Pending initial check',
    is_enabled          INTEGER NOT NULL DEFAULT 1,
    created_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_hosts_branch ON hosts(branch_id);
CREATE INDEX IF NOT EXISTS idx_hosts_folder ON hosts(folder_id);
CREATE INDEX IF NOT EXISTS idx_hosts_parent ON hosts(parent_host_id);

CREATE TABLE IF NOT EXISTS services_current (
    host_id             TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    service_name        TEXT NOT NULL,
    state               INTEGER NOT NULL DEFAULT 3, -- 0=OK, 1=WARN, 2=CRIT, 3=UNKNOWN
    state_type          TEXT NOT NULL DEFAULT 'HARD' CHECK (state_type IN ('SOFT', 'HARD')),
    current_attempt     INTEGER NOT NULL DEFAULT 1,
    is_flapping         INTEGER NOT NULL DEFAULT 0,
    is_acknowledged     INTEGER NOT NULL DEFAULT 0,
    ack_by              TEXT,
    ack_comment         TEXT,
    summary             TEXT NOT NULL DEFAULT '',
    metrics_json        TEXT NOT NULL DEFAULT '[]', -- Snapshot MetricPoint terbaru untuk Perf-O-Meter
    last_source         TEXT,
    last_check_utc      TEXT NOT NULL,
    last_state_change   TEXT NOT NULL,
    PRIMARY KEY (host_id, service_name)
);

CREATE INDEX IF NOT EXISTS idx_services_state ON services_current(state, is_acknowledged);

-- -----------------------------------------------------------------------------
-- 7. Event History, Scheduled Downtimes & Time-Series Metrics
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS state_events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    occurred_utc    TEXT NOT NULL,
    host_id         TEXT NOT NULL,
    service_name    TEXT, -- NULL jika event level Host
    prev_state      INTEGER NOT NULL,
    new_state       INTEGER NOT NULL,
    state_type      TEXT NOT NULL,
    source          TEXT NOT NULL,
    summary         TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_state_events_time ON state_events(occurred_utc DESC);
CREATE INDEX IF NOT EXISTS idx_state_events_host ON state_events(host_id, occurred_utc DESC);

CREATE TABLE IF NOT EXISTS scheduled_downtimes (
    id              TEXT PRIMARY KEY,
    scope_type      TEXT NOT NULL CHECK (scope_type IN ('host', 'service', 'folder', 'branch')),
    target_id       TEXT NOT NULL, -- host_id / folder_id / branch_id
    service_name    TEXT,          -- Terisi jika scope_type = 'service'
    start_utc       TEXT NOT NULL,
    end_utc         TEXT NOT NULL,
    comment         TEXT NOT NULL,
    created_by      TEXT NOT NULL,
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_downtimes_window ON scheduled_downtimes(start_utc, end_utc);

-- Retensi pendek: 7 hari (resolusi penuh, ditulis via batch 5 detik)
CREATE TABLE IF NOT EXISTS metrics_raw (
    ts_epoch        INTEGER NOT NULL, -- Unix epoch detik (hemat ruang & cepat di-index)
    host_id         TEXT NOT NULL,
    service_name    TEXT NOT NULL,
    metric_key      TEXT NOT NULL,
    value           REAL NOT NULL,
    unit            TEXT
);

CREATE INDEX IF NOT EXISTS idx_metrics_raw_lookup
    ON metrics_raw(host_id, service_name, metric_key, ts_epoch DESC);

-- Retensi panjang: 180 hari (hasil compaction tiap 1 jam)
CREATE TABLE IF NOT EXISTS metrics_hourly (
    hour_epoch      INTEGER NOT NULL, -- Dibulatkan ke awal jam (ts - ts % 3600)
    host_id         TEXT NOT NULL,
    service_name    TEXT NOT NULL,
    metric_key      TEXT NOT NULL,
    min_val         REAL NOT NULL,
    max_val         REAL NOT NULL,
    avg_val         REAL NOT NULL,
    samples         INTEGER NOT NULL,
    unit            TEXT,
    PRIMARY KEY (host_id, service_name, metric_key, hour_epoch)
);

-- -----------------------------------------------------------------------------
-- 8. Multi-Channel Notifier (Telegram, WhatsApp, SMTP), Rules & Retry Spooler
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS notification_channels (
    id              TEXT PRIMARY KEY, -- misal: 'tg-main', 'wa-waha', 'smtp-office'
    name            TEXT NOT NULL UNIQUE,
    provider        TEXT NOT NULL CHECK (provider IN ('telegram', 'whatsapp', 'smtp')),
    -- Config non-sensitif (endpoint URL, rate_limit_ms, payload_template, from_addr)
    config_json     TEXT NOT NULL,
    -- Secret terenkripsi AES-256-GCM (bot_token, wa_api_key, smtp_password)
    secret_b64      TEXT NOT NULL,
    is_enabled      INTEGER NOT NULL DEFAULT 1,
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE TABLE IF NOT EXISTS notification_rules (
    id                      TEXT PRIMARY KEY,
    priority                INTEGER NOT NULL DEFAULT 100,
    name                    TEXT NOT NULL,
    is_enabled              INTEGER NOT NULL DEFAULT 1,
    -- Kondisi pencocokan (JSON: branch_ids, folder_ids, host_regex, service_regex, events[])
    match_json              TEXT NOT NULL,
    timeperiod_id           TEXT NOT NULL DEFAULT '24x7' REFERENCES timeperiods(id),
    channel_id              TEXT NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE,
    contact_group_id        TEXT NOT NULL REFERENCES contact_groups(id) ON DELETE CASCADE,
    -- Eskalasi & Anti-Spam
    escalate_after_min      INTEGER NOT NULL DEFAULT 0,  -- 0 = langsung kirim; >0 = eskalasi jika belum Ack
    bulk_window_sec         INTEGER NOT NULL DEFAULT 0,  -- >0 = gabung alert dalam jendela N detik
    created_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE TABLE IF NOT EXISTS notification_spooler (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id         TEXT NOT NULL,
    channel_id      TEXT NOT NULL,
    recipient       TEXT NOT NULL, -- chat_id / nomor WA / email
    subject         TEXT NOT NULL,
    body_text       TEXT NOT NULL,
    body_html       TEXT,
    status          TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'SENT', 'FAILED')),
    retry_count     INTEGER NOT NULL DEFAULT 0,
    next_retry_utc  TEXT NOT NULL,
    last_error      TEXT,
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    sent_at_utc     TEXT
);

CREATE INDEX IF NOT EXISTS idx_spooler_pending ON notification_spooler(status, next_retry_utc);

-- -----------------------------------------------------------------------------
-- 9. Checkmk "Activate Changes" Staging Queue & Audit Log
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS pending_changes (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    actor           TEXT NOT NULL,
    entity_type     TEXT NOT NULL, -- 'host', 'folder', 'snmp_template', 'notif_rule', 'branch'
    entity_id       TEXT NOT NULL,
    action          TEXT NOT NULL, -- 'CREATE', 'UPDATE', 'DELETE'
    summary         TEXT NOT NULL,
    diff_json       TEXT,
    is_activated    INTEGER NOT NULL DEFAULT 0,
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    activated_at    TEXT
);

CREATE TABLE IF NOT EXISTS audit_log (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    occurred_utc    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    actor           TEXT NOT NULL,
    action          TEXT NOT NULL,
    target          TEXT NOT NULL,
    detail_json     TEXT
);
