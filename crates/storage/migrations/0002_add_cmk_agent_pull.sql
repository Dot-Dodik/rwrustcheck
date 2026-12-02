-- Adds 'cmk_agent_pull' to hosts.host_type CHECK constraint safely for existing and new databases.
-- Foreign-key checks are temporarily disabled by the storage initializer while SQLx runs this
-- table-rebuild migration inside its managed transaction.

CREATE TABLE hosts_new (
    id                  TEXT PRIMARY KEY,
    display_name        TEXT NOT NULL,
    folder_id           TEXT NOT NULL DEFAULT 'root' REFERENCES folders(id) ON DELETE RESTRICT,
    branch_id           TEXT REFERENCES branches(id) ON DELETE SET NULL,
    parent_host_id      TEXT REFERENCES hosts_new(id) ON DELETE SET NULL,
    host_type           TEXT NOT NULL CHECK (host_type IN ('cmk_agent_pull', 'push_agent', 'snmp_device', 'unifi_ap', 'icmp_only', 'satellite_proxy')),
    ip_address          TEXT,
    os_or_vendor        TEXT,
    snmp_template       TEXT,
    credential_id       TEXT REFERENCES encrypted_credentials(id) ON DELETE SET NULL,
    check_interval_sec  INTEGER NOT NULL DEFAULT 60,
    ttl_sec             INTEGER NOT NULL DEFAULT 180,
    max_check_attempts  INTEGER NOT NULL DEFAULT 3,
    tags_json           TEXT NOT NULL DEFAULT '{}',
    state               INTEGER NOT NULL DEFAULT 4,
    state_type          TEXT NOT NULL DEFAULT 'HARD' CHECK (state_type IN ('SOFT', 'HARD')),
    current_attempt     INTEGER NOT NULL DEFAULT 1,
    is_flapping         INTEGER NOT NULL DEFAULT 0,
    is_acknowledged     INTEGER NOT NULL DEFAULT 0,
    ack_by              TEXT,
    ack_comment         TEXT,
    last_source         TEXT,
    last_seen_utc       TEXT,
    last_state_change   TEXT,
    summary             TEXT NOT NULL DEFAULT 'Pending initial check',
    is_enabled          INTEGER NOT NULL DEFAULT 1,
    created_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

INSERT INTO hosts_new (
    id, display_name, folder_id, branch_id, parent_host_id, host_type,
    ip_address, os_or_vendor, snmp_template, credential_id,
    check_interval_sec, ttl_sec, max_check_attempts, tags_json,
    state, state_type, current_attempt, is_flapping, is_acknowledged,
    ack_by, ack_comment, last_source, last_seen_utc, last_state_change,
    summary, is_enabled, created_at
)
SELECT
    id, display_name, folder_id, branch_id, parent_host_id, host_type,
    ip_address, os_or_vendor, snmp_template, credential_id,
    check_interval_sec, ttl_sec, max_check_attempts, tags_json,
    state, state_type, current_attempt, is_flapping, is_acknowledged,
    ack_by, ack_comment, last_source, last_seen_utc, last_state_change,
    summary, is_enabled, created_at
FROM hosts;

DROP TABLE hosts;
ALTER TABLE hosts_new RENAME TO hosts;

CREATE INDEX IF NOT EXISTS idx_hosts_branch ON hosts(branch_id);
CREATE INDEX IF NOT EXISTS idx_hosts_folder ON hosts(folder_id);
CREATE INDEX IF NOT EXISTS idx_hosts_parent ON hosts(parent_host_id);
