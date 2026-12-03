-- Adds Checkmk 2.x multi-site mTLS CA/registration state and HW/SW host inventory tables.

ALTER TABLE hosts ADD COLUMN agent_tls_uuid TEXT;

CREATE TABLE IF NOT EXISTS agent_ca_state (
    id                 INTEGER PRIMARY KEY CHECK (id = 1),
    ca_cert_pem        TEXT NOT NULL,
    ca_key_encrypted   BLOB NOT NULL,
    site_cert_pem      TEXT NOT NULL,
    site_key_encrypted BLOB NOT NULL,
    created_at         TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE TABLE IF NOT EXISTS agent_tls_registrations (
    uuid          TEXT PRIMARY KEY,
    host_id       TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    agent_cert_pem TEXT NOT NULL,
    registered_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    renewed_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_agent_tls_host ON agent_tls_registrations(host_id);

CREATE TABLE IF NOT EXISTS host_inventory (
    host_id        TEXT PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
    total_entries  INTEGER NOT NULL DEFAULT 0,
    inventory_json TEXT NOT NULL,
    updated_at_utc TEXT NOT NULL
);
