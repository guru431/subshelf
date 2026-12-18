SCHEMA = """
CREATE TABLE IF NOT EXISTS servers (
    name TEXT PRIMARY KEY,
    panel_url TEXT NOT NULL,
    api_token TEXT NOT NULL DEFAULT '',
    domain TEXT NOT NULL,
    country TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    position INTEGER NOT NULL DEFAULT 0,
    snapshot TEXT,
    snapshot_at TEXT,
    last_error TEXT,
    last_try_at TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS unique_domain ON servers(lower(rtrim(domain, '.')));
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY, at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
    object TEXT NOT NULL, result INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS server_titles (
    name TEXT PRIMARY KEY REFERENCES servers(name) ON DELETE CASCADE,
    title TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS groups (
    slug TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    servers TEXT NOT NULL,
    transports TEXT NOT NULL,
    announce TEXT NOT NULL DEFAULT '',
    uuid TEXT NOT NULL,
    token TEXT NOT NULL UNIQUE,
    enabled INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT '',
    published_at TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS external_sources (
    slug TEXT PRIMARY KEY NOT NULL REFERENCES groups(slug) ON DELETE CASCADE,
    url TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS source_series (
    slug TEXT PRIMARY KEY REFERENCES groups(slug) ON DELETE CASCADE,
    series INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS group_pairs (
    slug TEXT PRIMARY KEY REFERENCES groups(slug) ON DELETE CASCADE,
    selection TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS traffic_current (
    slug TEXT NOT NULL REFERENCES groups(slug) ON DELETE CASCADE,
    server TEXT NOT NULL, transport TEXT NOT NULL,
    checked_at TEXT NOT NULL, counted_at TEXT,
    up INTEGER, down INTEGER, online INTEGER, last_online INTEGER,
    issue TEXT NOT NULL,
    PRIMARY KEY(slug, server, transport)
);
CREATE TABLE IF NOT EXISTS traffic_daily (
    slug TEXT NOT NULL REFERENCES groups(slug) ON DELETE CASCADE,
    server TEXT NOT NULL, transport TEXT NOT NULL, day TEXT NOT NULL,
    up INTEGER, down INTEGER, online INTEGER,
    PRIMARY KEY(slug, server, transport, day)
);
CREATE INDEX IF NOT EXISTS traffic_by_day ON traffic_daily(day);
DROP TRIGGER IF EXISTS reset_group_counters;
DROP TRIGGER IF EXISTS reset_server_counters;
DROP TRIGGER IF EXISTS invalidate_server_snapshot;
CREATE TRIGGER IF NOT EXISTS reset_group_counters AFTER UPDATE OF uuid ON groups
WHEN OLD.uuid != NEW.uuid
BEGIN
    DELETE FROM traffic_current WHERE slug=NEW.slug AND server!='';
END;
CREATE TRIGGER IF NOT EXISTS reset_server_counters AFTER UPDATE OF panel_url, domain, enabled ON servers
WHEN OLD.panel_url != NEW.panel_url OR OLD.enabled != NEW.enabled
     OR lower(rtrim(OLD.domain, '.')) != lower(rtrim(NEW.domain, '.'))
BEGIN
    DELETE FROM traffic_current WHERE server=NEW.name;
END;
CREATE TABLE IF NOT EXISTS external_imports (
    slug TEXT PRIMARY KEY NOT NULL REFERENCES external_sources(slug) ON DELETE CASCADE,
    fingerprints TEXT NOT NULL,
    imported_at TEXT NOT NULL,
    added INTEGER NOT NULL,
    removed INTEGER NOT NULL,
    retained INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS external_import_nodes (
    slug TEXT PRIMARY KEY REFERENCES external_imports(slug) ON DELETE CASCADE,
    nodes TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS pending_deletes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server TEXT NOT NULL,
    email TEXT NOT NULL,
    UNIQUE (server, email)
);
CREATE TABLE IF NOT EXISTS panel_work (
    server TEXT PRIMARY KEY,
    panel_url TEXT NOT NULL,
    restart INTEGER NOT NULL DEFAULT 0
);
CREATE TRIGGER IF NOT EXISTS pin_panel AFTER INSERT ON pending_deletes
BEGIN
    INSERT OR IGNORE INTO panel_work(server, panel_url) SELECT name, panel_url FROM servers WHERE name=NEW.server;
END;
CREATE TABLE IF NOT EXISTS revocations (
    id INTEGER PRIMARY KEY,
    slug TEXT NOT NULL,
    title TEXT NOT NULL,
    action TEXT NOT NULL,
    created_at TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    uuid_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS revocation_servers (
    revocation_id INTEGER NOT NULL REFERENCES revocations(id),
    server TEXT NOT NULL,
    confirmed_at TEXT,
    detail TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (revocation_id, server)
);
CREATE TABLE IF NOT EXISTS external_revocations (
    id INTEGER PRIMARY KEY REFERENCES revocations(id)
);
INSERT OR IGNORE INTO panel_work(server, panel_url)
SELECT name, panel_url FROM servers WHERE name IN
    (SELECT server FROM pending_deletes UNION SELECT server FROM revocation_servers WHERE confirmed_at IS NULL);
CREATE TABLE IF NOT EXISTS serving_checks (
    slug TEXT NOT NULL REFERENCES groups(slug) ON DELETE CASCADE,
    client TEXT NOT NULL, checked_at TEXT, result TEXT, PRIMARY KEY(slug, client)
);
CREATE TABLE IF NOT EXISTS releases (
    slug TEXT PRIMARY KEY REFERENCES groups(slug) ON DELETE CASCADE,
    digest TEXT NOT NULL,
    version TEXT NOT NULL,
    warnings TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS group_instances (
    slug TEXT PRIMARY KEY REFERENCES groups(slug) ON DELETE CASCADE,
    instance TEXT NOT NULL
);
INSERT OR IGNORE INTO group_instances SELECT slug, lower(hex(randomblob(16))) FROM groups
WHERE slug NOT IN (SELECT slug FROM group_instances);
CREATE TRIGGER IF NOT EXISTS identify_group AFTER INSERT ON groups BEGIN
    INSERT INTO group_instances VALUES (NEW.slug, lower(hex(randomblob(16))));
END;
CREATE TABLE IF NOT EXISTS release_profiles (
    slug TEXT PRIMARY KEY REFERENCES releases(slug) ON DELETE CASCADE,
    title TEXT NOT NULL, interval_hours TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS replacements (
    id INTEGER PRIMARY KEY REFERENCES revocations(id),
    replacement_hash TEXT NOT NULL, delivered_at TEXT
);
CREATE TABLE IF NOT EXISTS import_comparison (
    slug TEXT PRIMARY KEY REFERENCES groups(slug) ON DELETE CASCADE,
    baseline INTEGER, baseline_count INTEGER, alert_id INTEGER, previous_count INTEGER, reduced_count INTEGER
);
CREATE TABLE IF NOT EXISTS withdrawal_epochs (
    slug TEXT PRIMARY KEY REFERENCES groups(slug) ON DELETE CASCADE,
    epoch TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS clear_serving AFTER UPDATE OF published_at ON groups
WHEN NEW.published_at IS NULL
BEGIN
    INSERT OR REPLACE INTO withdrawal_epochs VALUES (NEW.slug, lower(hex(randomblob(16))));
    DELETE FROM releases WHERE slug=NEW.slug;
    DELETE FROM serving_checks WHERE slug=NEW.slug;
    DELETE FROM publication_links WHERE slug=NEW.slug;
END;
CREATE TABLE IF NOT EXISTS server_connection_revisions (
    name TEXT PRIMARY KEY REFERENCES servers(name),
    revision INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS group_labels (
    slug TEXT PRIMARY KEY REFERENCES groups(slug) ON DELETE CASCADE,
    labels TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sync_runs (
    id INTEGER PRIMARY KEY,
    origin TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '{}',
    retry_of INTEGER
);
CREATE TABLE IF NOT EXISTS external_import_history (
    id INTEGER PRIMARY KEY,
    slug TEXT NOT NULL REFERENCES groups(slug) ON DELETE CASCADE,
    imported_at TEXT NOT NULL,
    unique_count INTEGER NOT NULL,
    lines INTEGER NOT NULL,
    rejected INTEGER NOT NULL,
    formats TEXT NOT NULL,
    added INTEGER NOT NULL,
    removed INTEGER NOT NULL,
    retained INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS publication_links (
    slug TEXT NOT NULL REFERENCES groups(slug) ON DELETE CASCADE,
    server TEXT NOT NULL, transport TEXT NOT NULL, digest TEXT, nb_digest TEXT, PRIMARY KEY(slug, server, transport)
);
CREATE TABLE IF NOT EXISTS publication_scopes (
    slug TEXT PRIMARY KEY REFERENCES groups(slug) ON DELETE CASCADE,
    pairs TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS invalidate_server_snapshot
AFTER UPDATE OF panel_url, domain ON servers
WHEN OLD.panel_url != NEW.panel_url
     OR lower(rtrim(OLD.domain, '.')) != lower(rtrim(NEW.domain, '.'))
BEGIN
    INSERT INTO server_connection_revisions (name, revision) VALUES (NEW.name, 1)
    ON CONFLICT(name) DO UPDATE SET revision=revision+1;
    UPDATE servers SET snapshot=NULL, snapshot_at=NULL, last_error=NULL, last_try_at=NULL
    WHERE name=NEW.name;
END;
"""

MIGRATIONS = ("""
ALTER TABLE groups ADD COLUMN paused INTEGER NOT NULL DEFAULT 0;
ALTER TABLE groups ADD COLUMN strict_pairs INTEGER NOT NULL DEFAULT 0;
ALTER TABLE groups ADD COLUMN isolated INTEGER NOT NULL DEFAULT 0;
ALTER TABLE groups ADD COLUMN userinfo INTEGER NOT NULL DEFAULT 0;
CREATE TABLE group_client_uuids (
    slug TEXT NOT NULL REFERENCES groups(slug) ON DELETE CASCADE,
    server TEXT NOT NULL, transport TEXT NOT NULL, uuid TEXT UNIQUE NOT NULL,
    PRIMARY KEY(slug, server, transport)
);
CREATE TABLE paused_clients (
    slug TEXT NOT NULL REFERENCES groups(slug) ON DELETE CASCADE,
    server TEXT NOT NULL, email TEXT NOT NULL, uuid_hash TEXT NOT NULL,
    PRIMARY KEY(slug, server, email)
);
CREATE TABLE revoked_keys (
    operation INTEGER NOT NULL REFERENCES revocations(id) ON DELETE CASCADE,
    server TEXT NOT NULL, uuid_hash TEXT NOT NULL,
    PRIMARY KEY(operation, server, uuid_hash)
);
ALTER TABLE revocation_servers ADD COLUMN panel_url TEXT;
ALTER TABLE revocation_servers ADD COLUMN restarted_at TEXT;
ALTER TABLE revocation_servers ADD COLUMN restart_requested INTEGER NOT NULL DEFAULT 0;
CREATE TABLE source_health (
    slug TEXT PRIMARY KEY NOT NULL REFERENCES external_sources(slug) ON DELETE CASCADE,
    consecutive_unavailable INTEGER NOT NULL DEFAULT 0,
    previous_count INTEGER NOT NULL DEFAULT 0,
    candidate TEXT, accepted TEXT, candidate_count INTEGER, probes TEXT
);
CREATE TABLE published_headers (
    slug TEXT PRIMARY KEY NOT NULL REFERENCES groups(slug) ON DELETE CASCADE,
    userinfo TEXT NOT NULL DEFAULT ''
);
CREATE TRIGGER audit_no_change BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'append only');
END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'append only');
END;
""",)
