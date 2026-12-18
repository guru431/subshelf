SCHEMA = """
CREATE TABLE IF NOT EXISTS channels (
    name TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    kind TEXT NOT NULL,
    address TEXT NOT NULL DEFAULT '',
    expect TEXT NOT NULL DEFAULT '',
    klass TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    position INTEGER NOT NULL DEFAULT 0,
    alerts_on INTEGER NOT NULL DEFAULT 0,
    alerts_off INTEGER NOT NULL DEFAULT 0,
    first_run_at TEXT,
    broken INTEGER NOT NULL DEFAULT 0,
    mass INTEGER NOT NULL DEFAULT 0,
    generation TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    reason TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    finished_at TEXT
);
CREATE TABLE IF NOT EXISTS job_cells (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id INTEGER NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    channel TEXT NOT NULL,
    client TEXT NOT NULL,
    server TEXT NOT NULL,
    transport TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'queued'
);
CREATE TABLE IF NOT EXISTS core_baseline (
    id INTEGER PRIMARY KEY CHECK(id=1),
    job_id INTEGER NOT NULL,
    cells TEXT NOT NULL,
    comparison INTEGER
);
CREATE TABLE IF NOT EXISTS transfers (
    source INTEGER NOT NULL, destination INTEGER NOT NULL, amount INTEGER,
    PRIMARY KEY (source, destination)
);
CREATE TABLE IF NOT EXISTS pauses (
    channel TEXT NOT NULL,
    server TEXT NOT NULL,
    until TEXT NOT NULL,
    PRIMARY KEY (channel, server)
);
CREATE TABLE IF NOT EXISTS mass_scope (channel TEXT PRIMARY KEY, scope TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS mail_status (
    id INTEGER PRIMARY KEY, failed_at TEXT, reason TEXT, retry_at TEXT, expired INTEGER DEFAULT 0
);
INSERT OR IGNORE INTO mail_status(id) VALUES(1);
CREATE TABLE IF NOT EXISTS worker_errors (
    channel TEXT PRIMARY KEY,
    at TEXT NOT NULL,
    detail TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS schedules (
    id INTEGER PRIMARY KEY, at TEXT NOT NULL, klass TEXT NOT NULL,
    with_blocked INTEGER NOT NULL, added INTEGER NOT NULL, reason TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS job_outcomes (
    cell_id INTEGER PRIMARY KEY REFERENCES job_cells(id) ON DELETE CASCADE,
    reason TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS cell_observations (
    result_id INTEGER PRIMARY KEY REFERENCES results(id) ON DELETE CASCADE,
    data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS job_cells_state ON job_cells (channel, state);
CREATE INDEX IF NOT EXISTS job_cells_job ON job_cells (job_id, state);
CREATE TABLE IF NOT EXISTS results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    job_id INTEGER,
    reason TEXT NOT NULL,
    channel TEXT NOT NULL,
    client TEXT NOT NULL,
    server TEXT NOT NULL,
    transport TEXT NOT NULL,
    status TEXT NOT NULL,
    stage TEXT NOT NULL DEFAULT '',
    timings TEXT NOT NULL DEFAULT '{}',
    detail TEXT NOT NULL DEFAULT '',
    params TEXT NOT NULL DEFAULT '{}',
    core_version TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS results_job ON results (job_id);
CREATE INDEX IF NOT EXISTS results_cell ON results (channel, client, server, transport, id);
CREATE TABLE IF NOT EXISTS cell_state (
    channel TEXT NOT NULL,
    client TEXT NOT NULL,
    server TEXT NOT NULL,
    transport TEXT NOT NULL,
    status TEXT NOT NULL,
    since TEXT NOT NULL,
    last_at TEXT NOT NULL,
    last_result INTEGER,
    reason TEXT NOT NULL DEFAULT '',
    fail_streak INTEGER NOT NULL DEFAULT 0,
    ok_streak INTEGER NOT NULL DEFAULT 0,
    alerted INTEGER NOT NULL DEFAULT 0,
    suggested_block INTEGER NOT NULL DEFAULT 0,
    suggested_unblock INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (channel, client, server, transport)
);
CREATE TABLE IF NOT EXISTS transitions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    channel TEXT NOT NULL,
    client TEXT NOT NULL,
    server TEXT NOT NULL,
    transport TEXT NOT NULL,
    old TEXT NOT NULL,
    new TEXT NOT NULL,
    reason TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS channel_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    channel TEXT NOT NULL,
    at TEXT NOT NULL,
    egress_ok INTEGER NOT NULL,
    ip TEXT NOT NULL DEFAULT '',
    asn TEXT NOT NULL DEFAULT '',
    org TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    subs TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS marks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    channel TEXT NOT NULL DEFAULT '',
    server TEXT NOT NULL DEFAULT '',
    transport TEXT NOT NULL DEFAULT '',
    client TEXT NOT NULL DEFAULT '',
    comment TEXT NOT NULL,
    created_at TEXT NOT NULL,
    until TEXT
);
CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    kind TEXT NOT NULL,
    channel TEXT NOT NULL,
    client TEXT NOT NULL DEFAULT '',
    server TEXT NOT NULL DEFAULT '',
    transport TEXT NOT NULL DEFAULT '',
    text TEXT NOT NULL,
    sent_at TEXT
);
CREATE TABLE IF NOT EXISTS name_tests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    finished_at TEXT,
    names TEXT NOT NULL,
    servers TEXT NOT NULL,
    scope TEXT NOT NULL,
    info TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS name_cells (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    test_id INTEGER NOT NULL REFERENCES name_tests(id) ON DELETE CASCADE,
    part TEXT NOT NULL,
    channel TEXT NOT NULL,
    server TEXT NOT NULL,
    name TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'queued',
    status TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    timings TEXT NOT NULL DEFAULT '{}',
    at TEXT
);
CREATE INDEX IF NOT EXISTS name_cells_state ON name_cells (channel, state);
CREATE INDEX IF NOT EXISTS name_cells_test ON name_cells (test_id);
"""

ADDED_COLUMNS = (("notes", "sending_at", "TEXT"),
                 ("notes", "batch_id", "TEXT"),
                 ("worker_errors", "failures", "INTEGER NOT NULL DEFAULT 1"),
                 ("name_cells", "attempt", "INTEGER NOT NULL DEFAULT 0"),
                 ("schedules", "success", "INTEGER NOT NULL DEFAULT 0"),
                 ("marks", "obsolete", "INTEGER NOT NULL DEFAULT 0"),
                 ("name_cells", "revision", "INTEGER"),
                 ("name_tests", "baseline", "TEXT"),
                 ("name_cells", "generation", "TEXT NOT NULL DEFAULT ''"),
                 ("name_cells", "channel_title", "TEXT NOT NULL DEFAULT ''"),
                 ("name_tests", "selection", "TEXT NOT NULL DEFAULT ''"),
                 ("job_cells", "payload", "INTEGER"),
                 ("job_cells", "version", "TEXT NOT NULL DEFAULT ''"),
                 ("job_cells", "generation", "TEXT NOT NULL DEFAULT ''"),
                 ("notes", "version", "TEXT NOT NULL DEFAULT ''"),
                 ("notes", "generation", "TEXT NOT NULL DEFAULT ''"),
                 ("notes", "failure_at", "TEXT"),
                 ("notes", "probe", "TEXT"),
                 ("cell_state", "version", "TEXT NOT NULL DEFAULT ''"),
                 ("channel_runs", "release", "TEXT NOT NULL DEFAULT ''"),
                 ("channel_runs", "generation", "TEXT NOT NULL DEFAULT ''"),
                 ("jobs", "totals", "TEXT"),
                 ("channels", "alerts_off", "INTEGER NOT NULL DEFAULT 0"),
                 ("channels", "generation", "TEXT NOT NULL DEFAULT ''"))
TRIGGERS = """
DROP TRIGGER IF EXISTS change_route;

CREATE TRIGGER IF NOT EXISTS cancel_last_retry AFTER DELETE ON notes
WHEN OLD.sent_at IS NULL AND NOT EXISTS(SELECT 1 FROM notes WHERE sent_at IS NULL)
BEGIN
    UPDATE mail_status SET retry_at=NULL;
END;
CREATE TRIGGER IF NOT EXISTS retire_route_marks AFTER UPDATE OF generation ON channels
WHEN NEW.generation != OLD.generation
BEGIN
    UPDATE marks SET obsolete=1 WHERE channel=NEW.name;
END;
CREATE TRIGGER IF NOT EXISTS change_route AFTER UPDATE OF kind, address, expect, klass ON channels
WHEN NEW.kind != OLD.kind OR (NEW.address != OLD.address AND (NEW.kind NOT IN ('http','https') OR
        substr(NEW.address, instr(NEW.address, '@')+1) != substr(OLD.address, instr(OLD.address, '@')+1))) OR NEW.expect != OLD.expect OR NEW.klass != OLD.klass
BEGIN
    UPDATE channels SET generation=lower(hex(randomblob(16))), broken=0, mass=0 WHERE name=NEW.name;
    DELETE FROM cell_state WHERE channel=NEW.name;
    DELETE FROM pauses WHERE channel=NEW.name;
    DELETE FROM notes WHERE channel=NEW.name AND sent_at IS NULL;
END;

CREATE INDEX IF NOT EXISTS jobs_open ON jobs(id) WHERE finished_at IS NULL;
DROP INDEX IF EXISTS queue_job;
CREATE INDEX IF NOT EXISTS running_cells ON job_cells(channel) WHERE state='running';
CREATE INDEX IF NOT EXISTS running_names ON name_cells(channel) WHERE state='running';
CREATE INDEX IF NOT EXISTS active_names ON name_tests(id) WHERE finished_at IS NULL;
CREATE INDEX IF NOT EXISTS notes_pending ON notes(channel, at) WHERE sent_at IS NULL;
CREATE INDEX IF NOT EXISTS channel_history ON channel_runs(channel, at);
CREATE INDEX IF NOT EXISTS result_time ON results(at);
CREATE INDEX IF NOT EXISTS transition_time ON transitions(at);
"""
