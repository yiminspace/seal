CREATE TABLE IF NOT EXISTS blobs (
    sha256                 TEXT PRIMARY KEY,
    raw_bytes              INTEGER NOT NULL,
    stored_bytes           INTEGER NOT NULL,
    compression            TEXT NOT NULL CHECK (compression IN ('none', 'gzip', 'zstd')),
    media_type             TEXT NOT NULL DEFAULT 'application/octet-stream',
    created_at             TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS specs (
    sha256                 TEXT PRIMARY KEY,
    spec_id                TEXT NOT NULL,
    name                   TEXT NOT NULL,
    service                TEXT NOT NULL,
    tier                   TEXT NOT NULL CHECK (tier IN ('quick', 'strict')),
    criteria_count         INTEGER NOT NULL,
    allowed_red_flags_json TEXT NOT NULL DEFAULT '[]',
    body_json              TEXT NOT NULL,
    created_at             TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS runs (
    id                     TEXT PRIMARY KEY,
    title                  TEXT NOT NULL,
    tier                   TEXT NOT NULL CHECK (tier IN ('quick', 'strict')),
    service                TEXT NOT NULL,
    category_id            TEXT NOT NULL,
    mode                   TEXT NOT NULL,
    status                 TEXT NOT NULL CHECK (status IN ('running', 'passed', 'failed', 'needs_review', 'aborted', 'incomplete')),
    hot_group_id           TEXT,
    previous_run_id        TEXT REFERENCES runs(id) ON DELETE SET NULL,
    repo_path              TEXT,
    git_branch             TEXT,
    git_head               TEXT,
    git_dirty              INTEGER NOT NULL DEFAULT 0,
    diff_blob_sha          TEXT REFERENCES blobs(sha256),
    untracked_blob_sha     TEXT REFERENCES blobs(sha256),
    baseline_tracked_sha   TEXT,
    baseline_untracked_sha TEXT,
    spec_sha256            TEXT NOT NULL REFERENCES specs(sha256),
    env_summary            TEXT,
    labels_json            TEXT NOT NULL DEFAULT '{}',
    metadata_json          TEXT NOT NULL DEFAULT '{}',
    summary                TEXT,
    pinned                 INTEGER NOT NULL DEFAULT 0,
    created_at             TEXT NOT NULL,
    updated_at             TEXT NOT NULL,
    finished_at            TEXT,
    seal_digest            TEXT
);

CREATE TABLE IF NOT EXISTS steps (
    id                     TEXT PRIMARY KEY,
    run_id                 TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    seq                    INTEGER NOT NULL,
    name                   TEXT NOT NULL,
    kind                   TEXT NOT NULL CHECK (kind IN ('exec', 'probe', 'http', 'wait')),
    argv_json              TEXT NOT NULL DEFAULT '[]',
    cwd                    TEXT,
    exit_code              INTEGER,
    status                 TEXT NOT NULL CHECK (status IN ('running', 'passed', 'failed', 'timeout', 'aborted')),
    stdout_blob_sha        TEXT REFERENCES blobs(sha256),
    stderr_blob_sha        TEXT REFERENCES blobs(sha256),
    stdout_bytes           INTEGER NOT NULL DEFAULT 0,
    stderr_bytes           INTEGER NOT NULL DEFAULT 0,
    correlation_json       TEXT NOT NULL DEFAULT '{}',
    started_at             TEXT NOT NULL,
    duration_ms            INTEGER,
    token_sha256           TEXT
);

CREATE TABLE IF NOT EXISTS red_flags (
    id                     INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id                 TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    step_id                TEXT REFERENCES steps(id) ON DELETE SET NULL,
    code                   TEXT NOT NULL,
    severity               TEXT NOT NULL CHECK (severity IN ('blocker', 'warning')),
    message                TEXT NOT NULL,
    evidence_json          TEXT NOT NULL DEFAULT '{}',
    source                 TEXT NOT NULL,
    allowed_by_spec        INTEGER NOT NULL DEFAULT 0,
    created_at             TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS assertions (
    id                     INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id                 TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    criterion_id           TEXT NOT NULL,
    name                   TEXT NOT NULL,
    expected_json          TEXT NOT NULL,
    actual_json            TEXT NOT NULL,
    status                 TEXT NOT NULL CHECK (status IN ('passed', 'failed', 'skipped')),
    evaluator              TEXT NOT NULL CHECK (evaluator IN ('auto', 'agent', 'judge')) DEFAULT 'agent',
    source                 TEXT,
    details_json           TEXT,
    step_id                TEXT REFERENCES steps(id) ON DELETE SET NULL,
    created_at             TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    id                     INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id                 TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    step_id                TEXT REFERENCES steps(id) ON DELETE SET NULL,
    event_type             TEXT NOT NULL,
    source                 TEXT NOT NULL,
    payload_json           TEXT NOT NULL,
    correlation_json       TEXT NOT NULL DEFAULT '{}',
    created_at             TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS artifacts (
    id                     TEXT PRIMARY KEY,
    run_id                 TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    step_id                TEXT REFERENCES steps(id) ON DELETE SET NULL,
    name                   TEXT NOT NULL,
    kind                   TEXT NOT NULL DEFAULT 'file',
    blob_sha256            TEXT NOT NULL REFERENCES blobs(sha256),
    correlation_json       TEXT NOT NULL DEFAULT '{}',
    created_at             TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS links (
    id                     INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id                 TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    kind                   TEXT NOT NULL,
    label                  TEXT NOT NULL,
    url                    TEXT NOT NULL,
    created_at             TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS baseline_files (
    id                     INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id                 TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    path                   TEXT NOT NULL,
    size                   INTEGER NOT NULL DEFAULT 0,
    sha256                 TEXT,
    symlink_target         TEXT,
    captured               INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_runs_created ON runs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_runs_hot_group ON runs(hot_group_id);
CREATE INDEX IF NOT EXISTS idx_runs_service_cat ON runs(service, category_id, mode);
CREATE INDEX IF NOT EXISTS idx_steps_run ON steps(run_id, seq);
CREATE INDEX IF NOT EXISTS idx_red_flags_run ON red_flags(run_id, severity);
CREATE INDEX IF NOT EXISTS idx_assertions_run ON assertions(run_id, criterion_id, id);
CREATE INDEX IF NOT EXISTS idx_events_run_type ON events(run_id, event_type);
CREATE INDEX IF NOT EXISTS idx_artifacts_run ON artifacts(run_id);
CREATE INDEX IF NOT EXISTS idx_links_run ON links(run_id);
CREATE INDEX IF NOT EXISTS idx_baseline_files_run ON baseline_files(run_id);
