pub mod blob_store;

use blob_store::{
    StoredBlob, guess_media_type, read_blob, remove_blob_file, write_blob, write_blob_from_path,
};
use chrono::{Duration, Utc};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use seal_core::digest::compute_seal_digest;
use seal_core::gate::{GateDecision, evaluate_finish_gate};
use seal_core::model::*;
use seal_core::spec::spec_sha256;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use thiserror::Error;

const SCHEMA_SQL: &str = include_str!("schema.sql");
pub const SCHEMA_VERSION: i64 = 2;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("run not found: {0}")]
    RunNotFound(String),
    #[error(
        "run {0} is sealed with status '{1}'; evidence is read-only after finish (start a new run, or unset a stale SEAL_RUN_ID)"
    )]
    Sealed(String, String),
    #[error("invalid data: {0}")]
    Invalid(String),
}

pub type StoreResult<T> = Result<T, StoreError>;

#[derive(Debug, Clone, Copy)]
pub enum StreamSource<'a> {
    Bytes(&'a [u8]),
    File(&'a Path),
}

#[derive(Debug, Clone)]
pub struct BaselineFileInput {
    pub record: BaselineFileRecord,
    pub content: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct CreateRunInput {
    pub title: String,
    pub tier: Tier,
    pub mode: String,
    pub spec: TestSpec,
    pub hot_group_id: Option<String>,
    pub previous_run_id: Option<String>,
    pub repo_path: Option<String>,
    pub git_branch: Option<String>,
    pub git_head: Option<String>,
    pub git_dirty: bool,
    pub diff_bytes: Option<Vec<u8>>,
    pub untracked_bytes: Option<Vec<u8>>,
    pub baseline_tracked_sha: Option<String>,
    pub baseline_untracked_sha: Option<String>,
    pub baseline_files: Vec<BaselineFileInput>,
    pub env_summary: Option<String>,
    pub labels: BTreeMap<String, String>,
    pub metadata: Value,
}

#[derive(Debug, Clone, Default)]
pub struct ListFilter {
    pub service: Option<String>,
    pub status: Option<RunStatus>,
    pub mode: Option<String>,
    pub hot_group_id: Option<String>,
    pub label: Option<(String, String)>,
    pub pinned_only: bool,
    pub limit: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyReport {
    pub run_id: String,
    pub status: RunStatus,
    pub sealed: bool,
    pub stored_digest: Option<String>,
    pub computed_digest: String,
    pub digest_matches: bool,
    pub spec_matches: bool,
    pub blobs_checked: usize,
    pub blob_issues: Vec<String>,
    pub ok: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PruneSummary {
    pub dry_run: bool,
    pub candidate_runs: usize,
    pub deleted_runs: usize,
    pub deleted_blobs: usize,
    pub freed_bytes: u64,
    pub deleted_run_ids: Vec<String>,
}

pub struct SealStore {
    home: PathBuf,
    conn: Connection,
}

impl SealStore {
    pub fn default_home() -> PathBuf {
        if let Ok(env_home) = std::env::var("SEAL_HOME")
            && !env_home.trim().is_empty()
        {
            return PathBuf::from(env_home);
        }
        let base = std::env::var("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("."));
        base.join(".local/share/seal")
    }

    pub fn open_default() -> StoreResult<Self> {
        Self::open(Self::default_home())
    }

    pub fn open(home: impl AsRef<Path>) -> StoreResult<Self> {
        let home = home.as_ref().to_path_buf();
        fs::create_dir_all(home.join("blobs"))?;
        fs::create_dir_all(home.join("tmp"))?;
        let db_path = home.join("seal.sqlite3");
        let conn = Connection::open(&db_path)?;
        conn.execute_batch(
            "PRAGMA busy_timeout = 5000;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;",
        )?;
        Self::ensure_schema(&conn)?;
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        Ok(Self { home, conn })
    }

    fn table_ddl(name: &str, new_name: &str) -> StoreResult<String> {
        let marker = format!("CREATE TABLE IF NOT EXISTS {name} (");
        let start = SCHEMA_SQL
            .find(&marker)
            .ok_or_else(|| StoreError::Invalid(format!("schema missing table {name}")))?;
        let end = SCHEMA_SQL[start..]
            .find(");")
            .map(|i| start + i + 2)
            .ok_or_else(|| StoreError::Invalid(format!("schema table {name} is unterminated")))?;
        Ok(SCHEMA_SQL[start..end].replacen(&marker, &format!("CREATE TABLE {new_name} ("), 1))
    }

    fn migrate_v1_to_v2(conn: &Connection) -> StoreResult<()> {
        let runs_cols = "id, title, tier, service, category_id, mode, status, hot_group_id, previous_run_id, repo_path, git_branch, git_head, git_dirty, diff_blob_sha, untracked_blob_sha, spec_sha256, env_summary, labels_json, metadata_json, summary, pinned, created_at, updated_at, finished_at";
        let assertion_cols = "id, run_id, criterion_id, name, expected_json, actual_json, status, evaluator, source, details_json, created_at";
        let sql = format!(
            "{runs_ddl}
             INSERT INTO runs_v2 ({runs_cols}) SELECT {runs_cols} FROM runs;
             DROP TABLE runs;
             ALTER TABLE runs_v2 RENAME TO runs;
             ALTER TABLE steps ADD COLUMN token_sha256 TEXT;
             {assertions_ddl}
             INSERT INTO assertions_v2 ({assertion_cols}) SELECT {assertion_cols} FROM assertions;
             DROP TABLE assertions;
             ALTER TABLE assertions_v2 RENAME TO assertions;",
            runs_ddl = Self::table_ddl("runs", "runs_v2")?,
            assertions_ddl = Self::table_ddl("assertions", "assertions_v2")?,
        );
        conn.execute_batch(&sql)?;
        Ok(())
    }

    fn ensure_schema(conn: &Connection) -> StoreResult<()> {
        let current: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if current == SCHEMA_VERSION {
            return Ok(());
        }
        if current > SCHEMA_VERSION {
            return Err(StoreError::Invalid(format!(
                "database schema v{current} is newer than this seal binary supports (v{SCHEMA_VERSION}); run `seal update`"
            )));
        }
        conn.execute_batch("PRAGMA foreign_keys = OFF; BEGIN IMMEDIATE;")?;
        let result = (|| -> StoreResult<()> {
            let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
            let has_runs: i64 = conn.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'runs'",
                [],
                |r| r.get(0),
            )?;
            if has_runs > 0 && version < 2 {
                Self::migrate_v1_to_v2(conn)?;
            }
            conn.execute_batch(SCHEMA_SQL)?;
            if version < SCHEMA_VERSION {
                conn.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION};"))?;
            }
            Ok(())
        })();
        match result {
            Ok(()) => {
                conn.execute_batch("COMMIT;")?;
                Ok(())
            }
            Err(err) => {
                let _ = conn.execute_batch("ROLLBACK;");
                Err(err)
            }
        }
    }

    fn tmp_dir(&self) -> PathBuf {
        self.home.join("tmp")
    }

    pub fn new_tmp_path(&self, label: &str) -> PathBuf {
        self.tmp_dir().join(format!("{}-{label}", new_id("tmp")))
    }

    fn cleanup_stale_tmp(&self) {
        let Ok(entries) = fs::read_dir(self.tmp_dir()) else {
            return;
        };
        let max_age = std::time::Duration::from_secs(24 * 3600);
        for entry in entries.flatten() {
            let stale = entry
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|age| age > max_age);
            if stale {
                let _ = fs::remove_file(entry.path());
            }
        }
    }

    pub fn home(&self) -> &Path {
        &self.home
    }

    pub fn db_path(&self) -> PathBuf {
        self.home.join("seal.sqlite3")
    }

    pub fn blobs_dir(&self) -> PathBuf {
        self.home.join("blobs")
    }

    pub fn put_blob(&self, data: &[u8], media_type: &str) -> StoreResult<StoredBlob> {
        let stored = write_blob(&self.blobs_dir(), data, media_type)?;
        self.register_blob(&stored)?;
        Ok(stored)
    }

    fn stage_stream(
        &self,
        source: StreamSource<'_>,
        media_type: &str,
    ) -> StoreResult<Option<StoredBlob>> {
        match source {
            StreamSource::Bytes([]) => Ok(None),
            StreamSource::Bytes(bytes) => {
                Ok(Some(write_blob(&self.blobs_dir(), bytes, media_type)?))
            }
            StreamSource::File(path) => {
                let len = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
                if len == 0 {
                    return Ok(None);
                }
                Ok(Some(write_blob_from_path(
                    &self.blobs_dir(),
                    path,
                    media_type,
                )?))
            }
        }
    }

    fn register_blob(&self, stored: &StoredBlob) -> StoreResult<()> {
        let now = utc_now();
        self.conn.execute(
            "INSERT OR IGNORE INTO blobs (sha256, raw_bytes, stored_bytes, compression, media_type, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                stored.sha256,
                stored.raw_bytes as i64,
                stored.stored_bytes as i64,
                stored.compression,
                stored.media_type,
                now
            ],
        )?;
        Ok(())
    }

    pub fn get_blob_bytes(&self, sha256: &str) -> StoreResult<Vec<u8>> {
        let compression: String = self
            .conn
            .query_row(
                "SELECT compression FROM blobs WHERE sha256 = ?1",
                params![sha256],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| StoreError::Invalid(format!("blob not found: {sha256}")))?;
        Ok(read_blob(&self.blobs_dir(), sha256, &compression)?)
    }

    pub fn create_run(&self, input: CreateRunInput) -> StoreResult<RunRecord> {
        let now = utc_now();
        let spec_hash = spec_sha256(&input.spec)?;
        let spec_body = serde_json::to_string(&input.spec)?;
        let allowed_flags_json = serde_json::to_string(&input.spec.allowed_red_flags)?;

        let blobs_dir = self.blobs_dir();
        let mut staged: Vec<StoredBlob> = Vec::new();
        let diff_blob_sha = match input.diff_bytes {
            Some(bytes) if !bytes.is_empty() => {
                let blob = write_blob(&blobs_dir, &bytes, "text/plain")?;
                let sha = blob.sha256.clone();
                staged.push(blob);
                Some(sha)
            }
            _ => None,
        };
        let untracked_blob_sha = match input.untracked_bytes {
            Some(bytes) if !bytes.is_empty() => {
                let blob = write_blob(&blobs_dir, &bytes, "application/json")?;
                let sha = blob.sha256.clone();
                staged.push(blob);
                Some(sha)
            }
            _ => None,
        };

        let run_id = new_id("seal");
        let labels_json = serde_json::to_string(&input.labels)?;
        let metadata_json = serde_json::to_string(&input.metadata)?;
        let mode = validate_mode(&input.mode).map_err(StoreError::Invalid)?;

        let mut baseline_rows = Vec::with_capacity(input.baseline_files.len());
        for file in &input.baseline_files {
            if let Some(content) = &file.content {
                let mt = guess_media_type(&file.record.path);
                let stored = write_blob(&blobs_dir, content, mt)?;
                if file.record.sha256.as_deref() != Some(stored.sha256.as_str()) {
                    return Err(StoreError::Invalid(format!(
                        "baseline file hash mismatch for {}",
                        file.record.path
                    )));
                }
                staged.push(stored);
            }
            baseline_rows.push(file.record.clone());
        }

        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT OR IGNORE INTO specs (sha256, spec_id, name, service, tier, criteria_count, allowed_red_flags_json, body_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                spec_hash,
                input.spec.id,
                input.spec.name,
                input.spec.service,
                input.tier.as_str(),
                input.spec.criteria.len() as i64,
                allowed_flags_json,
                spec_body,
                now
            ],
        )?;
        for blob in &staged {
            self.register_blob(blob)?;
        }
        tx.execute(
            "INSERT INTO runs (
                id, title, tier, service, category_id, mode, status,
                hot_group_id, previous_run_id, repo_path, git_branch, git_head, git_dirty,
                diff_blob_sha, untracked_blob_sha, baseline_tracked_sha, baseline_untracked_sha,
                spec_sha256, env_summary,
                labels_json, metadata_json, summary, pinned, created_at, updated_at, finished_at, seal_digest
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, 'running',
                ?7, ?8, ?9, ?10, ?11, ?12,
                ?13, ?14, ?15, ?16,
                ?17, ?18,
                ?19, ?20, NULL, 0, ?21, ?21, NULL, NULL
             )",
            params![
                run_id,
                input.title,
                input.tier.as_str(),
                input.spec.service,
                input.spec.id,
                mode,
                input.hot_group_id,
                input.previous_run_id,
                input.repo_path,
                input.git_branch,
                input.git_head,
                if input.git_dirty { 1i64 } else { 0i64 },
                diff_blob_sha,
                untracked_blob_sha,
                input.baseline_tracked_sha,
                input.baseline_untracked_sha,
                spec_hash,
                input.env_summary,
                labels_json,
                metadata_json,
                now
            ],
        )?;
        for row in &baseline_rows {
            tx.execute(
                "INSERT INTO baseline_files (run_id, path, size, sha256, symlink_target, captured)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    run_id,
                    row.path,
                    row.size as i64,
                    row.sha256,
                    row.symlink_target,
                    if row.captured { 1i64 } else { 0i64 }
                ],
            )?;
        }
        tx.commit()?;

        self.load_run(&run_id)
    }

    pub fn ensure_open(&self, run_id: &str) -> StoreResult<RunRecord> {
        let run = self.load_run(run_id)?;
        if run.status != RunStatus::Running {
            return Err(StoreError::Sealed(
                run.id.clone(),
                run.status.as_str().to_string(),
            ));
        }
        Ok(run)
    }

    pub fn verify_step_token(&self, run_id: &str, step_id: &str, token: &str) -> StoreResult<bool> {
        if token.trim().is_empty() {
            return Ok(false);
        }
        let stored: Option<Option<String>> = self
            .conn
            .query_row(
                "SELECT token_sha256 FROM steps WHERE id = ?1 AND run_id = ?2 AND status = 'running'",
                params![step_id, run_id],
                |r| r.get(0),
            )
            .optional()?;
        let expected = match stored {
            Some(Some(sha)) => sha,
            _ => return Ok(false),
        };
        Ok(hex::encode(Sha256::digest(token.as_bytes())) == expected)
    }

    pub fn resolve_run_id(&self, explicit: Option<&str>) -> StoreResult<String> {
        let candidate = explicit
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                std::env::var("SEAL_RUN_ID")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .ok_or_else(|| {
                StoreError::Invalid(
                    "missing run_id (pass <run_id> or export SEAL_RUN_ID)".to_string(),
                )
            })?;

        let exact: Option<String> = self
            .conn
            .query_row(
                "SELECT id FROM runs WHERE id = ?1",
                params![candidate],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(id) = exact {
            return Ok(id);
        }

        let mut stmt = self
            .conn
            .prepare("SELECT id FROM runs WHERE id LIKE ?1 ORDER BY created_at DESC LIMIT 2")?;
        let pattern = format!("{candidate}%");
        let matches: Vec<String> = stmt
            .query_map(params![pattern], |r| r.get(0))?
            .collect::<Result<Vec<_>, _>>()?;
        match matches.as_slice() {
            [only] => Ok(only.clone()),
            [] => Err(StoreError::RunNotFound(candidate)),
            _ => Err(StoreError::Invalid(format!(
                "ambiguous run_id prefix '{candidate}'"
            ))),
        }
    }

    pub fn latest_run_id(&self) -> StoreResult<Option<String>> {
        let id = self
            .conn
            .query_row(
                "SELECT id FROM runs ORDER BY created_at DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        Ok(id)
    }

    pub fn load_run(&self, run_id: &str) -> StoreResult<RunRecord> {
        let row = self
            .conn
            .query_row(
                "SELECT id, title, tier, service, category_id, mode, status,
                        hot_group_id, previous_run_id, repo_path, git_branch, git_head, git_dirty,
                        diff_blob_sha, untracked_blob_sha, spec_sha256, env_summary,
                        labels_json, metadata_json, summary, pinned, created_at, updated_at, finished_at,
                        baseline_tracked_sha, baseline_untracked_sha, seal_digest
                 FROM runs WHERE id = ?1",
                params![run_id],
                |r| {
                    let tier_s: String = r.get(2)?;
                    let status_s: String = r.get(6)?;
                    let labels_s: String = r.get(17)?;
                    let meta_s: String = r.get(18)?;
                    Ok(RunRecord {
                        id: r.get(0)?,
                        title: r.get(1)?,
                        tier: Tier::from_str(&tier_s).unwrap_or(Tier::Quick),
                        service: r.get(3)?,
                        category_id: r.get(4)?,
                        mode: r.get(5)?,
                        status: RunStatus::from_str(&status_s).unwrap_or(RunStatus::Running),
                        hot_group_id: r.get(7)?,
                        previous_run_id: r.get(8)?,
                        repo_path: r.get(9)?,
                        git_branch: r.get(10)?,
                        git_head: r.get(11)?,
                        git_dirty: r.get::<_, i64>(12)? != 0,
                        diff_blob_sha: r.get(13)?,
                        untracked_blob_sha: r.get(14)?,
                        baseline_tracked_sha: r.get(24)?,
                        baseline_untracked_sha: r.get(25)?,
                        spec_sha256: r.get(15)?,
                        env_summary: r.get(16)?,
                        labels: serde_json::from_str(&labels_s).unwrap_or_default(),
                        metadata: serde_json::from_str(&meta_s).unwrap_or(Value::Object(Default::default())),
                        summary: r.get(19)?,
                        pinned: r.get::<_, i64>(20)? != 0,
                        created_at: r.get(21)?,
                        updated_at: r.get(22)?,
                        finished_at: r.get(23)?,
                        seal_digest: r.get(26)?,
                    })
                },
            )
            .optional()?
            .ok_or_else(|| StoreError::RunNotFound(run_id.to_string()))?;
        Ok(row)
    }

    pub fn load_spec(&self, sha256: &str) -> StoreResult<TestSpec> {
        let body: String = self
            .conn
            .query_row(
                "SELECT body_json FROM specs WHERE sha256 = ?1",
                params![sha256],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| StoreError::Invalid(format!("spec not found: {sha256}")))?;
        Ok(serde_json::from_str(&body)?)
    }

    fn with_write_tx<T>(&self, f: impl FnOnce() -> StoreResult<T>) -> StoreResult<T> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        let value = f()?;
        tx.commit()?;
        Ok(value)
    }

    fn with_open_run<T>(
        &self,
        run_id: &str,
        f: impl FnOnce(&RunRecord) -> StoreResult<T>,
    ) -> StoreResult<T> {
        self.with_write_tx(|| {
            let run = self.ensure_open(run_id)?;
            f(&run)
        })
    }

    pub fn update_env_summary(&self, run_id: &str, env_summary: &str) -> StoreResult<()> {
        self.with_open_run(run_id, |_| {
            let now = utc_now();
            self.conn.execute(
                "UPDATE runs SET env_summary = ?1, updated_at = ?2 WHERE id = ?3",
                params![env_summary, now, run_id],
            )?;
            Ok(())
        })
    }

    pub fn set_pinned(&self, run_id: &str, pinned: bool) -> StoreResult<()> {
        let now = utc_now();
        let updated = self.conn.execute(
            "UPDATE runs SET pinned = ?1, updated_at = ?2 WHERE id = ?3",
            params![if pinned { 1i64 } else { 0i64 }, now, run_id],
        )?;
        if updated == 0 {
            return Err(StoreError::RunNotFound(run_id.to_string()));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn start_step(
        &self,
        run_id: &str,
        name: &str,
        kind: StepKind,
        argv: &[String],
        cwd: Option<&str>,
        correlation: &Value,
        token: Option<&str>,
    ) -> StoreResult<StepRecord> {
        let now = utc_now();
        let step_id = new_id("step");
        let argv_json = serde_json::to_string(argv)?;
        let corr_json = serde_json::to_string(correlation)?;
        let token_sha = token.map(|t| hex::encode(Sha256::digest(t.as_bytes())));

        let seq = self.with_open_run(run_id, |_| {
            let seq: i64 = self.conn.query_row(
                "SELECT COALESCE(MAX(seq), 0) + 1 FROM steps WHERE run_id = ?1",
                params![run_id],
                |r| r.get(0),
            )?;
            self.conn.execute(
                "INSERT INTO steps (
                    id, run_id, seq, name, kind, argv_json, cwd, exit_code, status,
                    stdout_blob_sha, stderr_blob_sha, stdout_bytes, stderr_bytes,
                    correlation_json, started_at, duration_ms, token_sha256
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, 'running', NULL, NULL, 0, 0, ?8, ?9, NULL, ?10)",
                params![
                    step_id,
                    run_id,
                    seq,
                    name,
                    kind.as_str(),
                    argv_json,
                    cwd,
                    corr_json,
                    now,
                    token_sha
                ],
            )?;
            Ok(seq)
        })?;

        Ok(StepRecord {
            id: step_id,
            run_id: run_id.to_string(),
            seq,
            name: name.to_string(),
            kind,
            argv: argv.to_vec(),
            cwd: cwd.map(str::to_string),
            exit_code: None,
            status: StepStatus::Running,
            stdout_blob_sha: None,
            stderr_blob_sha: None,
            stdout_bytes: 0,
            stderr_bytes: 0,
            correlation: correlation.clone(),
            started_at: now,
            duration_ms: None,
        })
    }

    pub fn finish_step(
        &self,
        step_id: &str,
        status: StepStatus,
        exit_code: Option<i32>,
        stdout: StreamSource<'_>,
        stderr: StreamSource<'_>,
        duration_ms: i64,
    ) -> StoreResult<()> {
        let stdout_blob = self.stage_stream(stdout, "text/plain")?;
        let stderr_blob = self.stage_stream(stderr, "text/plain")?;

        self.with_write_tx(|| {
            for blob in [&stdout_blob, &stderr_blob].into_iter().flatten() {
                self.register_blob(blob)?;
            }
            self.conn.execute(
                "UPDATE steps
                 SET status = ?1, exit_code = ?2, stdout_blob_sha = ?3, stderr_blob_sha = ?4,
                     stdout_bytes = ?5, stderr_bytes = ?6, duration_ms = ?7
                 WHERE id = ?8 AND status = 'running'
                   AND (SELECT status FROM runs WHERE runs.id = steps.run_id) = 'running'",
                params![
                    status.as_str(),
                    exit_code,
                    stdout_blob.as_ref().map(|b| b.sha256.clone()),
                    stderr_blob.as_ref().map(|b| b.sha256.clone()),
                    stdout_blob.as_ref().map(|b| b.raw_bytes).unwrap_or(0) as i64,
                    stderr_blob.as_ref().map(|b| b.raw_bytes).unwrap_or(0) as i64,
                    duration_ms,
                    step_id
                ],
            )?;
            Ok(())
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_red_flag(
        &self,
        run_id: &str,
        step_id: Option<&str>,
        code: &str,
        severity: RedFlagSeverity,
        message: &str,
        evidence: &Value,
        source: &str,
    ) -> StoreResult<RedFlagRecord> {
        let ev_json = serde_json::to_string(evidence)?;
        self.with_open_run(run_id, |run| {
            let spec = self.load_spec(&run.spec_sha256)?;
            let allowed_by_spec = spec.allowed_red_flags.iter().any(|c| c == code);
            let now = utc_now();
            self.conn.execute(
                "INSERT INTO red_flags (run_id, step_id, code, severity, message, evidence_json, source, allowed_by_spec, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    run_id,
                    step_id,
                    code,
                    severity.as_str(),
                    message,
                    ev_json,
                    source,
                    if allowed_by_spec { 1i64 } else { 0i64 },
                    now
                ],
            )?;
            let id = self.conn.last_insert_rowid();
            self.conn.execute(
                "UPDATE runs SET updated_at = ?1 WHERE id = ?2",
                params![now, run_id],
            )?;
            Ok(RedFlagRecord {
                id,
                run_id: run_id.to_string(),
                step_id: step_id.map(str::to_string),
                code: code.to_string(),
                severity,
                message: message.to_string(),
                evidence: evidence.clone(),
                source: source.to_string(),
                allowed_by_spec,
                created_at: now,
            })
        })
    }

    pub fn has_red_flag(&self, run_id: &str, code: &str, evidence: &Value) -> StoreResult<bool> {
        let ev_json = serde_json::to_string(evidence)?;
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM red_flags WHERE run_id = ?1 AND code = ?2 AND evidence_json = ?3",
            params![run_id, code, ev_json],
            |r| r.get(0),
        )?;
        Ok(count > 0)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_assertion(
        &self,
        run_id: &str,
        criterion_id: &str,
        actual: &Value,
        status: AssertionStatus,
        evaluator: Evaluator,
        source: Option<&str>,
        details: Option<&Value>,
        step_id: Option<&str>,
    ) -> StoreResult<AssertionRecord> {
        let actual_json = serde_json::to_string(actual)?;
        let details_json = details.map(serde_json::to_string).transpose()?;
        self.with_open_run(run_id, |run| {
            let spec = self.load_spec(&run.spec_sha256)?;
            let criterion = spec.criteria.iter().find(|c| c.id == criterion_id);
            let (name, expected) = match criterion {
                Some(c) => (c.name.clone(), c.expected.clone()),
                None if run.tier == Tier::Quick => (criterion_id.to_string(), Value::Null),
                None => {
                    let valid: Vec<&str> = spec.criteria.iter().map(|c| c.id.as_str()).collect();
                    return Err(StoreError::Invalid(format!(
                        "criterion '{criterion_id}' not found in strict spec (available: {})",
                        valid.join(", ")
                    )));
                }
            };
            let now = utc_now();
            let expected_json = serde_json::to_string(&expected)?;
            self.conn.execute(
                "INSERT INTO assertions (run_id, criterion_id, name, expected_json, actual_json, status, evaluator, source, details_json, step_id, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    run_id,
                    criterion_id,
                    name,
                    expected_json,
                    actual_json,
                    status.as_str(),
                    evaluator.as_str(),
                    source,
                    details_json,
                    step_id,
                    now
                ],
            )?;
            let id = self.conn.last_insert_rowid();
            self.conn.execute(
                "UPDATE runs SET updated_at = ?1 WHERE id = ?2",
                params![now, run_id],
            )?;
            Ok(AssertionRecord {
                id,
                run_id: run_id.to_string(),
                criterion_id: criterion_id.to_string(),
                name,
                expected,
                actual: actual.clone(),
                status,
                evaluator,
                source: source.map(str::to_string),
                details: details.cloned(),
                step_id: step_id.map(str::to_string),
                created_at: now,
            })
        })
    }

    pub fn append_event(
        &self,
        run_id: &str,
        step_id: Option<&str>,
        event_type: &str,
        source: &str,
        payload: &Value,
        correlation: &Value,
    ) -> StoreResult<EventRecord> {
        let payload_json = serde_json::to_string(payload)?;
        let corr_json = serde_json::to_string(correlation)?;
        self.with_open_run(run_id, |_| {
            let now = utc_now();
            self.conn.execute(
                "INSERT INTO events (run_id, step_id, event_type, source, payload_json, correlation_json, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![run_id, step_id, event_type, source, payload_json, corr_json, now],
            )?;
            let id = self.conn.last_insert_rowid();
            Ok(EventRecord {
                id,
                run_id: run_id.to_string(),
                step_id: step_id.map(str::to_string),
                event_type: event_type.to_string(),
                source: source.to_string(),
                payload: payload.clone(),
                correlation: correlation.clone(),
                created_at: now,
            })
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_artifact_from_file(
        &self,
        run_id: &str,
        step_id: Option<&str>,
        path: &Path,
        name: Option<&str>,
        kind: &str,
        media_type: Option<&str>,
        correlation: &Value,
    ) -> StoreResult<ArtifactRecord> {
        self.ensure_open(run_id)?;
        let final_name = name
            .map(str::to_string)
            .or_else(|| path.file_name().map(|s| s.to_string_lossy().to_string()))
            .unwrap_or_else(|| "artifact.bin".to_string());
        let mt = media_type.unwrap_or_else(|| guess_media_type(&final_name));
        let stored = write_blob_from_path(&self.blobs_dir(), path, mt)?;
        let corr_json = serde_json::to_string(correlation)?;
        let id = new_id("art");
        let now = utc_now();
        self.with_open_run(run_id, |_| {
            self.register_blob(&stored)?;
            self.conn.execute(
                "INSERT INTO artifacts (id, run_id, step_id, name, kind, blob_sha256, correlation_json, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![id, run_id, step_id, final_name, kind, stored.sha256, corr_json, now],
            )?;
            Ok(())
        })?;
        Ok(ArtifactRecord {
            id,
            run_id: run_id.to_string(),
            step_id: step_id.map(str::to_string),
            name: final_name,
            kind: kind.to_string(),
            blob_sha256: stored.sha256,
            raw_bytes: stored.raw_bytes,
            stored_bytes: stored.stored_bytes,
            compression: stored.compression,
            media_type: stored.media_type,
            correlation: correlation.clone(),
            created_at: now,
        })
    }

    pub fn add_link(
        &self,
        run_id: &str,
        kind: &str,
        label: &str,
        url: &str,
    ) -> StoreResult<LinkRecord> {
        self.with_open_run(run_id, |_| {
            if let Some(existing) = self
                .conn
                .query_row(
                    "SELECT id, run_id, kind, label, url, created_at
                     FROM links
                     WHERE run_id = ?1 AND kind = ?2 AND label = ?3 AND url = ?4
                     ORDER BY id ASC LIMIT 1",
                    params![run_id, kind, label, url],
                    |r| {
                        Ok(LinkRecord {
                            id: r.get(0)?,
                            run_id: r.get(1)?,
                            kind: r.get(2)?,
                            label: r.get(3)?,
                            url: r.get(4)?,
                            created_at: r.get(5)?,
                        })
                    },
                )
                .optional()?
            {
                return Ok(existing);
            }
            let now = utc_now();
            self.conn.execute(
                "INSERT INTO links (run_id, kind, label, url, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![run_id, kind, label, url, now],
            )?;
            Ok(LinkRecord {
                id: self.conn.last_insert_rowid(),
                run_id: run_id.to_string(),
                kind: kind.to_string(),
                label: label.to_string(),
                url: url.to_string(),
                created_at: now,
            })
        })
    }

    fn abort_dangling_steps_locked(&self, run_id: &str, spec: &TestSpec) -> StoreResult<()> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, seq FROM steps WHERE run_id = ?1 AND status = 'running' ORDER BY seq ASC, id ASC",
        )?;
        let dangling: Vec<(String, String, i64)> = stmt
            .query_map(params![run_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);
        if dangling.is_empty() {
            return Ok(());
        }
        let now = utc_now();
        let allowed_by_spec = spec.allowed_red_flags.iter().any(|c| c == "exec_aborted");
        self.conn.execute(
            "UPDATE steps SET status = 'aborted' WHERE run_id = ?1 AND status = 'running'",
            params![run_id],
        )?;
        for (step_id, name, seq) in dangling {
            let msg = format!("step '{name}' was still running when finish was called");
            let ev_json = serde_json::to_string(&serde_json::json!({
                "step": name,
                "seq": seq,
            }))?;
            self.conn.execute(
                "INSERT INTO red_flags (run_id, step_id, code, severity, message, evidence_json, source, allowed_by_spec, created_at)
                 VALUES (?1, ?2, 'exec_aborted', 'blocker', ?3, ?4, 'seal', ?5, ?6)",
                params![
                    run_id,
                    step_id,
                    msg,
                    ev_json,
                    if allowed_by_spec { 1i64 } else { 0i64 },
                    now
                ],
            )?;
        }
        Ok(())
    }

    fn seal_locked(
        &self,
        run_id: &str,
        status: RunStatus,
        summary: Option<&str>,
    ) -> StoreResult<()> {
        if status == RunStatus::Running {
            return Err(StoreError::Invalid(
                "finish status cannot be 'running'".into(),
            ));
        }
        let now = utc_now();
        self.conn.execute(
            "UPDATE steps SET status = 'aborted' WHERE run_id = ?1 AND status = 'running'",
            params![run_id],
        )?;
        self.conn.execute(
            "UPDATE runs SET status = ?1, summary = COALESCE(?2, summary), updated_at = ?3, finished_at = ?3
             WHERE id = ?4",
            params![status.as_str(), summary, now, run_id],
        )?;
        let bundle = self.load_bundle(run_id)?;
        let digest = compute_seal_digest(&bundle);
        self.conn.execute(
            "UPDATE runs SET seal_digest = ?1 WHERE id = ?2",
            params![digest, run_id],
        )?;
        Ok(())
    }

    pub fn finish_run(
        &self,
        run_id: &str,
        status: RunStatus,
        summary: Option<&str>,
    ) -> StoreResult<RunRecord> {
        self.with_open_run(run_id, |run| {
            let spec = self.load_spec(&run.spec_sha256)?;
            self.abort_dangling_steps_locked(run_id, &spec)?;
            self.seal_locked(run_id, status, summary)
        })?;
        self.load_run(run_id)
    }

    pub fn finish_with_gate(
        &self,
        run_id: &str,
        requested: Option<RunStatus>,
        auto: bool,
        summary: Option<&str>,
    ) -> StoreResult<(GateDecision, Option<RunRecord>)> {
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        let run = self.ensure_open(run_id)?;
        let spec = self.load_spec(&run.spec_sha256)?;
        self.abort_dangling_steps_locked(run_id, &spec)?;
        let bundle = self.load_bundle(run_id)?;
        let decision = evaluate_finish_gate(&bundle, requested, auto);
        if !decision.allowed {
            drop(tx);
            return Ok((decision, None));
        }
        let effective_summary = summary.or(decision.reason.as_deref());
        self.seal_locked(run_id, decision.resolved_status, effective_summary)?;
        tx.commit()?;
        let run = self.load_run(run_id)?;
        Ok((decision, Some(run)))
    }

    fn referenced_blob_shas(&self, run_id: &str) -> StoreResult<Vec<String>> {
        let mut stmt = self.conn.prepare(
            "SELECT diff_blob_sha FROM runs WHERE id = ?1 AND diff_blob_sha IS NOT NULL
             UNION SELECT untracked_blob_sha FROM runs WHERE id = ?1 AND untracked_blob_sha IS NOT NULL
             UNION SELECT stdout_blob_sha FROM steps WHERE run_id = ?1 AND stdout_blob_sha IS NOT NULL
             UNION SELECT stderr_blob_sha FROM steps WHERE run_id = ?1 AND stderr_blob_sha IS NOT NULL
             UNION SELECT blob_sha256 FROM artifacts WHERE run_id = ?1
             UNION SELECT sha256 FROM baseline_files WHERE run_id = ?1 AND captured = 1 AND sha256 IS NOT NULL",
        )?;
        let shas = stmt
            .query_map(params![run_id], |r| r.get(0))?
            .collect::<Result<Vec<String>, _>>()?;
        Ok(shas)
    }

    pub fn verify_run(&self, run_id: &str) -> StoreResult<VerifyReport> {
        let bundle = self.load_bundle(run_id)?;
        let computed = compute_seal_digest(&bundle);
        let stored = bundle.run.seal_digest.clone();
        let digest_matches = stored.as_deref() == Some(computed.as_str());
        let spec_matches = spec_sha256(&bundle.spec)? == bundle.run.spec_sha256;
        let mut blob_issues = Vec::new();
        let shas = self.referenced_blob_shas(run_id)?;
        for sha in &shas {
            match self.get_blob_bytes(sha) {
                Ok(bytes) => {
                    let actual = hex::encode(Sha256::digest(&bytes));
                    if &actual != sha {
                        blob_issues.push(format!("blob {sha} content hash is {actual}"));
                    }
                }
                Err(err) => blob_issues.push(format!("blob {sha} unreadable: {err}")),
            }
        }
        let sealed = bundle.run.status != RunStatus::Running && stored.is_some();
        Ok(VerifyReport {
            run_id: bundle.run.id.clone(),
            status: bundle.run.status,
            sealed,
            stored_digest: stored,
            computed_digest: computed,
            digest_matches,
            spec_matches,
            blobs_checked: shas.len(),
            ok: sealed && digest_matches && spec_matches && blob_issues.is_empty(),
            blob_issues,
        })
    }

    pub fn load_bundle(&self, run_id: &str) -> StoreResult<RunBundle> {
        let run = self.load_run(run_id)?;
        let spec = self.load_spec(&run.spec_sha256)?;

        let mut steps_stmt = self.conn.prepare(
            "SELECT id, run_id, seq, name, kind, argv_json, cwd, exit_code, status,
                    stdout_blob_sha, stderr_blob_sha, stdout_bytes, stderr_bytes,
                    correlation_json, started_at, duration_ms
             FROM steps WHERE run_id = ?1 ORDER BY seq ASC, started_at ASC, id ASC",
        )?;
        let steps = steps_stmt
            .query_map(params![run_id], |r| {
                let kind_s: String = r.get(4)?;
                let argv_s: String = r.get(5)?;
                let status_s: String = r.get(8)?;
                let corr_s: String = r.get(13)?;
                Ok(StepRecord {
                    id: r.get(0)?,
                    run_id: r.get(1)?,
                    seq: r.get(2)?,
                    name: r.get(3)?,
                    kind: StepKind::from_str(&kind_s).unwrap_or(StepKind::Exec),
                    argv: serde_json::from_str(&argv_s).unwrap_or_default(),
                    cwd: r.get(6)?,
                    exit_code: r.get(7)?,
                    status: StepStatus::from_str(&status_s).unwrap_or(StepStatus::Running),
                    stdout_blob_sha: r.get(9)?,
                    stderr_blob_sha: r.get(10)?,
                    stdout_bytes: r.get::<_, i64>(11)? as u64,
                    stderr_bytes: r.get::<_, i64>(12)? as u64,
                    correlation: serde_json::from_str(&corr_s)
                        .unwrap_or(Value::Object(Default::default())),
                    started_at: r.get(14)?,
                    duration_ms: r.get(15)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let mut rf_stmt = self.conn.prepare(
            "SELECT id, run_id, step_id, code, severity, message, evidence_json, source, allowed_by_spec, created_at
             FROM red_flags WHERE run_id = ?1 ORDER BY id ASC",
        )?;
        let red_flags = rf_stmt
            .query_map(params![run_id], |r| {
                let sev_s: String = r.get(4)?;
                let ev_s: String = r.get(6)?;
                Ok(RedFlagRecord {
                    id: r.get(0)?,
                    run_id: r.get(1)?,
                    step_id: r.get(2)?,
                    code: r.get(3)?,
                    severity: RedFlagSeverity::from_str(&sev_s).unwrap_or(RedFlagSeverity::Blocker),
                    message: r.get(5)?,
                    evidence: serde_json::from_str(&ev_s)
                        .unwrap_or(Value::Object(Default::default())),
                    source: r.get(7)?,
                    allowed_by_spec: r.get::<_, i64>(8)? != 0,
                    created_at: r.get(9)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let mut asrt_stmt = self.conn.prepare(
            "SELECT id, run_id, criterion_id, name, expected_json, actual_json, status, evaluator, source, details_json, created_at, step_id
             FROM assertions WHERE run_id = ?1 ORDER BY id ASC",
        )?;
        let assertions = asrt_stmt
            .query_map(params![run_id], |r| {
                let exp_s: String = r.get(4)?;
                let act_s: String = r.get(5)?;
                let st_s: String = r.get(6)?;
                let ev_s: String = r.get(7)?;
                let det_s: Option<String> = r.get(9)?;
                Ok(AssertionRecord {
                    id: r.get(0)?,
                    run_id: r.get(1)?,
                    criterion_id: r.get(2)?,
                    name: r.get(3)?,
                    expected: serde_json::from_str(&exp_s).unwrap_or(Value::Null),
                    actual: serde_json::from_str(&act_s).unwrap_or(Value::Null),
                    status: AssertionStatus::from_str(&st_s).unwrap_or(AssertionStatus::Failed),
                    evaluator: Evaluator::from_str(&ev_s).unwrap_or(Evaluator::Agent),
                    source: r.get(8)?,
                    details: det_s.and_then(|s| serde_json::from_str(&s).ok()),
                    step_id: r.get(11)?,
                    created_at: r.get(10)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let mut ev_stmt = self.conn.prepare(
            "SELECT id, run_id, step_id, event_type, source, payload_json, correlation_json, created_at
             FROM events WHERE run_id = ?1 ORDER BY id ASC",
        )?;
        let events = ev_stmt
            .query_map(params![run_id], |r| {
                let pl_s: String = r.get(5)?;
                let corr_s: String = r.get(6)?;
                Ok(EventRecord {
                    id: r.get(0)?,
                    run_id: r.get(1)?,
                    step_id: r.get(2)?,
                    event_type: r.get(3)?,
                    source: r.get(4)?,
                    payload: serde_json::from_str(&pl_s)
                        .unwrap_or(Value::Object(Default::default())),
                    correlation: serde_json::from_str(&corr_s)
                        .unwrap_or(Value::Object(Default::default())),
                    created_at: r.get(7)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let mut art_stmt = self.conn.prepare(
            "SELECT a.id, a.run_id, a.step_id, a.name, a.kind, a.blob_sha256,
                    b.raw_bytes, b.stored_bytes, b.compression, b.media_type,
                    a.correlation_json, a.created_at
             FROM artifacts a
             JOIN blobs b ON b.sha256 = a.blob_sha256
             WHERE a.run_id = ?1 ORDER BY a.created_at ASC, a.id ASC",
        )?;
        let artifacts = art_stmt
            .query_map(params![run_id], |r| {
                let corr_s: String = r.get(10)?;
                Ok(ArtifactRecord {
                    id: r.get(0)?,
                    run_id: r.get(1)?,
                    step_id: r.get(2)?,
                    name: r.get(3)?,
                    kind: r.get(4)?,
                    blob_sha256: r.get(5)?,
                    raw_bytes: r.get::<_, i64>(6)? as u64,
                    stored_bytes: r.get::<_, i64>(7)? as u64,
                    compression: r.get(8)?,
                    media_type: r.get(9)?,
                    correlation: serde_json::from_str(&corr_s)
                        .unwrap_or(Value::Object(Default::default())),
                    created_at: r.get(11)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let mut link_stmt = self.conn.prepare(
            "SELECT id, run_id, kind, label, url, created_at
             FROM links WHERE run_id = ?1 ORDER BY id ASC",
        )?;
        let links = link_stmt
            .query_map(params![run_id], |r| {
                Ok(LinkRecord {
                    id: r.get(0)?,
                    run_id: r.get(1)?,
                    kind: r.get(2)?,
                    label: r.get(3)?,
                    url: r.get(4)?,
                    created_at: r.get(5)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let storage = self.run_storage_stats(run_id)?;

        let mut bf_stmt = self.conn.prepare(
            "SELECT path, size, sha256, symlink_target, captured
             FROM baseline_files WHERE run_id = ?1 ORDER BY path ASC, id ASC",
        )?;
        let baseline_files = bf_stmt
            .query_map(params![run_id], |r| {
                Ok(BaselineFileRecord {
                    path: r.get(0)?,
                    size: r.get::<_, i64>(1)? as u64,
                    sha256: r.get(2)?,
                    symlink_target: r.get(3)?,
                    captured: r.get::<_, i64>(4)? != 0,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        Ok(RunBundle {
            run,
            spec,
            steps,
            red_flags,
            assertions,
            events,
            artifacts,
            links,
            baseline_files,
            storage,
        })
    }

    pub fn run_storage_stats(&self, run_id: &str) -> StoreResult<RunStorageStats> {
        let stats = self.conn.query_row(
            "WITH refs(sha) AS (
                SELECT diff_blob_sha FROM runs WHERE id = ?1 AND diff_blob_sha IS NOT NULL
                UNION
                SELECT untracked_blob_sha FROM runs WHERE id = ?1 AND untracked_blob_sha IS NOT NULL
                UNION
                SELECT stdout_blob_sha FROM steps WHERE run_id = ?1 AND stdout_blob_sha IS NOT NULL
                UNION
                SELECT stderr_blob_sha FROM steps WHERE run_id = ?1 AND stderr_blob_sha IS NOT NULL
                UNION
                SELECT blob_sha256 FROM artifacts WHERE run_id = ?1
                UNION
                SELECT sha256 FROM baseline_files WHERE run_id = ?1 AND captured = 1 AND sha256 IS NOT NULL
             )
             SELECT COALESCE(SUM(b.raw_bytes), 0), COALESCE(SUM(b.stored_bytes), 0), COUNT(b.sha256)
             FROM refs r JOIN blobs b ON b.sha256 = r.sha",
            params![run_id],
            |r| {
                Ok(RunStorageStats {
                    raw_bytes: r.get::<_, i64>(0)? as u64,
                    stored_bytes: r.get::<_, i64>(1)? as u64,
                    blob_count: r.get::<_, i64>(2)? as u64,
                })
            },
        )?;
        Ok(stats)
    }

    pub fn list_runs(&self, filter: &ListFilter) -> StoreResult<Vec<RunListItem>> {
        let limit = if filter.limit == 0 { 30 } else { filter.limit };
        let mut stmt = self.conn.prepare(
            "SELECT r.id, r.title, r.tier, r.service, r.category_id, r.mode, r.status,
                    r.hot_group_id, r.git_head, r.git_dirty, r.env_summary, r.pinned,
                    r.created_at, r.finished_at, r.labels_json, s.criteria_count,
                    (SELECT COUNT(*) FROM red_flags f WHERE f.run_id = r.id AND f.severity = 'blocker' AND f.allowed_by_spec = 0),
                    (SELECT COUNT(*) FROM red_flags f WHERE f.run_id = r.id AND (f.severity = 'warning' OR f.allowed_by_spec = 1)),
                    (SELECT COUNT(*) FROM assertions a WHERE a.run_id = r.id AND a.status = 'passed'
                        AND a.id = (SELECT MAX(b.id) FROM assertions b WHERE b.run_id = a.run_id AND b.criterion_id = a.criterion_id)),
                    (SELECT COUNT(*) FROM assertions a WHERE a.run_id = r.id AND a.status = 'failed'
                        AND a.id = (SELECT MAX(b.id) FROM assertions b WHERE b.run_id = a.run_id AND b.criterion_id = a.criterion_id))
             FROM runs r
             JOIN specs s ON s.sha256 = r.spec_sha256
             WHERE (?1 IS NULL OR r.service = ?1)
               AND (?2 IS NULL OR r.status = ?2)
               AND (?3 IS NULL OR r.mode = ?3)
               AND (?4 IS NULL OR r.hot_group_id = ?4)
               AND (?5 = 0 OR r.pinned = 1)
             ORDER BY r.pinned DESC, r.created_at DESC",
        )?;

        let rows = stmt.query_map(
            params![
                filter.service.as_deref(),
                filter.status.map(|s| s.as_str()),
                filter.mode.as_deref(),
                filter.hot_group_id.as_deref(),
                if filter.pinned_only { 1i64 } else { 0i64 },
            ],
            |r| {
                let id: String = r.get(0)?;
                let tier_s: String = r.get(2)?;
                let status_s: String = r.get(6)?;
                let labels_s: String = r.get(14)?;
                Ok((
                    RunListItem {
                        id,
                        title: r.get(1)?,
                        tier: Tier::from_str(&tier_s).unwrap_or(Tier::Quick),
                        service: r.get(3)?,
                        category_id: r.get(4)?,
                        mode: r.get(5)?,
                        status: RunStatus::from_str(&status_s).unwrap_or(RunStatus::Running),
                        hot_group_id: r.get(7)?,
                        git_head: r.get(8)?,
                        git_dirty: r.get::<_, i64>(9)? != 0,
                        env_summary: r.get(10)?,
                        pinned: r.get::<_, i64>(11)? != 0,
                        created_at: r.get(12)?,
                        finished_at: r.get(13)?,
                        total_criteria: r.get::<_, i64>(15)? as u64,
                        blocker_flags: r.get::<_, i64>(16)? as u64,
                        warning_flags: r.get::<_, i64>(17)? as u64,
                        passed_assertions: r.get::<_, i64>(18)? as u64,
                        failed_assertions: r.get::<_, i64>(19)? as u64,
                        stored_bytes: 0,
                    },
                    labels_s,
                ))
            },
        )?;

        let mut items = Vec::new();
        for row in rows {
            let (mut item, labels_s) = row?;
            if let Some((k, v)) = &filter.label {
                let labels: BTreeMap<String, String> =
                    serde_json::from_str(&labels_s).unwrap_or_default();
                if labels.get(k) != Some(v) {
                    continue;
                }
            }
            item.stored_bytes = self.run_storage_stats(&item.id)?.stored_bytes;
            items.push(item);
            if items.len() >= limit {
                break;
            }
        }
        Ok(items)
    }

    pub fn prune(
        &mut self,
        older_than_days: f64,
        keep_pinned: bool,
        keep_recent: usize,
        dry_run: bool,
    ) -> StoreResult<PruneSummary> {
        if !dry_run {
            self.cleanup_stale_tmp();
        }
        let cutoff = (Utc::now() - Duration::seconds((older_than_days * 86400.0) as i64))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);

        let mut stmt = self
            .conn
            .prepare("SELECT id, created_at, status, pinned FROM runs ORDER BY created_at DESC")?;
        let all: Vec<(String, String, String, bool)> = stmt
            .query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get::<_, i64>(3)? != 0))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);

        let mut to_delete = Vec::new();
        for (idx, (id, created_at, status, pinned)) in all.into_iter().enumerate() {
            if idx < keep_recent {
                continue;
            }
            if status == "running" {
                continue;
            }
            if keep_pinned && pinned {
                continue;
            }
            if created_at < cutoff {
                to_delete.push(id);
            }
        }

        if dry_run || to_delete.is_empty() {
            return Ok(PruneSummary {
                dry_run,
                candidate_runs: to_delete.len(),
                deleted_runs: if dry_run { 0 } else { to_delete.len() },
                deleted_blobs: 0,
                freed_bytes: 0,
                deleted_run_ids: to_delete,
            });
        }

        let tx = self.conn.transaction()?;
        for id in &to_delete {
            tx.execute("DELETE FROM runs WHERE id = ?1", params![id])?;
        }
        tx.execute(
            "DELETE FROM specs WHERE sha256 NOT IN (SELECT DISTINCT spec_sha256 FROM runs)",
            [],
        )?;

        let orphan_blobs: Vec<(String, String, u64)> = {
            let mut bstmt = tx.prepare(
                "SELECT sha256, compression, stored_bytes FROM blobs
                 WHERE sha256 NOT IN (
                     SELECT diff_blob_sha FROM runs WHERE diff_blob_sha IS NOT NULL
                     UNION SELECT untracked_blob_sha FROM runs WHERE untracked_blob_sha IS NOT NULL
                     UNION SELECT stdout_blob_sha FROM steps WHERE stdout_blob_sha IS NOT NULL
                     UNION SELECT stderr_blob_sha FROM steps WHERE stderr_blob_sha IS NOT NULL
                     UNION SELECT blob_sha256 FROM artifacts
                     UNION SELECT sha256 FROM baseline_files WHERE sha256 IS NOT NULL
                 )",
            )?;
            let rows = bstmt.query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? as u64))
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };

        let mut freed_bytes = 0u64;
        for (sha, _, sz) in &orphan_blobs {
            tx.execute("DELETE FROM blobs WHERE sha256 = ?1", params![sha])?;
            freed_bytes += *sz;
        }
        tx.commit()?;

        let blobs_dir = self.blobs_dir();
        for (sha, comp, _) in &orphan_blobs {
            remove_blob_file(&blobs_dir, sha, comp);
        }
        let _ = self.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");

        Ok(PruneSummary {
            dry_run: false,
            candidate_runs: to_delete.len(),
            deleted_runs: to_delete.len(),
            deleted_blobs: orphan_blobs.len(),
            freed_bytes,
            deleted_run_ids: to_delete,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use seal_core::spec::build_quick_spec;
    use serde_json::json;
    use tempfile::tempdir;

    #[test]
    fn sqlite_cas_dedup_and_prune_gc() {
        let dir = tempdir().unwrap();
        let mut store = SealStore::open(dir.path()).unwrap();

        let big_json = "{\"payload\":\"".to_string() + &"a".repeat(20_000) + "\"}";
        let spec = build_quick_spec(
            "dedup test",
            "orders-api",
            Some("dedup-case"),
            &[],
            &[],
            &[],
        )
        .unwrap();

        let r1 = store
            .create_run(CreateRunInput {
                title: "Attempt 1".into(),
                tier: Tier::Quick,
                mode: "local".into(),
                spec: spec.clone(),
                hot_group_id: Some("grp_1".into()),
                previous_run_id: None,
                repo_path: None,
                git_branch: Some("develop".into()),
                git_head: Some("1111111".into()),
                git_dirty: false,
                diff_bytes: Some(big_json.as_bytes().to_vec()),
                untracked_bytes: None,
                baseline_tracked_sha: None,
                baseline_untracked_sha: None,
                baseline_files: vec![],
                env_summary: Some("local".into()),
                labels: BTreeMap::new(),
                metadata: json!({}),
            })
            .unwrap();

        let r2 = store
            .create_run(CreateRunInput {
                title: "Attempt 2".into(),
                tier: Tier::Quick,
                mode: "local".into(),
                spec,
                hot_group_id: Some("grp_1".into()),
                previous_run_id: Some(r1.id.clone()),
                repo_path: None,
                git_branch: Some("develop".into()),
                git_head: Some("1111111".into()),
                git_dirty: false,
                diff_bytes: Some(big_json.as_bytes().to_vec()),
                untracked_bytes: None,
                baseline_tracked_sha: None,
                baseline_untracked_sha: None,
                baseline_files: vec![],
                env_summary: Some("local".into()),
                labels: BTreeMap::new(),
                metadata: json!({}),
            })
            .unwrap();

        assert_eq!(r1.diff_blob_sha, r2.diff_blob_sha);
        let restored = store
            .get_blob_bytes(r1.diff_blob_sha.as_deref().unwrap())
            .unwrap();
        assert_eq!(restored, big_json.as_bytes());

        let stats = store.run_storage_stats(&r1.id).unwrap();
        assert!(
            stats.stored_bytes < 1000,
            "expected gzip compression, got {}",
            stats.stored_bytes
        );

        store
            .finish_run(&r1.id, RunStatus::Failed, Some("failed"))
            .unwrap();
        store.set_pinned(&r2.id, true).unwrap();
        store
            .finish_run(&r2.id, RunStatus::Passed, Some("ok"))
            .unwrap();

        let pruned = store.prune(-1.0, true, 0, false).unwrap();
        assert_eq!(pruned.deleted_runs, 1);
        assert_eq!(pruned.deleted_blobs, 0);

        store.set_pinned(&r2.id, false).unwrap();
        let pruned2 = store.prune(-1.0, true, 0, false).unwrap();
        assert_eq!(pruned2.deleted_runs, 1);
        assert_eq!(pruned2.deleted_blobs, 1);
    }

    #[test]
    fn add_link_deduplicates_identical_tuples() {
        let tmp = tempdir().unwrap();
        let store = SealStore::open(tmp.path().join("seal")).unwrap();
        let spec = build_quick_spec(
            "link dedup test",
            "orders-api",
            Some("check-links"),
            &[],
            &[],
            &[],
        )
        .unwrap();
        let run = store
            .create_run(CreateRunInput {
                title: "Link dedup test".into(),
                tier: Tier::Quick,
                mode: "local".into(),
                spec,
                hot_group_id: None,
                previous_run_id: None,
                repo_path: None,
                git_branch: None,
                git_head: None,
                git_dirty: false,
                diff_bytes: None,
                untracked_bytes: None,
                baseline_tracked_sha: None,
                baseline_untracked_sha: None,
                baseline_files: vec![],
                env_summary: None,
                labels: BTreeMap::new(),
                metadata: json!({}),
            })
            .unwrap();

        let first = store
            .add_link(&run.id, "trace", "Session", "custom-viewer://s/1")
            .unwrap();
        let second = store
            .add_link(&run.id, "trace", "Session", "custom-viewer://s/1")
            .unwrap();
        let distinct = store
            .add_link(
                &run.id,
                "pr",
                "PR #1",
                "https://github.com/example/r/pull/1",
            )
            .unwrap();

        assert_eq!(first.id, second.id);
        assert_ne!(first.id, distinct.id);

        let bundle = store.load_bundle(&run.id).unwrap();
        assert_eq!(bundle.links.len(), 2);
    }

    fn quick_run(store: &SealStore, title: &str) -> RunRecord {
        let spec = build_quick_spec(title, "orders-api", None, &[], &[], &[]).unwrap();
        store
            .create_run(CreateRunInput {
                title: title.into(),
                tier: Tier::Quick,
                mode: "staging".into(),
                spec,
                hot_group_id: None,
                previous_run_id: None,
                repo_path: None,
                git_branch: None,
                git_head: None,
                git_dirty: false,
                diff_bytes: None,
                untracked_bytes: None,
                baseline_tracked_sha: None,
                baseline_untracked_sha: None,
                baseline_files: vec![BaselineFileInput {
                    record: BaselineFileRecord {
                        path: "notes.txt".into(),
                        size: 5,
                        sha256: Some(hex::encode(Sha256::digest(b"hello"))),
                        symlink_target: None,
                        captured: true,
                    },
                    content: Some(b"hello".to_vec()),
                }],
                env_summary: None,
                labels: BTreeMap::new(),
                metadata: json!({}),
            })
            .unwrap()
    }

    #[test]
    fn finished_runs_are_sealed_append_only_and_verifiable() {
        let tmp = tempdir().unwrap();
        let store = SealStore::open(tmp.path()).unwrap();
        let run = quick_run(&store, "seal immutability");
        assert_eq!(run.mode, "staging");

        store
            .record_assertion(
                &run.id,
                "main",
                &json!("first try"),
                AssertionStatus::Failed,
                Evaluator::Agent,
                None,
                None,
                None,
            )
            .unwrap();
        store
            .record_assertion(
                &run.id,
                "main",
                &json!("second try"),
                AssertionStatus::Passed,
                Evaluator::Agent,
                None,
                None,
                None,
            )
            .unwrap();
        let bundle = store.load_bundle(&run.id).unwrap();
        assert_eq!(bundle.assertions.len(), 2);
        assert_eq!(bundle.baseline_files.len(), 1);
        assert_eq!(bundle.storage.blob_count, 1);

        let sealed = store
            .finish_run(&run.id, RunStatus::Passed, Some("ok"))
            .unwrap();
        let digest = sealed.seal_digest.clone().unwrap();
        assert!(digest.starts_with("sha256:"));

        assert!(matches!(
            store.finish_run(&run.id, RunStatus::Failed, None),
            Err(StoreError::Sealed(..))
        ));
        assert!(matches!(
            store.add_red_flag(
                &run.id,
                None,
                "late",
                RedFlagSeverity::Blocker,
                "after finish",
                &json!({}),
                "cli"
            ),
            Err(StoreError::Sealed(..))
        ));
        assert!(matches!(
            store.record_assertion(
                &run.id,
                "main",
                &json!("x"),
                AssertionStatus::Passed,
                Evaluator::Agent,
                None,
                None,
                None
            ),
            Err(StoreError::Sealed(..))
        ));
        assert!(matches!(
            store.update_env_summary(&run.id, "late"),
            Err(StoreError::Sealed(..))
        ));
        store.set_pinned(&run.id, true).unwrap();

        let report = store.verify_run(&run.id).unwrap();
        assert!(report.ok, "{report:?}");
        assert_eq!(report.blobs_checked, 1);

        store
            .conn
            .execute(
                "UPDATE assertions SET status = 'passed' WHERE run_id = ?1",
                params![run.id],
            )
            .unwrap();
        store
            .conn
            .execute(
                "UPDATE assertions SET actual_json = '\"edited\"' WHERE run_id = ?1",
                params![run.id],
            )
            .unwrap();
        let tampered = store.verify_run(&run.id).unwrap();
        assert!(!tampered.ok);
        assert!(!tampered.digest_matches);

        let fresh = quick_run(&store, "spec tamper");
        store
            .record_assertion(
                &fresh.id,
                "main",
                &json!("ok"),
                AssertionStatus::Passed,
                Evaluator::Agent,
                None,
                None,
                None,
            )
            .unwrap();
        store
            .finish_run(&fresh.id, RunStatus::Passed, None)
            .unwrap();
        assert!(store.verify_run(&fresh.id).unwrap().ok);
        store
            .conn
            .execute(
                "UPDATE specs SET body_json = replace(body_json, '\"allowed_red_flags\":[]', '\"allowed_red_flags\":[\"http_5xx\"]')
                 WHERE sha256 = (SELECT spec_sha256 FROM runs WHERE id = ?1)",
                params![fresh.id],
            )
            .unwrap();
        let spec_tamper = store.verify_run(&fresh.id).unwrap();
        assert!(!spec_tamper.ok);
        assert!(!spec_tamper.spec_matches);

        let sha = hex::encode(Sha256::digest(b"hello"));
        let blob_file = blob_store::blob_path(&store.blobs_dir(), &sha, "none");
        fs::write(&blob_file, b"HELLO").unwrap();
        let tampered_blob = store.verify_run(&run.id).unwrap();
        assert_eq!(tampered_blob.blob_issues.len(), 1);
    }

    #[test]
    fn gated_finish_refuses_inside_the_lock_and_keeps_run_open() {
        let tmp = tempdir().unwrap();
        let store = SealStore::open(tmp.path()).unwrap();
        let run = quick_run(&store, "gated finish");
        let (refused, sealed) = store
            .finish_with_gate(&run.id, Some(RunStatus::Passed), false, None)
            .unwrap();
        assert!(sealed.is_none());
        assert_eq!(refused.resolved_status, RunStatus::Incomplete);
        assert_eq!(store.load_run(&run.id).unwrap().status, RunStatus::Running);

        store
            .record_assertion(
                &run.id,
                "main",
                &json!("ok"),
                AssertionStatus::Passed,
                Evaluator::Agent,
                None,
                None,
                None,
            )
            .unwrap();
        store
            .add_red_flag(
                &run.id,
                None,
                "http_5xx",
                RedFlagSeverity::Blocker,
                "502",
                &json!({}),
                "probe",
            )
            .unwrap();
        let (auto, sealed) = store.finish_with_gate(&run.id, None, true, None).unwrap();
        assert_eq!(auto.resolved_status, RunStatus::NeedsReview);
        let sealed = sealed.unwrap();
        assert_eq!(sealed.status, RunStatus::NeedsReview);
        assert!(sealed.summary.unwrap().contains("http_5xx"));
        assert!(store.verify_run(&run.id).unwrap().ok);
    }

    #[test]
    fn running_steps_are_aborted_when_run_is_sealed() {
        let tmp = tempdir().unwrap();
        let store = SealStore::open(tmp.path()).unwrap();
        let run = quick_run(&store, "abort dangling");
        let step = store
            .start_step(
                &run.id,
                "dangling",
                StepKind::Exec,
                &["true".into()],
                None,
                &json!({}),
                Some("tok"),
            )
            .unwrap();
        assert!(store.verify_step_token(&run.id, &step.id, "tok").unwrap());
        assert!(!store.verify_step_token(&run.id, &step.id, "nope").unwrap());
        store
            .finish_run(&run.id, RunStatus::Incomplete, None)
            .unwrap();
        assert!(!store.verify_step_token(&run.id, &step.id, "tok").unwrap());
        store
            .finish_step(
                &step.id,
                StepStatus::Passed,
                Some(0),
                StreamSource::Bytes(b"late"),
                StreamSource::Bytes(b""),
                5,
            )
            .unwrap();
        let bundle = store.load_bundle(&run.id).unwrap();
        assert_eq!(bundle.steps[0].status, StepStatus::Aborted);
        assert!(bundle.red_flags.iter().any(|f| f.code == "exec_aborted"));
        assert!(store.verify_run(&run.id).unwrap().digest_matches);
    }

    #[test]
    fn dangling_running_step_blocks_pass_without_aborting_until_sealed() {
        let tmp = tempdir().unwrap();
        let store = SealStore::open(tmp.path()).unwrap();
        let run = quick_run(&store, "dangling gate");
        store
            .record_assertion(
                &run.id,
                "main",
                &json!("ok"),
                AssertionStatus::Passed,
                Evaluator::Agent,
                None,
                None,
                None,
            )
            .unwrap();
        let step = store
            .start_step(
                &run.id,
                "still-running",
                StepKind::Exec,
                &["sleep".into(), "60".into()],
                None,
                &json!({}),
                Some("live-tok"),
            )
            .unwrap();

        let (refused, sealed) = store
            .finish_with_gate(&run.id, Some(RunStatus::Passed), false, None)
            .unwrap();
        assert!(sealed.is_none());
        assert_eq!(refused.resolved_status, RunStatus::NeedsReview);
        assert!(
            refused
                .blocking_flags
                .iter()
                .any(|f| f.code == "exec_aborted")
        );

        let open_bundle = store.load_bundle(&run.id).unwrap();
        assert_eq!(open_bundle.run.status, RunStatus::Running);
        assert_eq!(open_bundle.steps[0].status, StepStatus::Running);
        assert!(open_bundle.red_flags.is_empty());
        assert!(
            store
                .verify_step_token(&run.id, &step.id, "live-tok")
                .unwrap()
        );

        let (auto, sealed) = store.finish_with_gate(&run.id, None, true, None).unwrap();
        assert_eq!(auto.resolved_status, RunStatus::NeedsReview);
        let sealed = sealed.unwrap();
        assert_eq!(sealed.status, RunStatus::NeedsReview);
        let final_bundle = store.load_bundle(&run.id).unwrap();
        assert_eq!(final_bundle.steps[0].status, StepStatus::Aborted);
        assert!(
            final_bundle
                .red_flags
                .iter()
                .any(|f| f.code == "exec_aborted" && f.severity == RedFlagSeverity::Blocker)
        );
        assert!(store.verify_run(&run.id).unwrap().ok);
    }

    #[test]
    fn v1_database_migrates_to_v2_in_place() {
        let tmp = tempdir().unwrap();
        let home = tmp.path().join("legacy");
        fs::create_dir_all(home.join("blobs")).unwrap();
        {
            let conn = Connection::open(home.join("seal.sqlite3")).unwrap();
            conn.execute_batch(include_str!("../tests/fixtures/schema_v1.sql"))
                .unwrap();
            conn.execute_batch(
                "INSERT INTO specs (sha256, spec_id, name, service, tier, criteria_count, allowed_red_flags_json, body_json, created_at)
                 VALUES ('spec1', 'legacy-case', 'legacy', 'orders-api', 'quick', 1, '[]',
                   '{\"schema_version\":1,\"id\":\"legacy-case\",\"name\":\"legacy\",\"service\":\"orders-api\",\"description\":\"d\",\"criteria\":[{\"id\":\"main\",\"name\":\"m\",\"trigger\":{},\"expected\":{}}]}',
                   '2026-01-01T00:00:00.000Z');
                 INSERT INTO runs (id, title, tier, service, category_id, mode, status, spec_sha256, created_at, updated_at, finished_at)
                 VALUES ('seal_legacy', 'legacy run', 'quick', 'orders-api', 'legacy-case', 'dev', 'passed', 'spec1',
                   '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', '2026-01-01T00:01:00.000Z');
                 INSERT INTO steps (id, run_id, seq, name, kind, status, started_at)
                 VALUES ('step_legacy', 'seal_legacy', 1, 'probe', 'exec', 'passed', '2026-01-01T00:00:10.000Z');
                 INSERT INTO assertions (run_id, criterion_id, name, expected_json, actual_json, status, evaluator, created_at)
                 VALUES ('seal_legacy', 'main', 'm', '{}', '\"ok\"', 'passed', 'agent', '2026-01-01T00:00:20.000Z');",
            )
            .unwrap();
        }

        let store = SealStore::open(&home).unwrap();
        let version: i64 = store
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        let legacy = store.load_bundle("seal_legacy").unwrap();
        assert_eq!(legacy.run.mode, "dev");
        assert_eq!(legacy.run.seal_digest, None);
        assert_eq!(legacy.assertions.len(), 1);
        assert_eq!(legacy.steps.len(), 1);
        let report = store.verify_run("seal_legacy").unwrap();
        assert!(!report.sealed);

        let fresh = quick_run(&store, "after migration");
        for attempt in ["a", "b"] {
            store
                .record_assertion(
                    &fresh.id,
                    "main",
                    &json!(attempt),
                    AssertionStatus::Passed,
                    Evaluator::Agent,
                    None,
                    None,
                    None,
                )
                .unwrap();
        }
        assert_eq!(store.load_bundle(&fresh.id).unwrap().assertions.len(), 2);
        let fk_violations: i64 = store
            .conn
            .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(fk_violations, 0);
        drop(store);
        let reopened = SealStore::open(&home).unwrap();
        assert_eq!(
            reopened.load_run("seal_legacy").unwrap().status,
            RunStatus::Passed
        );
    }
}
