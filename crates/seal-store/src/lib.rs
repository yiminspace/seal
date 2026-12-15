pub mod blob_store;

use blob_store::{StoredBlob, guess_media_type, read_blob, remove_blob_file, write_blob};
use chrono::{Duration, Utc};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use seal_core::model::*;
use seal_core::spec::spec_sha256;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use thiserror::Error;

const SCHEMA_SQL: &str = include_str!("schema.sql");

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
    #[error("invalid data: {0}")]
    Invalid(String),
}

pub type StoreResult<T> = Result<T, StoreError>;

#[derive(Debug, Clone)]
pub struct CreateRunInput {
    pub title: String,
    pub tier: Tier,
    pub mode: RunMode,
    pub spec: TestSpec,
    pub hot_group_id: Option<String>,
    pub previous_run_id: Option<String>,
    pub repo_path: Option<String>,
    pub git_branch: Option<String>,
    pub git_head: Option<String>,
    pub git_dirty: bool,
    pub diff_bytes: Option<Vec<u8>>,
    pub untracked_bytes: Option<Vec<u8>>,
    pub env_summary: Option<String>,
    pub labels: BTreeMap<String, String>,
    pub metadata: Value,
}

#[derive(Debug, Clone, Default)]
pub struct ListFilter {
    pub service: Option<String>,
    pub status: Option<RunStatus>,
    pub mode: Option<RunMode>,
    pub hot_group_id: Option<String>,
    pub label: Option<(String, String)>,
    pub pinned_only: bool,
    pub limit: usize,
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
        let db_path = home.join("seal.sqlite3");
        let conn = Connection::open(&db_path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )?;
        conn.execute_batch(SCHEMA_SQL)?;
        Ok(Self { home, conn })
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
        Ok(stored)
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

        self.conn.execute(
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

        let diff_blob_sha = match input.diff_bytes {
            Some(bytes) if !bytes.is_empty() => Some(self.put_blob(&bytes, "text/plain")?.sha256),
            _ => None,
        };
        let untracked_blob_sha = match input.untracked_bytes {
            Some(bytes) if !bytes.is_empty() => {
                Some(self.put_blob(&bytes, "application/json")?.sha256)
            }
            _ => None,
        };

        let run_id = new_id("seal");
        let labels_json = serde_json::to_string(&input.labels)?;
        let metadata_json = serde_json::to_string(&input.metadata)?;

        self.conn.execute(
            "INSERT INTO runs (
                id, title, tier, service, category_id, mode, status,
                hot_group_id, previous_run_id, repo_path, git_branch, git_head, git_dirty,
                diff_blob_sha, untracked_blob_sha, spec_sha256, env_summary,
                labels_json, metadata_json, summary, pinned, created_at, updated_at, finished_at
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, 'running',
                ?7, ?8, ?9, ?10, ?11, ?12,
                ?13, ?14, ?15, ?16,
                ?17, ?18, NULL, 0, ?19, ?19, NULL
             )",
            params![
                run_id,
                input.title,
                input.tier.as_str(),
                input.spec.service,
                input.spec.id,
                input.mode.as_str(),
                input.hot_group_id,
                input.previous_run_id,
                input.repo_path,
                input.git_branch,
                input.git_head,
                if input.git_dirty { 1i64 } else { 0i64 },
                diff_blob_sha,
                untracked_blob_sha,
                spec_hash,
                input.env_summary,
                labels_json,
                metadata_json,
                now
            ],
        )?;

        self.load_run(&run_id)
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
                        labels_json, metadata_json, summary, pinned, created_at, updated_at, finished_at
                 FROM runs WHERE id = ?1",
                params![run_id],
                |r| {
                    let tier_s: String = r.get(2)?;
                    let mode_s: String = r.get(5)?;
                    let status_s: String = r.get(6)?;
                    let labels_s: String = r.get(17)?;
                    let meta_s: String = r.get(18)?;
                    Ok(RunRecord {
                        id: r.get(0)?,
                        title: r.get(1)?,
                        tier: Tier::from_str(&tier_s).unwrap_or(Tier::Quick),
                        service: r.get(3)?,
                        category_id: r.get(4)?,
                        mode: RunMode::from_str(&mode_s).unwrap_or(RunMode::Local),
                        status: RunStatus::from_str(&status_s).unwrap_or(RunStatus::Running),
                        hot_group_id: r.get(7)?,
                        previous_run_id: r.get(8)?,
                        repo_path: r.get(9)?,
                        git_branch: r.get(10)?,
                        git_head: r.get(11)?,
                        git_dirty: r.get::<_, i64>(12)? != 0,
                        diff_blob_sha: r.get(13)?,
                        untracked_blob_sha: r.get(14)?,
                        spec_sha256: r.get(15)?,
                        env_summary: r.get(16)?,
                        labels: serde_json::from_str(&labels_s).unwrap_or_default(),
                        metadata: serde_json::from_str(&meta_s).unwrap_or(Value::Object(Default::default())),
                        summary: r.get(19)?,
                        pinned: r.get::<_, i64>(20)? != 0,
                        created_at: r.get(21)?,
                        updated_at: r.get(22)?,
                        finished_at: r.get(23)?,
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

    pub fn update_env_summary(&self, run_id: &str, env_summary: &str) -> StoreResult<()> {
        let now = utc_now();
        let updated = self.conn.execute(
            "UPDATE runs SET env_summary = ?1, updated_at = ?2 WHERE id = ?3",
            params![env_summary, now, run_id],
        )?;
        if updated == 0 {
            return Err(StoreError::RunNotFound(run_id.to_string()));
        }
        Ok(())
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

    pub fn start_step(
        &self,
        run_id: &str,
        name: &str,
        kind: StepKind,
        argv: &[String],
        cwd: Option<&str>,
        correlation: &Value,
    ) -> StoreResult<StepRecord> {
        let now = utc_now();
        let seq: i64 = self.conn.query_row(
            "SELECT COALESCE(MAX(seq), 0) + 1 FROM steps WHERE run_id = ?1",
            params![run_id],
            |r| r.get(0),
        )?;
        let step_id = new_id("step");
        let argv_json = serde_json::to_string(argv)?;
        let corr_json = serde_json::to_string(correlation)?;

        self.conn.execute(
            "INSERT INTO steps (
                id, run_id, seq, name, kind, argv_json, cwd, exit_code, status,
                stdout_blob_sha, stderr_blob_sha, stdout_bytes, stderr_bytes,
                correlation_json, started_at, duration_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, 'running', NULL, NULL, 0, 0, ?8, ?9, NULL)",
            params![
                step_id,
                run_id,
                seq,
                name,
                kind.as_str(),
                argv_json,
                cwd,
                corr_json,
                now
            ],
        )?;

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
        stdout_bytes: &[u8],
        stderr_bytes: &[u8],
        duration_ms: i64,
    ) -> StoreResult<()> {
        let stdout_sha = if stdout_bytes.is_empty() {
            None
        } else {
            Some(self.put_blob(stdout_bytes, "text/plain")?.sha256)
        };
        let stderr_sha = if stderr_bytes.is_empty() {
            None
        } else {
            Some(self.put_blob(stderr_bytes, "text/plain")?.sha256)
        };

        self.conn.execute(
            "UPDATE steps
             SET status = ?1, exit_code = ?2, stdout_blob_sha = ?3, stderr_blob_sha = ?4,
                 stdout_bytes = ?5, stderr_bytes = ?6, duration_ms = ?7
             WHERE id = ?8",
            params![
                status.as_str(),
                exit_code,
                stdout_sha,
                stderr_sha,
                stdout_bytes.len() as i64,
                stderr_bytes.len() as i64,
                duration_ms,
                step_id
            ],
        )?;
        Ok(())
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
        let run = self.load_run(run_id)?;
        let spec = self.load_spec(&run.spec_sha256)?;
        let allowed_by_spec = spec.allowed_red_flags.iter().any(|c| c == code);
        let now = utc_now();
        let ev_json = serde_json::to_string(evidence)?;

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
    ) -> StoreResult<AssertionRecord> {
        let run = self.load_run(run_id)?;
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
        let actual_json = serde_json::to_string(actual)?;
        let details_json = details.map(serde_json::to_string).transpose()?;

        self.conn.execute(
            "INSERT INTO assertions (run_id, criterion_id, name, expected_json, actual_json, status, evaluator, source, details_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(run_id, criterion_id) DO UPDATE SET
                actual_json = excluded.actual_json,
                status = excluded.status,
                evaluator = excluded.evaluator,
                source = excluded.source,
                details_json = excluded.details_json,
                created_at = excluded.created_at",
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
            created_at: now,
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
        let now = utc_now();
        let payload_json = serde_json::to_string(payload)?;
        let corr_json = serde_json::to_string(correlation)?;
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
        let data = fs::read(path)?;
        let final_name = name
            .map(str::to_string)
            .or_else(|| path.file_name().map(|s| s.to_string_lossy().to_string()))
            .unwrap_or_else(|| "artifact.bin".to_string());
        let mt = media_type.unwrap_or_else(|| guess_media_type(&final_name));
        let stored = self.put_blob(&data, mt)?;

        let id = new_id("art");
        let now = utc_now();
        let corr_json = serde_json::to_string(correlation)?;
        self.conn.execute(
            "INSERT INTO artifacts (id, run_id, step_id, name, kind, blob_sha256, correlation_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![id, run_id, step_id, final_name, kind, stored.sha256, corr_json, now],
        )?;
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
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        if let Some(existing) = tx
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
            tx.commit()?;
            return Ok(existing);
        }

        let now = utc_now();
        tx.execute(
            "INSERT INTO links (run_id, kind, label, url, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![run_id, kind, label, url, now],
        )?;
        let id = tx.last_insert_rowid();
        tx.commit()?;
        Ok(LinkRecord {
            id,
            run_id: run_id.to_string(),
            kind: kind.to_string(),
            label: label.to_string(),
            url: url.to_string(),
            created_at: now,
        })
    }

    pub fn finish_run(
        &self,
        run_id: &str,
        status: RunStatus,
        summary: Option<&str>,
    ) -> StoreResult<RunRecord> {
        let now = utc_now();
        let updated = self.conn.execute(
            "UPDATE runs SET status = ?1, summary = COALESCE(?2, summary), updated_at = ?3, finished_at = ?3
             WHERE id = ?4",
            params![status.as_str(), summary, now, run_id],
        )?;
        if updated == 0 {
            return Err(StoreError::RunNotFound(run_id.to_string()));
        }
        self.load_run(run_id)
    }

    pub fn load_bundle(&self, run_id: &str) -> StoreResult<RunBundle> {
        let run = self.load_run(run_id)?;
        let spec = self.load_spec(&run.spec_sha256)?;

        let mut steps_stmt = self.conn.prepare(
            "SELECT id, run_id, seq, name, kind, argv_json, cwd, exit_code, status,
                    stdout_blob_sha, stderr_blob_sha, stdout_bytes, stderr_bytes,
                    correlation_json, started_at, duration_ms
             FROM steps WHERE run_id = ?1 ORDER BY seq ASC",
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
            "SELECT id, run_id, criterion_id, name, expected_json, actual_json, status, evaluator, source, details_json, created_at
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
             WHERE a.run_id = ?1 ORDER BY a.created_at ASC",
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

        Ok(RunBundle {
            run,
            spec,
            steps,
            red_flags,
            assertions,
            events,
            artifacts,
            links,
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
                    (SELECT COUNT(*) FROM assertions a WHERE a.run_id = r.id AND a.status = 'passed'),
                    (SELECT COUNT(*) FROM assertions a WHERE a.run_id = r.id AND a.status = 'failed')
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
                filter.mode.map(|m| m.as_str()),
                filter.hot_group_id.as_deref(),
                if filter.pinned_only { 1i64 } else { 0i64 },
            ],
            |r| {
                let id: String = r.get(0)?;
                let tier_s: String = r.get(2)?;
                let mode_s: String = r.get(5)?;
                let status_s: String = r.get(6)?;
                let labels_s: String = r.get(14)?;
                Ok((
                    RunListItem {
                        id,
                        title: r.get(1)?,
                        tier: Tier::from_str(&tier_s).unwrap_or(Tier::Quick),
                        service: r.get(3)?,
                        category_id: r.get(4)?,
                        mode: RunMode::from_str(&mode_s).unwrap_or(RunMode::Local),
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
                mode: RunMode::Local,
                spec: spec.clone(),
                hot_group_id: Some("grp_1".into()),
                previous_run_id: None,
                repo_path: None,
                git_branch: Some("develop".into()),
                git_head: Some("1111111".into()),
                git_dirty: false,
                diff_bytes: Some(big_json.as_bytes().to_vec()),
                untracked_bytes: None,
                env_summary: Some("local".into()),
                labels: BTreeMap::new(),
                metadata: json!({}),
            })
            .unwrap();

        let r2 = store
            .create_run(CreateRunInput {
                title: "Attempt 2".into(),
                tier: Tier::Quick,
                mode: RunMode::Local,
                spec,
                hot_group_id: Some("grp_1".into()),
                previous_run_id: Some(r1.id.clone()),
                repo_path: None,
                git_branch: Some("develop".into()),
                git_head: Some("1111111".into()),
                git_dirty: false,
                diff_bytes: Some(big_json.as_bytes().to_vec()),
                untracked_bytes: None,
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
                mode: RunMode::Local,
                spec,
                hot_group_id: None,
                previous_run_id: None,
                repo_path: None,
                git_branch: None,
                git_head: None,
                git_dirty: false,
                diff_bytes: None,
                untracked_bytes: None,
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
}
