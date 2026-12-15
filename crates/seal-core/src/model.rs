use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;
use uuid::Uuid;

pub fn utc_now() -> String {
    Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

pub fn new_id(prefix: &str) -> String {
    let raw = Uuid::new_v4().simple().to_string();
    format!("{prefix}_{}", &raw[..16])
}

pub fn new_token() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

pub fn validate_mode(raw: &str) -> Result<String, String> {
    let mode = raw.trim().to_ascii_lowercase();
    let valid = !mode.is_empty()
        && mode.len() <= 32
        && mode
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && mode
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if valid {
        Ok(mode)
    } else {
        Err(format!(
            "invalid mode '{raw}' (use 1-32 chars of a-z, 0-9, '.', '_' or '-', e.g. local, dev, staging, ci)"
        ))
    }
}

pub fn parse_json_or_text(raw: &str) -> Value {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Value::String(String::new());
    }
    serde_json::from_str(trimmed).unwrap_or_else(|_| Value::String(raw.to_string()))
}

pub fn parse_json_object(raw: Option<&str>) -> Result<Value, String> {
    match raw {
        None => Ok(Value::Object(Default::default())),
        Some(text) if text.trim().is_empty() => Ok(Value::Object(Default::default())),
        Some(text) => {
            let val: Value =
                serde_json::from_str(text).map_err(|e| format!("invalid JSON object: {e}"))?;
            if !val.is_object() {
                return Err("expected a JSON object".to_string());
            }
            Ok(val)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    Quick,
    Strict,
}

impl Tier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Tier::Quick => "quick",
            Tier::Strict => "strict",
        }
    }
}

impl fmt::Display for Tier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Tier {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "quick" => Ok(Tier::Quick),
            "strict" => Ok(Tier::Strict),
            other => Err(format!("invalid tier '{other}' (expected quick|strict)")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Running,
    Passed,
    Failed,
    NeedsReview,
    Aborted,
    Incomplete,
}

impl RunStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            RunStatus::Running => "running",
            RunStatus::Passed => "passed",
            RunStatus::Failed => "failed",
            RunStatus::NeedsReview => "needs_review",
            RunStatus::Aborted => "aborted",
            RunStatus::Incomplete => "incomplete",
        }
    }

    pub fn is_terminal(&self) -> bool {
        !matches!(self, RunStatus::Running)
    }

    pub fn exit_code(&self) -> i32 {
        match self {
            RunStatus::Passed => 0,
            RunStatus::Failed => 1,
            RunStatus::NeedsReview => 2,
            RunStatus::Incomplete | RunStatus::Aborted | RunStatus::Running => 3,
        }
    }
}

impl fmt::Display for RunStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RunStatus {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "running" => Ok(RunStatus::Running),
            "passed" => Ok(RunStatus::Passed),
            "failed" => Ok(RunStatus::Failed),
            "needs_review" | "needs-review" => Ok(RunStatus::NeedsReview),
            "aborted" => Ok(RunStatus::Aborted),
            "incomplete" => Ok(RunStatus::Incomplete),
            other => Err(format!(
                "invalid status '{other}' (expected running|passed|failed|needs_review|aborted|incomplete)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepKind {
    Exec,
    Probe,
    Http,
    Wait,
}

impl StepKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            StepKind::Exec => "exec",
            StepKind::Probe => "probe",
            StepKind::Http => "http",
            StepKind::Wait => "wait",
        }
    }
}

impl FromStr for StepKind {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "exec" => Ok(StepKind::Exec),
            "probe" => Ok(StepKind::Probe),
            "http" => Ok(StepKind::Http),
            "wait" => Ok(StepKind::Wait),
            other => Err(format!("invalid step kind '{other}'")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepStatus {
    Running,
    Passed,
    Failed,
    Timeout,
    Aborted,
}

impl StepStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            StepStatus::Running => "running",
            StepStatus::Passed => "passed",
            StepStatus::Failed => "failed",
            StepStatus::Timeout => "timeout",
            StepStatus::Aborted => "aborted",
        }
    }
}

impl FromStr for StepStatus {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "running" => Ok(StepStatus::Running),
            "passed" => Ok(StepStatus::Passed),
            "failed" => Ok(StepStatus::Failed),
            "timeout" => Ok(StepStatus::Timeout),
            "aborted" => Ok(StepStatus::Aborted),
            other => Err(format!("invalid step status '{other}'")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedFlagSeverity {
    Blocker,
    Warning,
}

impl RedFlagSeverity {
    pub fn as_str(&self) -> &'static str {
        match self {
            RedFlagSeverity::Blocker => "blocker",
            RedFlagSeverity::Warning => "warning",
        }
    }
}

impl fmt::Display for RedFlagSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RedFlagSeverity {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "blocker" | "error" | "critical" => Ok(RedFlagSeverity::Blocker),
            "warning" | "warn" => Ok(RedFlagSeverity::Warning),
            other => Err(format!(
                "invalid severity '{other}' (expected blocker|warning)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssertionStatus {
    Passed,
    Failed,
    Skipped,
}

impl AssertionStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            AssertionStatus::Passed => "passed",
            AssertionStatus::Failed => "failed",
            AssertionStatus::Skipped => "skipped",
        }
    }
}

impl fmt::Display for AssertionStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AssertionStatus {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "passed" | "pass" | "true" => Ok(AssertionStatus::Passed),
            "failed" | "fail" | "false" => Ok(AssertionStatus::Failed),
            "skipped" | "skip" => Ok(AssertionStatus::Skipped),
            other => Err(format!(
                "invalid assertion status '{other}' (expected passed|failed|skipped)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Evaluator {
    Auto,
    Agent,
    Judge,
}

impl Evaluator {
    pub fn as_str(&self) -> &'static str {
        match self {
            Evaluator::Auto => "auto",
            Evaluator::Agent => "agent",
            Evaluator::Judge => "judge",
        }
    }
}

impl fmt::Display for Evaluator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Evaluator {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Evaluator::Auto),
            "agent" => Ok(Evaluator::Agent),
            "judge" => Ok(Evaluator::Judge),
            other => Err(format!(
                "invalid evaluator '{other}' (expected auto|agent|judge)"
            )),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Criterion {
    pub id: String,
    pub name: String,
    pub trigger: Value,
    pub expected: Value,
    #[serde(default)]
    pub forbidden_side_effects: Vec<String>,
    #[serde(default)]
    pub probes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_evaluator: Option<Evaluator>,
}

impl Criterion {
    pub fn accepts_evaluator(&self, evaluator: Evaluator) -> bool {
        match self.required_evaluator {
            None | Some(Evaluator::Agent) => true,
            Some(Evaluator::Auto) => evaluator == Evaluator::Auto,
            Some(Evaluator::Judge) => matches!(evaluator, Evaluator::Auto | Evaluator::Judge),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestSpec {
    pub schema_version: u32,
    pub id: String,
    pub name: String,
    pub service: String,
    pub description: String,
    #[serde(default)]
    pub setup: Vec<String>,
    #[serde(default)]
    pub cleanup: Vec<String>,
    #[serde(default)]
    pub allowed_red_flags: Vec<String>,
    pub criteria: Vec<Criterion>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunRecord {
    pub id: String,
    pub title: String,
    pub tier: Tier,
    pub service: String,
    pub category_id: String,
    pub mode: String,
    pub status: RunStatus,
    pub hot_group_id: Option<String>,
    pub previous_run_id: Option<String>,
    pub repo_path: Option<String>,
    pub git_branch: Option<String>,
    pub git_head: Option<String>,
    pub git_dirty: bool,
    pub diff_blob_sha: Option<String>,
    pub untracked_blob_sha: Option<String>,
    #[serde(default)]
    pub baseline_tracked_sha: Option<String>,
    #[serde(default)]
    pub baseline_untracked_sha: Option<String>,
    pub spec_sha256: String,
    pub env_summary: Option<String>,
    pub labels: BTreeMap<String, String>,
    pub metadata: Value,
    pub summary: Option<String>,
    pub pinned: bool,
    pub created_at: String,
    pub updated_at: String,
    pub finished_at: Option<String>,
    #[serde(default)]
    pub seal_digest: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepRecord {
    pub id: String,
    pub run_id: String,
    pub seq: i64,
    pub name: String,
    pub kind: StepKind,
    pub argv: Vec<String>,
    pub cwd: Option<String>,
    pub exit_code: Option<i32>,
    pub status: StepStatus,
    pub stdout_blob_sha: Option<String>,
    pub stderr_blob_sha: Option<String>,
    pub stdout_bytes: u64,
    pub stderr_bytes: u64,
    pub correlation: Value,
    pub started_at: String,
    pub duration_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedFlagRecord {
    pub id: i64,
    pub run_id: String,
    pub step_id: Option<String>,
    pub code: String,
    pub severity: RedFlagSeverity,
    pub message: String,
    pub evidence: Value,
    pub source: String,
    pub allowed_by_spec: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssertionRecord {
    pub id: i64,
    pub run_id: String,
    pub criterion_id: String,
    pub name: String,
    pub expected: Value,
    pub actual: Value,
    pub status: AssertionStatus,
    pub evaluator: Evaluator,
    pub source: Option<String>,
    pub details: Option<Value>,
    #[serde(default)]
    pub step_id: Option<String>,
    pub created_at: String,
}

pub fn latest_assertions(records: &[AssertionRecord]) -> Vec<&AssertionRecord> {
    let mut order: Vec<&str> = Vec::new();
    let mut latest: std::collections::HashMap<&str, &AssertionRecord> =
        std::collections::HashMap::new();
    for record in records {
        let key = record.criterion_id.as_str();
        match latest.get(key) {
            None => {
                order.push(key);
                latest.insert(key, record);
            }
            Some(existing) if record.id >= existing.id => {
                latest.insert(key, record);
            }
            Some(_) => {}
        }
    }
    order
        .into_iter()
        .filter_map(|k| latest.get(k).copied())
        .collect()
}

pub fn assertion_attempts(records: &[AssertionRecord], criterion_id: &str) -> usize {
    records
        .iter()
        .filter(|r| r.criterion_id == criterion_id)
        .count()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineFileRecord {
    pub path: String,
    pub size: u64,
    pub sha256: Option<String>,
    pub symlink_target: Option<String>,
    pub captured: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventRecord {
    pub id: i64,
    pub run_id: String,
    pub step_id: Option<String>,
    pub event_type: String,
    pub source: String,
    pub payload: Value,
    pub correlation: Value,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactRecord {
    pub id: String,
    pub run_id: String,
    pub step_id: Option<String>,
    pub name: String,
    pub kind: String,
    pub blob_sha256: String,
    pub raw_bytes: u64,
    pub stored_bytes: u64,
    pub compression: String,
    pub media_type: String,
    pub correlation: Value,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkRecord {
    pub id: i64,
    pub run_id: String,
    pub kind: String,
    pub label: String,
    pub url: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RunStorageStats {
    pub raw_bytes: u64,
    pub stored_bytes: u64,
    pub blob_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunBundle {
    pub run: RunRecord,
    pub spec: TestSpec,
    pub steps: Vec<StepRecord>,
    pub red_flags: Vec<RedFlagRecord>,
    pub assertions: Vec<AssertionRecord>,
    pub events: Vec<EventRecord>,
    pub artifacts: Vec<ArtifactRecord>,
    pub links: Vec<LinkRecord>,
    #[serde(default)]
    pub baseline_files: Vec<BaselineFileRecord>,
    pub storage: RunStorageStats,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunListItem {
    pub id: String,
    pub title: String,
    pub tier: Tier,
    pub service: String,
    pub category_id: String,
    pub mode: String,
    pub status: RunStatus,
    pub hot_group_id: Option<String>,
    pub git_head: Option<String>,
    pub git_dirty: bool,
    pub env_summary: Option<String>,
    pub pinned: bool,
    pub created_at: String,
    pub finished_at: Option<String>,
    pub blocker_flags: u64,
    pub warning_flags: u64,
    pub passed_assertions: u64,
    pub failed_assertions: u64,
    pub total_criteria: u64,
    pub stored_bytes: u64,
}
