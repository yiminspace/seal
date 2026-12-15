use crate::model::{AssertionStatus, Evaluator, RedFlagSeverity};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const PROTOCOL_PREFIX: &str = "@@SEAL ";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ProtocolDirective {
    Progress {
        msg: String,
    },
    Env {
        summary: String,
    },
    Flag {
        code: String,
        #[serde(default = "default_blocker")]
        severity: RedFlagSeverity,
        msg: String,
        #[serde(default)]
        evidence: Value,
        #[serde(default = "default_probe_source")]
        source: String,
    },
    Link {
        kind: String,
        label: String,
        url: String,
    },
    Artifact {
        path: String,
        #[serde(default)]
        name: Option<String>,
        #[serde(default = "default_artifact_kind")]
        kind: String,
        #[serde(default)]
        media_type: Option<String>,
        #[serde(default)]
        correlation: Value,
    },
    Assert {
        criterion: String,
        status: AssertionStatus,
        #[serde(default)]
        actual: Value,
        #[serde(default = "default_auto_evaluator")]
        evaluator: Evaluator,
        #[serde(default)]
        source: Option<String>,
        #[serde(default)]
        details: Option<Value>,
    },
    Event {
        event_type: String,
        #[serde(default)]
        payload: Value,
        #[serde(default = "default_probe_source")]
        source: String,
        #[serde(default)]
        correlation: Value,
    },
}

fn default_blocker() -> RedFlagSeverity {
    RedFlagSeverity::Blocker
}

fn default_probe_source() -> String {
    "probe".to_string()
}

fn default_artifact_kind() -> String {
    "file".to_string()
}

fn default_auto_evaluator() -> Evaluator {
    Evaluator::Auto
}

pub fn parse_protocol_line(line: &str) -> Option<Result<ProtocolDirective, String>> {
    let trimmed = line.trim();
    let payload = trimmed.strip_prefix(PROTOCOL_PREFIX)?;
    Some(serde_json::from_str::<ProtocolDirective>(payload).map_err(|e| e.to_string()))
}
