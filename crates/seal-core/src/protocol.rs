use crate::model::{AssertionStatus, Evaluator, RedFlagSeverity};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const PROTOCOL_PREFIX: &str = "@@SEAL ";
pub const PROTOCOL_TOKEN_PREFIX: &str = "@@SEAL:";

#[derive(Debug, Clone)]
pub struct ProtocolLine {
    pub token: Option<String>,
    pub directive: Result<ProtocolDirective, String>,
}

impl ProtocolLine {
    pub fn is_trusted(&self, expected_token: &str) -> bool {
        !expected_token.is_empty()
            && self
                .token
                .as_deref()
                .is_some_and(|t| constant_time_eq(t.as_bytes(), expected_token.as_bytes()))
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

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

pub fn parse_protocol_line(line: &str) -> Option<ProtocolLine> {
    let trimmed = line.trim();
    let (token, payload) = if let Some(rest) = trimmed.strip_prefix(PROTOCOL_TOKEN_PREFIX) {
        let (token, payload) = rest.split_once(char::is_whitespace)?;
        (Some(token.to_string()), payload)
    } else {
        (None, trimmed.strip_prefix(PROTOCOL_PREFIX)?)
    };
    Some(ProtocolLine {
        token,
        directive: serde_json::from_str::<ProtocolDirective>(payload.trim())
            .map_err(|e| e.to_string()),
    })
}
