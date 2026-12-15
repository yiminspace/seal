use crate::model::{AssertionStatus, RedFlagRecord, RedFlagSeverity, RunBundle, RunStatus, Tier};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateDecision {
    pub allowed: bool,
    pub resolved_status: RunStatus,
    pub blocking_flags: Vec<RedFlagRecord>,
    pub warning_flags: Vec<RedFlagRecord>,
    pub missing_criteria: Vec<String>,
    pub failed_criteria: Vec<String>,
    pub skipped_criteria: Vec<String>,
    pub reason: Option<String>,
}

pub fn evaluate_finish_gate(
    bundle: &RunBundle,
    requested: Option<RunStatus>,
    auto: bool,
) -> GateDecision {
    let allowed_codes: HashSet<&str> = bundle
        .spec
        .allowed_red_flags
        .iter()
        .map(String::as_str)
        .collect();

    let mut blocking_flags = Vec::new();
    let mut warning_flags = Vec::new();
    for flag in &bundle.red_flags {
        let is_allowed = flag.allowed_by_spec || allowed_codes.contains(flag.code.as_str());
        if flag.severity == RedFlagSeverity::Blocker && !is_allowed {
            blocking_flags.push(flag.clone());
        } else if !is_allowed || flag.severity == RedFlagSeverity::Warning {
            warning_flags.push(flag.clone());
        }
    }

    let mut assertion_map = std::collections::HashMap::new();
    for a in &bundle.assertions {
        assertion_map.insert(a.criterion_id.as_str(), a.status);
    }

    let mut missing_criteria = Vec::new();
    let mut failed_criteria = Vec::new();
    let mut skipped_criteria = Vec::new();

    for c in &bundle.spec.criteria {
        match assertion_map.get(c.id.as_str()) {
            None => missing_criteria.push(c.id.clone()),
            Some(AssertionStatus::Failed) => failed_criteria.push(c.id.clone()),
            Some(AssertionStatus::Skipped) => skipped_criteria.push(c.id.clone()),
            Some(AssertionStatus::Passed) => {}
        }
    }

    if auto {
        let resolved = if !failed_criteria.is_empty() {
            RunStatus::Failed
        } else if !blocking_flags.is_empty() {
            RunStatus::NeedsReview
        } else if (bundle.run.tier == Tier::Strict && !missing_criteria.is_empty())
            || !skipped_criteria.is_empty()
        {
            RunStatus::Incomplete
        } else {
            RunStatus::Passed
        };

        let reason = match resolved {
            RunStatus::NeedsReview => Some(format!(
                "blocked by {} unallowed blocker flag(s): {}",
                blocking_flags.len(),
                blocking_flags
                    .iter()
                    .map(|f| f.code.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
            RunStatus::Failed => Some(format!(
                "{} assertion(s) failed: {}",
                failed_criteria.len(),
                failed_criteria.join(", ")
            )),
            RunStatus::Incomplete if !missing_criteria.is_empty() => Some(format!(
                "strict tier has {} missing assertion(s): {}",
                missing_criteria.len(),
                missing_criteria.join(", ")
            )),
            RunStatus::Incomplete => Some(format!(
                "{} criterion/criteria skipped: {}",
                skipped_criteria.len(),
                skipped_criteria.join(", ")
            )),
            _ => None,
        };

        return GateDecision {
            allowed: true,
            resolved_status: resolved,
            blocking_flags,
            warning_flags,
            missing_criteria,
            failed_criteria,
            skipped_criteria,
            reason,
        };
    }

    let target = requested.unwrap_or(RunStatus::Passed);
    if target == RunStatus::Running {
        return GateDecision {
            allowed: false,
            resolved_status: RunStatus::Running,
            blocking_flags,
            warning_flags,
            missing_criteria,
            failed_criteria,
            skipped_criteria,
            reason: Some("finish status cannot be 'running'".into()),
        };
    }

    if target == RunStatus::Passed {
        if !blocking_flags.is_empty() {
            let codes = blocking_flags
                .iter()
                .map(|f| format!("{}: {}", f.code, f.message))
                .collect::<Vec<_>>()
                .join("; ");
            return GateDecision {
                allowed: false,
                resolved_status: RunStatus::NeedsReview,
                blocking_flags,
                warning_flags,
                missing_criteria,
                failed_criteria,
                skipped_criteria,
                reason: Some(format!(
                    "unallowed blocker red flag(s) prevent marking 'passed' (use --status needs_review/failed, or declare allowed_red_flags upfront). details: {codes}"
                )),
            };
        }
        if !failed_criteria.is_empty() {
            return GateDecision {
                allowed: false,
                resolved_status: RunStatus::Failed,
                blocking_flags,
                warning_flags,
                missing_criteria,
                failed_criteria: failed_criteria.clone(),
                skipped_criteria,
                reason: Some(format!(
                    "failed assertion(s) prevent marking 'passed': {}",
                    failed_criteria.join(", ")
                )),
            };
        }
        if bundle.run.tier == Tier::Strict && !missing_criteria.is_empty() {
            return GateDecision {
                allowed: false,
                resolved_status: RunStatus::Incomplete,
                blocking_flags,
                warning_flags,
                missing_criteria: missing_criteria.clone(),
                failed_criteria,
                skipped_criteria,
                reason: Some(format!(
                    "strict tier has unverified criteria ({}); record assertions or finish with --status incomplete",
                    missing_criteria.join(", ")
                )),
            };
        }
        if !skipped_criteria.is_empty() {
            return GateDecision {
                allowed: false,
                resolved_status: RunStatus::Incomplete,
                blocking_flags,
                warning_flags,
                missing_criteria,
                failed_criteria,
                skipped_criteria: skipped_criteria.clone(),
                reason: Some(format!(
                    "skipped criteria ({}) cannot be marked 'passed'; use --status incomplete",
                    skipped_criteria.join(", ")
                )),
            };
        }
    }

    GateDecision {
        allowed: true,
        resolved_status: target,
        blocking_flags,
        warning_flags,
        missing_criteria,
        failed_criteria,
        skipped_criteria,
        reason: None,
    }
}
