use crate::model::{
    AssertionStatus, RedFlagRecord, RedFlagSeverity, RunBundle, RunStatus, Tier, latest_assertions,
};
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
    #[serde(default)]
    pub insufficient_evaluator: Vec<String>,
    #[serde(default)]
    pub no_evidence: bool,
    pub reason: Option<String>,
}

struct GateFacts {
    blocking_flags: Vec<RedFlagRecord>,
    warning_flags: Vec<RedFlagRecord>,
    missing_criteria: Vec<String>,
    failed_criteria: Vec<String>,
    skipped_criteria: Vec<String>,
    insufficient_evaluator: Vec<String>,
    no_evidence: bool,
}

impl GateFacts {
    fn collect(bundle: &RunBundle) -> Self {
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
            } else {
                warning_flags.push(flag.clone());
            }
        }

        let latest = latest_assertions(&bundle.assertions);
        let passed_total = latest
            .iter()
            .filter(|a| a.status == AssertionStatus::Passed)
            .count();

        let mut failed_criteria: Vec<String> = latest
            .iter()
            .filter(|a| a.status == AssertionStatus::Failed)
            .map(|a| a.criterion_id.clone())
            .collect();
        failed_criteria.dedup();

        let mut missing_criteria = Vec::new();
        let mut skipped_criteria = Vec::new();
        let mut insufficient_evaluator = Vec::new();
        for c in &bundle.spec.criteria {
            match latest.iter().find(|a| a.criterion_id == c.id) {
                None => missing_criteria.push(c.id.clone()),
                Some(a) => match a.status {
                    AssertionStatus::Failed => {}
                    AssertionStatus::Skipped => skipped_criteria.push(c.id.clone()),
                    AssertionStatus::Passed => {
                        if !c.accepts_evaluator(a.evaluator) {
                            insufficient_evaluator.push(c.id.clone());
                        }
                    }
                },
            }
        }

        let implicit_main_only = bundle.run.tier == Tier::Quick
            && bundle.spec.criteria.len() == 1
            && bundle.spec.criteria[0].id == "main"
            && bundle.spec.criteria[0].required_evaluator.is_none();
        if implicit_main_only && missing_criteria == ["main"] && passed_total > 0 {
            missing_criteria.clear();
        }

        GateFacts {
            blocking_flags,
            warning_flags,
            missing_criteria,
            failed_criteria,
            skipped_criteria,
            insufficient_evaluator,
            no_evidence: passed_total == 0,
        }
    }

    fn incomplete_reason(&self) -> Option<String> {
        let mut parts = Vec::new();
        if self.no_evidence {
            parts.push("no passed assertion recorded (zero evidence cannot pass)".to_string());
        }
        if !self.missing_criteria.is_empty() {
            parts.push(format!(
                "{} criterion/criteria without assertion: {}",
                self.missing_criteria.len(),
                self.missing_criteria.join(", ")
            ));
        }
        if !self.skipped_criteria.is_empty() {
            parts.push(format!(
                "{} criterion/criteria skipped: {}",
                self.skipped_criteria.len(),
                self.skipped_criteria.join(", ")
            ));
        }
        if !self.insufficient_evaluator.is_empty() {
            parts.push(format!(
                "criteria require a stronger evaluator than recorded: {}",
                self.insufficient_evaluator.join(", ")
            ));
        }
        if parts.is_empty() {
            None
        } else {
            Some(parts.join("; "))
        }
    }

    fn blocker_reason(&self) -> Option<String> {
        if self.blocking_flags.is_empty() {
            return None;
        }
        Some(format!(
            "{} unallowed blocker flag(s): {}",
            self.blocking_flags.len(),
            self.blocking_flags
                .iter()
                .map(|f| format!("{}: {}", f.code, f.message))
                .collect::<Vec<_>>()
                .join("; ")
        ))
    }

    fn failed_reason(&self) -> Option<String> {
        if self.failed_criteria.is_empty() {
            return None;
        }
        Some(format!(
            "{} assertion(s) failed: {}",
            self.failed_criteria.len(),
            self.failed_criteria.join(", ")
        ))
    }

    fn auto_status(&self) -> RunStatus {
        if !self.failed_criteria.is_empty() {
            RunStatus::Failed
        } else if !self.blocking_flags.is_empty() {
            RunStatus::NeedsReview
        } else if self.incomplete_reason().is_some() {
            RunStatus::Incomplete
        } else {
            RunStatus::Passed
        }
    }

    fn combined_reason(&self) -> Option<String> {
        let parts: Vec<String> = [
            self.failed_reason(),
            self.blocker_reason(),
            self.incomplete_reason(),
        ]
        .into_iter()
        .flatten()
        .collect();
        if parts.is_empty() {
            None
        } else {
            Some(parts.join(" | "))
        }
    }

    fn into_decision(
        self,
        allowed: bool,
        resolved: RunStatus,
        reason: Option<String>,
    ) -> GateDecision {
        GateDecision {
            allowed,
            resolved_status: resolved,
            blocking_flags: self.blocking_flags,
            warning_flags: self.warning_flags,
            missing_criteria: self.missing_criteria,
            failed_criteria: self.failed_criteria,
            skipped_criteria: self.skipped_criteria,
            insufficient_evaluator: self.insufficient_evaluator,
            no_evidence: self.no_evidence,
            reason,
        }
    }
}

pub fn evaluate_finish_gate(
    bundle: &RunBundle,
    requested: Option<RunStatus>,
    auto: bool,
) -> GateDecision {
    let facts = GateFacts::collect(bundle);

    if auto {
        let resolved = facts.auto_status();
        let reason = if resolved == RunStatus::Passed {
            None
        } else {
            facts.combined_reason()
        };
        return facts.into_decision(true, resolved, reason);
    }

    let target = requested.unwrap_or(RunStatus::Passed);
    if target == RunStatus::Running {
        return facts.into_decision(
            false,
            RunStatus::Running,
            Some("finish status cannot be 'running'".into()),
        );
    }

    if target == RunStatus::Passed {
        let resolved = facts.auto_status();
        if resolved != RunStatus::Passed {
            let reason = format!(
                "cannot mark 'passed' (gate resolves to '{}'): {}. Record the missing evidence, finish with --auto, or declare allowed_red_flags upfront.",
                resolved,
                facts.combined_reason().unwrap_or_default()
            );
            return facts.into_decision(false, resolved, Some(reason));
        }
    }

    facts.into_decision(true, target, None)
}
