use crate::model::{Criterion, TestSpec};
use regex::Regex;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::OnceLock;
use thiserror::Error;

pub const SPEC_SCHEMA_VERSION: u32 = 1;

const RESERVED_SPEC_IDS: &[&str] = &[
    "spec",
    "test-spec",
    "test_spec",
    "default",
    "tmp",
    "temp",
    "untitled",
    "example",
];

fn id_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$").expect("valid regex"))
}

fn placeholder_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?s)^<.*>$|^\s*(?:TODO|FIXME|TBD|待填写|占位符)\b").expect("valid regex")
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecIssue {
    pub path: String,
    pub message: String,
}

impl std::fmt::Display for SpecIssue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.path, self.message)
    }
}

#[derive(Debug, Error)]
#[error("test spec validation failed ({} issues):\n{}", .issues.len(), .issues.iter().map(|i| format!("  - {i}")).collect::<Vec<_>>().join("\n"))]
pub struct SpecValidationError {
    pub issues: Vec<SpecIssue>,
}

pub fn spec_sha256(spec: &TestSpec) -> Result<String, serde_json::Error> {
    let bytes = serde_json::to_vec(spec)?;
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    Ok(hex::encode(hasher.finalize()))
}

pub fn slugify_id(input: &str, fallback_prefix: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 40 {
            break;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.len() >= 3 && !is_reserved_spec_id(&trimmed) {
        trimmed
    } else {
        let hash = hex::encode(Sha256::digest(input.as_bytes()));
        format!("{fallback_prefix}-{}", &hash[..8])
    }
}

pub fn is_reserved_spec_id(id: &str) -> bool {
    RESERVED_SPEC_IDS.contains(&id.trim().to_ascii_lowercase().as_str())
}

pub fn placeholder_paths(value: &Value, path: &str) -> Vec<String> {
    match value {
        Value::String(s) => {
            if placeholder_regex().is_match(s.trim()) {
                vec![path.to_string()]
            } else {
                vec![]
            }
        }
        Value::Object(map) => {
            let mut found = Vec::new();
            for (k, v) in map {
                let child = if path == "$" {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                if placeholder_regex().is_match(k.trim()) {
                    found.push(child);
                } else {
                    found.extend(placeholder_paths(v, &child));
                }
            }
            found
        }
        Value::Array(arr) => arr
            .iter()
            .enumerate()
            .flat_map(|(i, item)| placeholder_paths(item, &format!("{path}[{i}]")))
            .collect(),
        _ => vec![],
    }
}

pub fn validate_spec_value(
    value: &Value,
    allow_placeholders: bool,
) -> Result<TestSpec, SpecValidationError> {
    let mut issues = Vec::new();

    let Some(obj) = value.as_object() else {
        return Err(SpecValidationError {
            issues: vec![SpecIssue {
                path: "$".into(),
                message: "test spec must be a JSON object".into(),
            }],
        });
    };

    match obj.get("schema_version").and_then(Value::as_u64) {
        Some(v) if v as u32 == SPEC_SCHEMA_VERSION => {}
        other => issues.push(SpecIssue {
            path: "schema_version".into(),
            message: format!("must be {SPEC_SCHEMA_VERSION}, got {other:?}"),
        }),
    }

    for field in ["id", "name", "service", "description"] {
        match obj.get(field).and_then(Value::as_str) {
            Some(s) if !s.trim().is_empty() => {}
            _ => issues.push(SpecIssue {
                path: field.into(),
                message: "must be a non-empty string".into(),
            }),
        }
    }

    if let Some(id) = obj.get("id").and_then(Value::as_str)
        && !id.trim().is_empty()
    {
        if !id_regex().is_match(id) {
            issues.push(SpecIssue {
                path: "id".into(),
                message: format!("'{id}' may only contain ASCII letters, digits, and . _ - starting with an alphanumeric character"),
            });
        } else if is_reserved_spec_id(id) {
            issues.push(SpecIssue {
                path: "id".into(),
                message: format!(
                    "'{id}' is a reserved placeholder ID; provide a specific category ID (e.g. checkout-retry)"
                ),
            });
        }
    }

    match obj.get("criteria").and_then(Value::as_array) {
        Some(criteria) if !criteria.is_empty() => {
            let mut seen: HashMap<String, usize> = HashMap::new();
            for (idx, item) in criteria.iter().enumerate() {
                let prefix = format!("criteria[{idx}]");
                let Some(cobj) = item.as_object() else {
                    issues.push(SpecIssue {
                        path: prefix,
                        message: "must be a JSON object".into(),
                    });
                    continue;
                };
                for req in ["id", "name", "trigger", "expected"] {
                    if !cobj.contains_key(req) {
                        issues.push(SpecIssue {
                            path: format!("{prefix}.{req}"),
                            message: "missing required field".into(),
                        });
                    }
                }
                if let Some(cid) = cobj.get("id").and_then(Value::as_str) {
                    if !id_regex().is_match(cid) {
                        issues.push(SpecIssue {
                            path: format!("{prefix}.id"),
                            message: format!(
                                "'{cid}' may only contain ASCII letters, digits, and . _ -"
                            ),
                        });
                    } else if let Some(prev) = seen.insert(cid.to_string(), idx) {
                        issues.push(SpecIssue {
                            path: format!("{prefix}.id"),
                            message: format!("'{cid}' duplicates criteria[{prev}].id"),
                        });
                    }
                } else if cobj.contains_key("id") {
                    issues.push(SpecIssue {
                        path: format!("{prefix}.id"),
                        message: "must be a string".into(),
                    });
                }
                if let Some(name) = cobj.get("name").and_then(Value::as_str) {
                    if name.trim().is_empty() {
                        issues.push(SpecIssue {
                            path: format!("{prefix}.name"),
                            message: "must be a non-empty string".into(),
                        });
                    }
                } else if cobj.contains_key("name") {
                    issues.push(SpecIssue {
                        path: format!("{prefix}.name"),
                        message: "must be a non-empty string".into(),
                    });
                }
            }
        }
        _ => issues.push(SpecIssue {
            path: "criteria".into(),
            message: "must be a non-empty array".into(),
        }),
    }

    if !allow_placeholders {
        for p in placeholder_paths(value, "$") {
            issues.push(SpecIssue {
                path: p,
                message: "contains unreplaced template placeholder (<...> / TODO)".into(),
            });
        }
    }

    if !issues.is_empty() {
        return Err(SpecValidationError { issues });
    }

    serde_json::from_value::<TestSpec>(value.clone()).map_err(|e| SpecValidationError {
        issues: vec![SpecIssue {
            path: "$".into(),
            message: format!("deserialization failed: {e}"),
        }],
    })
}

pub fn spec_template(
    spec_id: &str,
    name: Option<&str>,
    service: Option<&str>,
    criteria_count: usize,
) -> Result<TestSpec, String> {
    if criteria_count == 0 {
        return Err("--criteria must be at least 1".to_string());
    }
    if is_reserved_spec_id(spec_id) {
        return Err(format!(
            "spec id '{spec_id}' is too generic; pass --id or use a descriptive filename (e.g. checkout-retry.spec.json)"
        ));
    }
    if !id_regex().is_match(spec_id) {
        return Err(format!(
            "spec id '{spec_id}' is invalid; use ASCII letters, digits, and . _ -"
        ));
    }

    let criteria = (1..=criteria_count)
        .map(|n| Criterion {
            id: format!("c{n}"),
            name: format!("<observable criterion {n}>"),
            trigger: json!({
                "action": "<trigger action, e.g. POST /api/orders>",
                "input": "<request payload or command>"
            }),
            expected: json!({
                "observable": "<expected observable outcome>"
            }),
            forbidden_side_effects: vec!["<forbidden side effect>".into()],
            probes: vec!["<evidence source, e.g. HTTP response / logs / database>".into()],
            required_evaluator: None,
        })
        .collect();

    Ok(TestSpec {
        schema_version: SPEC_SCHEMA_VERSION,
        id: spec_id.to_string(),
        name: name
            .map(str::to_string)
            .unwrap_or_else(|| "<one-line summary of what this run verifies>".to_string()),
        service: service
            .map(str::to_string)
            .unwrap_or_else(|| "<target service name>".to_string()),
        description: "<context: change under test and behavior to prove end-to-end>".to_string(),
        setup: vec!["<prerequisites before triggering>".into()],
        cleanup: vec!["<cleanup steps or retained-env note>".into()],
        allowed_red_flags: vec![],
        criteria,
    })
}

pub fn build_quick_spec(
    title: &str,
    service: &str,
    category_id: Option<&str>,
    expects: &[String],
    forbids: &[String],
    allowed_red_flags: &[String],
) -> Result<TestSpec, String> {
    if title.trim().is_empty() {
        return Err("run title must not be empty".to_string());
    }
    if service.trim().is_empty() {
        return Err("--service must not be empty".to_string());
    }
    let id = match category_id {
        Some(raw) if !raw.trim().is_empty() => {
            if is_reserved_spec_id(raw) {
                return Err(format!("--category '{raw}' is a reserved placeholder name"));
            }
            if !id_regex().is_match(raw) {
                return Err(format!(
                    "--category '{raw}' may only contain ASCII letters, digits, and . _ -"
                ));
            }
            raw.to_string()
        }
        _ => slugify_id(title, service),
    };

    let criteria = if expects.is_empty() {
        vec![Criterion {
            id: "main".into(),
            name: title.to_string(),
            trigger: json!({"mode": "quick", "title": title}),
            expected: json!({"behavior": title}),
            forbidden_side_effects: forbids.to_vec(),
            probes: vec!["real-chain".into()],
            required_evaluator: None,
        }]
    } else if expects.len() == 1 {
        vec![Criterion {
            id: "main".into(),
            name: expects[0].clone(),
            trigger: json!({"mode": "quick", "title": title}),
            expected: json!({"behavior": expects[0]}),
            forbidden_side_effects: forbids.to_vec(),
            probes: vec!["real-chain".into()],
            required_evaluator: None,
        }]
    } else {
        expects
            .iter()
            .enumerate()
            .map(|(i, exp)| Criterion {
                id: format!("c{}", i + 1),
                name: exp.clone(),
                trigger: json!({"mode": "quick", "title": title}),
                expected: json!({"behavior": exp}),
                forbidden_side_effects: forbids.to_vec(),
                probes: vec!["real-chain".into()],
                required_evaluator: None,
            })
            .collect()
    };

    Ok(TestSpec {
        schema_version: SPEC_SCHEMA_VERSION,
        id,
        name: title.to_string(),
        service: service.to_string(),
        description: format!("Quick verification run: {title}"),
        setup: vec![],
        cleanup: vec![],
        allowed_red_flags: allowed_red_flags.to_vec(),
        criteria,
    })
}
