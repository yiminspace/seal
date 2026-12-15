use crate::model::RunBundle;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

pub const SEAL_DIGEST_VERSION: u32 = 1;

pub fn canonical_json(value: &Value) -> String {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let body: Vec<String> = keys
                .into_iter()
                .map(|k| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(k).unwrap_or_default(),
                        canonical_json(&map[k])
                    )
                })
                .collect();
            format!("{{{}}}", body.join(","))
        }
        Value::Array(items) => {
            let body: Vec<String> = items.iter().map(canonical_json).collect();
            format!("[{}]", body.join(","))
        }
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

pub fn seal_payload(bundle: &RunBundle) -> Value {
    let run = &bundle.run;
    json!({
        "v": SEAL_DIGEST_VERSION,
        "run": {
            "id": run.id,
            "title": run.title,
            "tier": run.tier.as_str(),
            "service": run.service,
            "category_id": run.category_id,
            "mode": run.mode,
            "status": run.status.as_str(),
            "hot_group_id": run.hot_group_id,
            "previous_run_id": run.previous_run_id,
            "repo_path": run.repo_path,
            "git_branch": run.git_branch,
            "git_head": run.git_head,
            "git_dirty": run.git_dirty,
            "diff_blob_sha": run.diff_blob_sha,
            "untracked_blob_sha": run.untracked_blob_sha,
            "baseline_tracked_sha": run.baseline_tracked_sha,
            "baseline_untracked_sha": run.baseline_untracked_sha,
            "spec_sha256": run.spec_sha256,
            "env_summary": run.env_summary,
            "labels": run.labels,
            "metadata": run.metadata,
            "summary": run.summary,
            "created_at": run.created_at,
            "finished_at": run.finished_at,
        },
        "spec": serde_json::to_value(&bundle.spec).unwrap_or(Value::Null),
        "steps": bundle.steps.iter().map(|s| json!({
            "id": s.id,
            "seq": s.seq,
            "name": s.name,
            "kind": s.kind.as_str(),
            "argv": s.argv,
            "cwd": s.cwd,
            "exit_code": s.exit_code,
            "status": s.status.as_str(),
            "stdout_blob_sha": s.stdout_blob_sha,
            "stderr_blob_sha": s.stderr_blob_sha,
            "stdout_bytes": s.stdout_bytes,
            "stderr_bytes": s.stderr_bytes,
            "correlation": s.correlation,
            "started_at": s.started_at,
            "duration_ms": s.duration_ms,
        })).collect::<Vec<_>>(),
        "red_flags": bundle.red_flags.iter().map(|f| json!({
            "id": f.id,
            "step_id": f.step_id,
            "code": f.code,
            "severity": f.severity.as_str(),
            "message": f.message,
            "evidence": f.evidence,
            "source": f.source,
            "allowed_by_spec": f.allowed_by_spec,
            "created_at": f.created_at,
        })).collect::<Vec<_>>(),
        "assertions": bundle.assertions.iter().map(|a| json!({
            "id": a.id,
            "criterion_id": a.criterion_id,
            "name": a.name,
            "expected": a.expected,
            "actual": a.actual,
            "status": a.status.as_str(),
            "evaluator": a.evaluator.as_str(),
            "source": a.source,
            "details": a.details,
            "step_id": a.step_id,
            "created_at": a.created_at,
        })).collect::<Vec<_>>(),
        "events": bundle.events.iter().map(|e| json!({
            "id": e.id,
            "step_id": e.step_id,
            "event_type": e.event_type,
            "source": e.source,
            "payload": e.payload,
            "correlation": e.correlation,
            "created_at": e.created_at,
        })).collect::<Vec<_>>(),
        "artifacts": bundle.artifacts.iter().map(|a| json!({
            "id": a.id,
            "step_id": a.step_id,
            "name": a.name,
            "kind": a.kind,
            "blob_sha256": a.blob_sha256,
            "correlation": a.correlation,
            "created_at": a.created_at,
        })).collect::<Vec<_>>(),
        "links": bundle.links.iter().map(|l| json!({
            "id": l.id,
            "kind": l.kind,
            "label": l.label,
            "url": l.url,
            "created_at": l.created_at,
        })).collect::<Vec<_>>(),
        "baseline_files": bundle.baseline_files.iter().map(|b| json!({
            "path": b.path,
            "size": b.size,
            "sha256": b.sha256,
            "symlink_target": b.symlink_target,
            "captured": b.captured,
        })).collect::<Vec<_>>(),
    })
}

pub fn compute_seal_digest(bundle: &RunBundle) -> String {
    let canonical = canonical_json(&seal_payload(bundle));
    format!(
        "sha256:{}",
        hex::encode(Sha256::digest(canonical.as_bytes()))
    )
}

pub fn short_digest(digest: &str) -> String {
    let body = digest.strip_prefix("sha256:").unwrap_or(digest);
    format!("sha256:{}", &body[..body.len().min(16)])
}
