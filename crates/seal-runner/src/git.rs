use seal_core::model::BaselineFileRecord;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const MAX_CAPTURED_FILE_BYTES: u64 = 256 * 1024;
pub const MAX_CAPTURED_TOTAL_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct BaselineFile {
    pub record: BaselineFileRecord,
    pub content: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct GitBaseline {
    pub repo_path: PathBuf,
    pub branch: Option<String>,
    pub head: Option<String>,
    pub dirty: bool,
    pub diff_bytes: Option<Vec<u8>>,
    pub untracked_bytes: Option<Vec<u8>>,
    pub untracked_files: Vec<BaselineFile>,
    pub tracked_sha: Option<String>,
    pub untracked_sha: Option<String>,
}

fn run_git(repo: &Path, args: &[&str]) -> Option<std::process::Output> {
    Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .ok()
}

fn sha_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn hash_path(path: &Path) -> Option<String> {
    let mut file = fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut file, &mut hasher).ok()?;
    Some(hex::encode(hasher.finalize()))
}

pub fn tracked_fingerprint(head: Option<&str>, diff: Option<&[u8]>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(head.unwrap_or("").as_bytes());
    hasher.update([0u8]);
    hasher.update(diff.unwrap_or(&[]));
    hex::encode(hasher.finalize())
}

pub fn untracked_fingerprint(files: &[BaselineFileRecord]) -> String {
    let mut lines: Vec<String> = files
        .iter()
        .map(|f| {
            format!(
                "{}\0{}\0{}\0{}",
                f.path,
                f.size,
                f.sha256.as_deref().unwrap_or(""),
                f.symlink_target.as_deref().unwrap_or("")
            )
        })
        .collect();
    lines.sort();
    sha_hex(lines.join("\n").as_bytes())
}

fn collect_untracked(toplevel: &Path) -> Vec<BaselineFile> {
    let Some(out) = run_git(
        toplevel,
        &["ls-files", "--others", "--exclude-standard", "-z"],
    )
    .filter(|o| o.status.success()) else {
        return Vec::new();
    };
    let mut budget = MAX_CAPTURED_TOTAL_BYTES;
    let mut files = Vec::new();
    for raw in out.stdout.split(|b| *b == 0) {
        if raw.is_empty() {
            continue;
        }
        let rel = String::from_utf8_lossy(raw).to_string();
        let full = toplevel.join(&rel);
        let Ok(meta) = fs::symlink_metadata(&full) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            let target = fs::read_link(&full)
                .map(|t| t.display().to_string())
                .unwrap_or_default();
            files.push(BaselineFile {
                record: BaselineFileRecord {
                    path: rel,
                    size: 0,
                    sha256: None,
                    symlink_target: Some(target),
                    captured: false,
                },
                content: None,
            });
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        let size = meta.len();
        let want_content = size <= MAX_CAPTURED_FILE_BYTES && size <= budget;
        let (sha, content) = if want_content {
            let bytes = fs::read(&full).ok();
            (bytes.as_deref().map(sha_hex), bytes)
        } else {
            (hash_path(&full), None)
        };
        if let Some(c) = &content {
            budget = budget.saturating_sub(c.len() as u64);
        }
        files.push(BaselineFile {
            record: BaselineFileRecord {
                path: rel,
                size,
                sha256: sha,
                symlink_target: None,
                captured: content.is_some(),
            },
            content,
        });
    }
    files.sort_by(|a, b| a.record.path.cmp(&b.record.path));
    files
}

pub fn capture_git_baseline(repo_path: &Path) -> Result<GitBaseline, String> {
    let resolved = repo_path.canonicalize().map_err(|e| {
        format!(
            "--repo path does not exist or is inaccessible '{}': {e}",
            repo_path.display()
        )
    })?;
    if !resolved.is_dir() {
        return Err(format!(
            "--repo must be a directory: '{}'",
            resolved.display()
        ));
    }

    let toplevel = run_git(&resolved, &["rev-parse", "--show-toplevel"])
        .filter(|o| o.status.success())
        .map(|o| PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()));

    let Some(toplevel) = toplevel else {
        return Ok(GitBaseline {
            repo_path: resolved,
            branch: None,
            head: None,
            dirty: false,
            diff_bytes: None,
            untracked_bytes: None,
            untracked_files: Vec::new(),
            tracked_sha: None,
            untracked_sha: None,
        });
    };

    let branch = run_git(&toplevel, &["rev-parse", "--abbrev-ref", "HEAD"])
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty());

    let head = run_git(&toplevel, &["rev-parse", "HEAD"])
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty());

    let status_porcelain = run_git(&toplevel, &["status", "--porcelain=v1"])
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();

    let dirty = !status_porcelain.trim().is_empty();

    let diff_bytes = if !dirty {
        None
    } else if head.is_some() {
        run_git(&toplevel, &["diff", "--binary", "HEAD"])
            .filter(|o| o.status.success() && !o.stdout.is_empty())
            .map(|o| o.stdout)
    } else {
        let mut combined = Vec::new();
        if let Some(cached) =
            run_git(&toplevel, &["diff", "--binary", "--cached"]).filter(|o| o.status.success())
        {
            combined.extend_from_slice(&cached.stdout);
        }
        if let Some(worktree) =
            run_git(&toplevel, &["diff", "--binary"]).filter(|o| o.status.success())
            && !worktree.stdout.is_empty()
        {
            if !combined.is_empty() && !combined.ends_with(b"\n") {
                combined.push(b'\n');
            }
            combined.extend_from_slice(&worktree.stdout);
        }
        if combined.is_empty() {
            None
        } else {
            Some(combined)
        }
    };

    let untracked_files = if dirty {
        collect_untracked(&toplevel)
    } else {
        Vec::new()
    };
    let records: Vec<BaselineFileRecord> =
        untracked_files.iter().map(|f| f.record.clone()).collect();

    let untracked_bytes = if records.is_empty() {
        None
    } else {
        serde_json::to_vec_pretty(&json!({
            "status_porcelain": status_porcelain,
            "untracked_files": records,
        }))
        .ok()
    };

    let tracked_sha = Some(tracked_fingerprint(head.as_deref(), diff_bytes.as_deref()));
    let untracked_sha = Some(untracked_fingerprint(&records));

    Ok(GitBaseline {
        repo_path: resolved,
        branch,
        head,
        dirty,
        diff_bytes,
        untracked_bytes,
        untracked_files,
        tracked_sha,
        untracked_sha,
    })
}
