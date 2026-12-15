use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone)]
pub struct GitBaseline {
    pub repo_path: PathBuf,
    pub branch: Option<String>,
    pub head: Option<String>,
    pub dirty: bool,
    pub diff_bytes: Option<Vec<u8>>,
    pub untracked_bytes: Option<Vec<u8>>,
}

fn run_git(repo: &Path, args: &[&str]) -> Option<std::process::Output> {
    Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .ok()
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

    let toplevel = run_git(&resolved, &["rev-parse", "--show-toplevel"]);
    let is_git = toplevel
        .as_ref()
        .map(|o| o.status.success())
        .unwrap_or(false);

    if !is_git {
        return Ok(GitBaseline {
            repo_path: resolved,
            branch: None,
            head: None,
            dirty: false,
            diff_bytes: None,
            untracked_bytes: None,
        });
    }

    let branch = run_git(&resolved, &["rev-parse", "--abbrev-ref", "HEAD"])
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty());

    let head = run_git(&resolved, &["rev-parse", "HEAD"])
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty());

    let status_porcelain = run_git(&resolved, &["status", "--porcelain=v1"])
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();

    let dirty = !status_porcelain.trim().is_empty();

    let diff_bytes = if dirty {
        run_git(&resolved, &["diff", "--binary", "HEAD"])
            .filter(|o| o.status.success() && !o.stdout.is_empty())
            .map(|o| o.stdout)
    } else {
        None
    };

    let untracked_bytes = if dirty {
        run_git(&resolved, &["ls-files", "--others", "--exclude-standard"])
            .filter(|o| o.status.success())
            .and_then(|o| {
                let files: Vec<String> = String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect();
                if files.is_empty() {
                    return None;
                }
                let payload = json!({
                    "status_porcelain": status_porcelain,
                    "untracked_files": files,
                });
                serde_json::to_vec_pretty(&payload).ok()
            })
    } else {
        None
    };

    Ok(GitBaseline {
        repo_path: resolved,
        branch,
        head,
        dirty,
        diff_bytes,
        untracked_bytes,
    })
}
