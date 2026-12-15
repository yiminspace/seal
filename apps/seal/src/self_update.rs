use clap::Args;
use serde_json::json;
use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const POST_MERGE_HOOK_MARKER: &str = "# seal-self-update-hook";

#[derive(Debug, Clone, Args)]
pub struct SelfUpdateArgs {
    #[arg(
        long,
        help = "Source repository directory (defaults to SEAL_SOURCE_DIR or build dir)"
    )]
    pub source: Option<PathBuf>,
    #[arg(
        long,
        help = "Target binary path (defaults to SEAL_INSTALL_BIN or ~/.local/bin/seal)"
    )]
    pub target: Option<PathBuf>,
    #[arg(long, help = "Rebuild and reinstall even if HEAD matches")]
    pub force: bool,
    #[arg(
        long,
        help = "Skip cargo build and atomically install existing target/release/seal"
    )]
    pub skip_build: bool,
    #[arg(
        long,
        help = "Install a managed git post-merge hook to auto-update on main merges"
    )]
    pub install_hook: bool,
    #[arg(long, help = "Roll back to previous installed binary (.seal.prev)")]
    pub rollback: bool,
}

fn expand_tilde(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/")
        && let Ok(home) = std::env::var("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(raw)
}

pub fn default_target_bin() -> PathBuf {
    if let Some(raw) = std::env::var_os("SEAL_INSTALL_BIN").filter(|v| !v.is_empty()) {
        return expand_tilde(&raw.to_string_lossy());
    }
    let home = std::env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."));
    home.join(".local/bin/seal")
}

pub fn resolve_source_dir(explicit: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        return Ok(expand_tilde(&p.to_string_lossy()));
    }
    if let Some(raw) = std::env::var_os("SEAL_SOURCE_DIR").filter(|v| !v.is_empty()) {
        return Ok(expand_tilde(&raw.to_string_lossy()));
    }
    let compiled = env!("SEAL_BUILD_SOURCE_DIR");
    if !compiled.is_empty() {
        return Ok(PathBuf::from(compiled));
    }
    Err("cannot determine source repo directory; pass --source <dir>".into())
}

pub fn run_self_update(args: &SelfUpdateArgs) -> Result<(), String> {
    let target = args
        .target
        .as_deref()
        .map(|p| expand_tilde(&p.to_string_lossy()))
        .unwrap_or_else(default_target_bin);

    if args.rollback {
        let prev = prev_path(&target);
        if !prev.is_file() {
            return Err(format!("no rollback binary found at {}", prev.display()));
        }
        atomic_replace(&prev, &target)?;
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "action": "rollback",
                "target": target.display().to_string()
            }))
            .map_err(|e| e.to_string())?
        );
        return Ok(());
    }

    let source = resolve_source_dir(args.source.as_deref())?;
    if args.install_hook {
        let hook_path = install_post_merge_hook(&source)?;
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "action": "install_hook",
                "hook": hook_path.display().to_string()
            }))
            .map_err(|e| e.to_string())?
        );
        return Ok(());
    }

    if !args.force && target.is_file() {
        let head_sha = Command::new("git")
            .args(["rev-parse", "--short", "HEAD"])
            .current_dir(&source)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty());
        let installed_ver = Command::new(&target)
            .arg("version")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
        if let (Some(sha), Some(ver)) = (head_sha, installed_ver)
            && ver.contains(&sha)
        {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "action": "up_to_date",
                    "target": target.display().to_string(),
                    "git_sha": sha
                }))
                .map_err(|e| e.to_string())?
            );
            return Ok(());
        }
    }

    if !args.skip_build {
        let cargo_status = Command::new("cargo")
            .args(["build", "--release", "-p", "seal"])
            .current_dir(&source)
            .stdin(Stdio::null())
            .status()
            .map_err(|e| format!("failed to run cargo: {e}"))?;
        if !cargo_status.success() {
            return Err("cargo release build failed during self-update".into());
        }
    }

    let built = source.join("target/release/seal");
    if !built.is_file() {
        return Err(format!("release binary not found at {}", built.display()));
    }
    atomic_replace(&built, &target)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "action": "installed",
            "source": built.display().to_string(),
            "target": target.display().to_string(),
            "git_sha": env!("SEAL_GIT_SHA")
        }))
        .map_err(|e| e.to_string())?
    );
    Ok(())
}

fn prev_path(target: &Path) -> PathBuf {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("seal");
    parent.join(format!(".{name}.prev"))
}

#[cfg(unix)]
fn set_executable_mode(path: &Path) -> Result<(), String> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())
}

#[cfg(not(unix))]
fn set_executable_mode(_path: &Path) -> Result<(), String> {
    Ok(())
}

fn shell_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\"'\"'"))
}

fn atomic_replace(src: &Path, dst: &Path) -> Result<(), String> {
    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let tmp = parent.join(format!(".seal.tmp.{}", std::process::id()));
    fs::copy(src, &tmp).map_err(|e| e.to_string())?;
    set_executable_mode(&tmp)?;
    if dst.is_file() {
        let _ = fs::copy(dst, prev_path(dst));
    }
    fs::rename(&tmp, dst).map_err(|e| e.to_string())?;
    Ok(())
}

fn install_post_merge_hook(source: &Path) -> Result<PathBuf, String> {
    let hook_dir = source.join(".git/hooks");
    fs::create_dir_all(&hook_dir).map_err(|e| e.to_string())?;
    let hook_path = hook_dir.join("post-merge");
    let quoted_source = shell_single_quote(&source.to_string_lossy());
    let snippet = format!(
        "\n{POST_MERGE_HOOK_MARKER}\nif [ \"$(git rev-parse --abbrev-ref HEAD)\" = \"main\" ] && command -v seal >/dev/null 2>&1; then\n  (seal self-update --source {quoted_source} --force >/dev/null 2>&1 &)\nfi\n",
    );
    let existing = fs::read_to_string(&hook_path).unwrap_or_default();
    if !existing.contains(POST_MERGE_HOOK_MARKER) {
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&hook_path)
            .map_err(|e| e.to_string())?;
        if existing.is_empty() {
            writeln!(f, "#!/usr/bin/env bash").map_err(|e| e.to_string())?;
        }
        write!(f, "{snippet}").map_err(|e| e.to_string())?;
        set_executable_mode(&hook_path)?;
    }
    Ok(hook_path)
}
