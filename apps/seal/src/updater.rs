#[cfg(any(unix, test))]
use std::cmp::Ordering;
use std::ffi::{OsStr, OsString};
#[cfg(any(unix, test))]
use std::fmt;
#[cfg(unix)]
use std::fs::{self, File, OpenOptions};
#[cfg(unix)]
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::symlink;
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
#[cfg(unix)]
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
const INSTALLER: &str = include_str!("../../../install.sh");
#[cfg(unix)]
const MANAGED_DIR: &str = ".seal";
#[cfg(unix)]
const LAUNCHER: &str = ".seal/current";
#[cfg(unix)]
const CURRENT: &str = "current";
#[cfg(unix)]
const PENDING: &str = "pending";
const INSTALL_PROTOCOL: &str = "--internal-seal-install-protocol";
const INTERNAL_INSTALL: &str = "--internal-seal-install";
const UPDATE_CHECK: &str = "--internal-seal-update-check";
#[cfg(unix)]
const CHECK_INTERVAL: Duration = Duration::from_secs(60 * 60);
#[cfg(unix)]
const LATEST_RELEASE: &str = "https://api.github.com/repos/yiminspace/seal/releases/latest";

#[cfg(any(unix, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ReleaseVersion {
    major: u64,
    minor: u64,
    patch: u64,
    rc: Option<u64>,
}

#[cfg(any(unix, test))]
impl ReleaseVersion {
    fn parse(raw: &str) -> Result<Self, String> {
        let (core, rc) = match raw.split_once('-') {
            Some((core, pre)) => {
                let rc_num = pre
                    .strip_prefix("rc.")
                    .and_then(parse_strict_u64)
                    .filter(|n| *n >= 1)
                    .ok_or_else(|| format!("Invalid seal release version: {raw}"))?;
                (core, Some(rc_num))
            }
            None => (raw, None),
        };
        let mut parts = core.split('.');
        let (Some(maj), Some(min), Some(pat), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(format!("Invalid seal release version: {raw}"));
        };
        let (Some(major), Some(minor), Some(patch)) = (
            parse_strict_u64(maj),
            parse_strict_u64(min),
            parse_strict_u64(pat),
        ) else {
            return Err(format!("Invalid seal release version: {raw}"));
        };
        Ok(Self {
            major,
            minor,
            patch,
            rc,
        })
    }

    fn is_prerelease(self) -> bool {
        self.rc.is_some()
    }
}

#[cfg(any(unix, test))]
fn parse_strict_u64(s: &str) -> Option<u64> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) {
        return None;
    }
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

#[cfg(any(unix, test))]
impl Ord for ReleaseVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (self.rc, other.rc) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => a.cmp(&b),
            })
    }
}

#[cfg(any(unix, test))]
impl PartialOrd for ReleaseVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(any(unix, test))]
impl fmt::Display for ReleaseVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.rc {
            Some(rc) => write!(f, "{}.{}.{}-rc.{rc}", self.major, self.minor, self.patch),
            None => write!(f, "{}.{}.{}", self.major, self.minor, self.patch),
        }
    }
}

pub fn internal_command(raw_args: &[OsString]) -> Option<Result<(), String>> {
    match raw_args.get(1).and_then(|s| s.to_str()) {
        Some(INSTALL_PROTOCOL) => {
            println!("1");
            Some(Ok(()))
        }
        Some(INTERNAL_INSTALL) => {
            if raw_args.len() != 5 {
                return Some(Err(
                    "internal install expects <dir> <version> <binary>".into()
                ));
            }
            Some(install_release(
                Path::new(&raw_args[2]),
                &raw_args[3],
                Path::new(&raw_args[4]),
            ))
        }
        Some(UPDATE_CHECK) => Some(run_background_check()),
        _ => None,
    }
}

fn should_skip_on_start(raw_args: &[OsString]) -> bool {
    if std::env::var("SEAL_NO_AUTO_UPDATE")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
    {
        return true;
    }
    for arg in raw_args.iter().skip(1) {
        let Some(s) = arg.to_str() else {
            continue;
        };
        if matches!(
            s,
            "--version"
                | "-V"
                | "--help"
                | "-h"
                | "version"
                | "update"
                | "self-update"
                | INSTALL_PROTOCOL
                | INTERNAL_INSTALL
                | UPDATE_CHECK
        ) {
            return true;
        }
    }
    false
}

#[cfg(unix)]
struct ManagedInstall {
    root: PathBuf,
    bin_dir: PathBuf,
}

#[cfg(unix)]
impl ManagedInstall {
    fn detect() -> Option<Self> {
        let exe = std::env::current_exe().ok()?.canonicalize().ok()?;
        let release_dir = exe.parent()?;
        let releases_dir = release_dir.parent()?;
        if releases_dir.file_name() != Some(OsStr::new("releases")) {
            return None;
        }
        let root = releases_dir.parent()?;
        if root.file_name() != Some(OsStr::new(MANAGED_DIR)) {
            return None;
        }
        let bin_dir = root.parent()?;
        Some(Self {
            root: root.to_path_buf(),
            bin_dir: bin_dir.to_path_buf(),
        })
    }

    fn pointer_version(&self, name: &str) -> Option<ReleaseVersion> {
        let link = fs::read_link(self.root.join(name)).ok()?;
        let rel = link.parent()?.file_name()?.to_str()?;
        ReleaseVersion::parse(rel).ok()
    }

    fn newer_pending(&self, current: ReleaseVersion) -> Option<ReleaseVersion> {
        let pending = self.pointer_version(PENDING)?;
        if pending > current {
            Some(pending)
        } else {
            None
        }
    }

    fn save_release(&self, version: ReleaseVersion, src: &Path) -> Result<PathBuf, String> {
        let dir = self.root.join("releases").join(version.to_string());
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let dst = dir.join("seal");
        let tmp = dir.join(format!(".seal.tmp.{}", std::process::id()));
        fs::copy(src, &tmp).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))
                .map_err(|e| e.to_string())?;
        }
        fs::rename(&tmp, &dst).map_err(|e| e.to_string())?;
        Ok(dst)
    }

    fn set_pointer(&self, name: &str, version: ReleaseVersion) -> Result<(), String> {
        let target = format!("releases/{version}/seal");
        let tmp = self
            .root
            .join(format!(".{name}.tmp.{}", std::process::id()));
        let _ = fs::remove_file(&tmp);
        symlink(&target, &tmp).map_err(|e| e.to_string())?;
        fs::rename(&tmp, self.root.join(name)).map_err(|e| e.to_string())?;
        Ok(())
    }

    fn activate_pending(&self) -> Option<ReleaseVersion> {
        let current = ReleaseVersion::parse(env!("CARGO_PKG_VERSION")).ok()?;
        let pending = self.newer_pending(current)?;
        if self.set_pointer(CURRENT, pending).is_ok() {
            let _ = fs::remove_file(self.root.join(PENDING));
            return Some(pending);
        }
        None
    }

    fn should_check_now(&self) -> bool {
        let stamp = self.root.join("last-check");
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if let Ok(raw) = fs::read_to_string(&stamp)
            && let Ok(prev) = raw.trim().parse::<u64>()
            && now.saturating_sub(prev) < CHECK_INTERVAL.as_secs()
        {
            return false;
        }
        let _ = fs::write(&stamp, now.to_string());
        true
    }
}

#[cfg(unix)]
pub fn on_start(raw_args: &[OsString]) {
    if should_skip_on_start(raw_args) {
        return;
    }
    let Some(install) = ManagedInstall::detect() else {
        return;
    };
    let _ = install.activate_pending();
    if !install.should_check_now() {
        return;
    }
    if let Ok(exe) = std::env::current_exe() {
        let _ = Command::new(exe)
            .arg(UPDATE_CHECK)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
}

#[cfg(not(unix))]
pub fn on_start(_raw_args: &[OsString]) {}

#[cfg(unix)]
fn run_background_check() -> Result<(), String> {
    let Some(install) = ManagedInstall::detect() else {
        return Ok(());
    };
    let _ = fetch_and_stage_latest(&install)?;
    Ok(())
}

#[cfg(not(unix))]
fn run_background_check() -> Result<(), String> {
    Ok(())
}

#[cfg(unix)]
pub fn update_now() -> Result<(), String> {
    let install = ManagedInstall::detect().ok_or_else(|| {
        "seal is not running from a managed release install (use `seal self-update` for local source builds, or install via install.sh)".to_string()
    })?;
    let (current, staged) = fetch_and_stage_latest(&install)?;
    match staged {
        Some(next) => {
            install.set_pointer(CURRENT, next)?;
            let _ = fs::remove_file(install.root.join(PENDING));
            println!(
                "Updated seal from {current} to {next} at {}/seal",
                install.bin_dir.display()
            );
        }
        None => {
            println!("seal {current} is already up to date");
        }
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn update_now() -> Result<(), String> {
    Err("managed release updates are only supported on Unix platforms".into())
}

#[cfg(unix)]
fn fetch_and_stage_latest(
    install: &ManagedInstall,
) -> Result<(ReleaseVersion, Option<ReleaseVersion>), String> {
    let current = ReleaseVersion::parse(env!("CARGO_PKG_VERSION"))?;
    let response = Command::new("curl")
        .args([
            "-q",
            "-fsSL",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--connect-timeout",
            "10",
            "--max-time",
            "20",
            LATEST_RELEASE,
        ])
        .output()
        .map_err(|e| format!("failed to run curl: {e}"))?;
    if !response.status.success() {
        return Err("unable to check latest seal release on GitHub".into());
    }
    let release: serde_json::Value =
        serde_json::from_slice(&response.stdout).map_err(|e| e.to_string())?;
    let tag = release["tag_name"]
        .as_str()
        .and_then(|t| t.strip_prefix('v'))
        .ok_or_else(|| "missing tag_name in latest seal release".to_string())?;
    let latest = ReleaseVersion::parse(tag)?;
    let pending = install.newer_pending(current);
    if latest <= current
        || latest.major != current.major
        || latest.is_prerelease()
        || release["prerelease"].as_bool() == Some(true)
        || release["draft"].as_bool() == Some(true)
        || pending.is_some_and(|p| p >= latest)
    {
        return Ok((current, pending));
    }

    let staging = tempfile::tempdir_in(&install.root).map_err(|e| e.to_string())?;
    let mut downloader = Command::new("/bin/sh")
        .args([
            "-s",
            "--",
            "--download-only",
            "--version",
            &latest.to_string(),
            "--dir",
        ])
        .arg(staging.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    let write_res = downloader
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(INSTALLER.as_bytes());
    let output = downloader.wait_with_output().map_err(|e| e.to_string())?;
    write_res.map_err(|e| e.to_string())?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        return Err(format!("seal release verification failed: {}", err.trim()));
    }
    install.save_release(latest, &staging.path().join("seal"))?;
    install.set_pointer(PENDING, latest)?;
    Ok((current, Some(latest)))
}

#[cfg(unix)]
fn install_release(bin_dir: &Path, version_raw: &OsStr, binary: &Path) -> Result<(), String> {
    let version = ReleaseVersion::parse(&version_raw.to_string_lossy())?;
    let launcher = bin_dir.join("seal");
    if let Ok(meta) = fs::symlink_metadata(&launcher) {
        if meta.file_type().is_symlink() {
            let target = fs::read_link(&launcher).map_err(|e| e.to_string())?;
            if target != Path::new(LAUNCHER) {
                return Err("seal launcher symlink is owned by another installer".into());
            }
        } else if !meta.is_file() {
            return Err("seal launcher path is not a regular file".into());
        }
    }

    let root = bin_dir.join(MANAGED_DIR);
    fs::create_dir_all(root.join("releases")).map_err(|e| e.to_string())?;
    let install = ManagedInstall {
        root: root.clone(),
        bin_dir: bin_dir.to_path_buf(),
    };

    if launcher.is_file()
        && !fs::symlink_metadata(&launcher)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
    {
        let backup = root.join(format!("previous-seal-{}", std::process::id()));
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&backup)
            .map_err(|e| e.to_string())?;
        let data = fs::read(&launcher).map_err(|e| e.to_string())?;
        f.write_all(&data).map_err(|e| e.to_string())?;
        drop(f);
        let _ = File::open(&backup);
    }

    install.save_release(version, binary)?;
    install.set_pointer(CURRENT, version)?;

    let tmp_link = bin_dir.join(format!(".seal.link.{}", std::process::id()));
    let _ = fs::remove_file(&tmp_link);
    symlink(LAUNCHER, &tmp_link).map_err(|e| e.to_string())?;
    fs::rename(&tmp_link, &launcher).map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(not(unix))]
fn install_release(_bin_dir: &Path, _version_raw: &OsStr, _binary: &Path) -> Result<(), String> {
    Err("managed release install is only supported on Unix platforms".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_version_parses_and_orders_like_semver() {
        let rc1 = ReleaseVersion::parse("0.1.0-rc.1").unwrap();
        let rc2 = ReleaseVersion::parse("0.1.0-rc.2").unwrap();
        let v010 = ReleaseVersion::parse("0.1.0").unwrap();
        let v011 = ReleaseVersion::parse("0.1.1").unwrap();
        let v100 = ReleaseVersion::parse("1.0.0").unwrap();

        assert!(rc1 < rc2);
        assert!(rc2 < v010);
        assert!(v010 < v011);
        assert!(v011 < v100);
        assert_eq!(rc1.to_string(), "0.1.0-rc.1");
        assert_eq!(v010.to_string(), "0.1.0");

        for bad in ["", "v0.1.0", "01.0.0", "0.1", "0.1.0-rc.0", "0.1.0-beta.1"] {
            assert!(ReleaseVersion::parse(bad).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn install_release_creates_managed_layout_and_rejects_foreign_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        fs::create_dir(&bin_dir).unwrap();
        fs::write(bin_dir.join("seal"), b"old-plain-binary").unwrap();

        let src_v1 = dir.path().join("seal-0.1.0");
        fs::write(&src_v1, b"new-0.1.0").unwrap();
        install_release(&bin_dir, OsStr::new("0.1.0"), &src_v1).unwrap();

        let launcher = bin_dir.join("seal");
        assert_eq!(fs::read_link(&launcher).unwrap(), Path::new(LAUNCHER));
        assert_eq!(fs::read(&launcher).unwrap(), b"new-0.1.0");

        let src_v2 = dir.path().join("seal-0.1.1");
        fs::write(&src_v2, b"new-0.1.1").unwrap();
        install_release(&bin_dir, OsStr::new("0.1.1"), &src_v2).unwrap();
        assert_eq!(fs::read(&launcher).unwrap(), b"new-0.1.1");

        let other = tempfile::tempdir().unwrap();
        symlink("/usr/bin/true", other.path().join("seal")).unwrap();
        assert!(install_release(other.path(), OsStr::new("0.1.1"), &src_v2).is_err());
    }
}
