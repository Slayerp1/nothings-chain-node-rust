//! Files and folders only the user who runs the program may open: the wallet phrase, the
//! control key, the node's identity key and the data folder that holds them.
//!
//! On Linux and macOS a new folder gets mode 0700 and a new file 0600. On Windows a folder
//! gets an access list of its own (`icacls`: inheritance off, full control for the current
//! user and for the system account, nothing for the broad groups), and files inherit it. A
//! folder the user picked on a disk with open permissions, a second drive say, would
//! otherwise let every account on the computer read the phrase.
//!
//! Writes reach the disk (`sync_all`) before the call returns: a power cut must not leave
//! a wallet phrase that was shown as saved, but is not.

use std::io::Write;
use std::path::Path;

/// Create `path` and its parents, open to the current user only.
pub fn create_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(path)
    }
    #[cfg(not(unix))]
    {
        let fresh = !path.exists();
        std::fs::create_dir_all(path)?;
        if fresh { restrict(path) } else { Ok(()) }
    }
}

/// Write a new file (never an existing one) that only the current user can open.
pub fn write_new(path: &Path, content: &[u8]) -> std::io::Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts.open(path)?;
    f.write_all(content)?;
    f.sync_all()
}

/// Replace `path` all at once: the old content or the new one is there after a crash, never
/// half of it.
pub fn replace(path: &Path, content: &[u8]) -> std::io::Result<()> {
    let mut name = path.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(".new");
    let tmp = path.with_file_name(name);
    let _ = std::fs::remove_file(&tmp);
    write_new(&tmp, content)?;
    std::fs::rename(&tmp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })?;
    #[cfg(unix)]
    if let Some(dir) = path.parent() {
        // The rename itself is on disk only once the folder is.
        let _ = std::fs::File::open(dir).and_then(|d| d.sync_all());
    }
    Ok(())
}

/// Close `dir` (an existing data folder) to everyone but the current user. On Windows only;
/// elsewhere the folder got its mode when it was made. Run at every start, so a folder made
/// by an older version, or copied in, is closed too. Fails on a disk without permissions
/// (FAT, exFAT, most network shares): the caller says so and carries on.
#[cfg(windows)]
pub fn restrict(dir: &Path) -> std::io::Result<()> {
    use std::process::{Command, Stdio};
    let system = system_folder();
    let sid = current_sid()?;
    let status = Command::new(system.join("icacls.exe"))
        .arg(dir)
        .args(["/inheritance:r", "/grant:r", &format!("*{sid}:(OI)(CI)F"), "/grant:r", "*S-1-5-18:(OI)(CI)F"])
        // Everyone, Authenticated Users, Users: whatever was granted to them by name goes.
        .args(["/remove:g", "*S-1-1-0", "*S-1-5-11", "*S-1-5-32-545", "/q"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if status.success() { Ok(()) } else { Err(std::io::Error::other(format!("icacls could not limit {} to this account", dir.display()))) }
}

/// `C:\Windows\System32`. Programs are run by full path, so one of the same name in the
/// current folder never is.
#[cfg(windows)]
fn system_folder() -> std::path::PathBuf {
    std::env::var_os("SystemRoot").map(std::path::PathBuf::from).unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows")).join("System32")
}

/// The security id of the account this program runs as (`S-1-5-21-...`).
#[cfg(windows)]
fn current_sid() -> std::io::Result<String> {
    use std::process::{Command, Stdio};
    let out = Command::new(system_folder().join("whoami.exe")).args(["/user", "/fo", "csv", "/nh"]).stdin(Stdio::null()).stderr(Stdio::null()).output()?;
    let text = String::from_utf8_lossy(&out.stdout);
    text.trim()
        .rsplit(',')
        .next()
        .map(|s| s.trim().trim_matches('"'))
        .filter(|s| s.starts_with("S-1-") && s.bytes().all(|b| b.is_ascii_digit() || b == b'-' || b == b'S'))
        .map(str::to_string)
        .ok_or_else(|| std::io::Error::other("cannot tell which account this is"))
}

#[cfg(not(windows))]
pub fn restrict(_dir: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_are_written_whole_and_never_overwritten_by_write_new() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("a/b");
        create_dir(&sub).unwrap();
        let f = sub.join("phrase");
        write_new(&f, b"one").unwrap();
        assert!(write_new(&f, b"two").is_err(), "an existing file is never replaced by write_new");
        replace(&f, b"three").unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), b"three");
        assert!(!sub.join("phrase.new").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&sub).unwrap().permissions().mode() & 0o777, 0o700);
            assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }

    /// On Windows the folder loses inherited access and the broad groups: this account and
    /// the system account remain. An elevated program also leaves its own entry for the
    /// Administrators group, who can take ownership of any folder anyway.
    #[cfg(windows)]
    #[test]
    fn a_folder_is_closed_to_other_accounts() {
        use std::collections::BTreeSet;
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("wallet");
        create_dir(&sub).unwrap();
        let me = current_sid().unwrap();
        // Every entry as "SID inherited", by security id so names in any language compare.
        let script = format!(
            "(New-Object System.IO.DirectoryInfo '{}').GetAccessControl().GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | ForEach-Object {{ $_.IdentityReference.Value + ' ' + $_.IsInherited }}",
            sub.display()
        );
        let ps = system_folder().join("WindowsPowerShell").join("v1.0").join("powershell.exe");
        let out = std::process::Command::new(ps).args(["-NoProfile", "-NonInteractive", "-Command", &script]).env_remove("PSModulePath").output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        let report = format!(
            "this account {me}
status {:?}
stdout:
{text}
stderr:
{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        let entries: BTreeSet<(String, String)> = text.lines().filter_map(|l| l.trim().split_once(' ')).map(|(sid, inherited)| (sid.to_string(), inherited.to_string())).collect();
        let sids: BTreeSet<&str> = entries.iter().map(|(sid, _)| sid.as_str()).collect();
        assert!(
            sids.contains(me.as_str()) && sids.contains("S-1-5-18"),
            "this account and SYSTEM have access:
{report}"
        );
        for sid in &sids {
            assert!(
                [me.as_str(), "S-1-5-18", "S-1-5-32-544"].contains(sid),
                "no one else has access ({sid}):
{report}"
            );
        }
        assert!(
            entries.iter().all(|(_, inherited)| inherited == "False"),
            "nothing is inherited:
{report}"
        );
    }
}
