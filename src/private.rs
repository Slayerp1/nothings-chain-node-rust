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
    // Full paths: a program of the same name in the current folder is never run.
    let system = std::env::var_os("SystemRoot").map(std::path::PathBuf::from).unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows")).join("System32");
    let out = Command::new(system.join("whoami.exe")).args(["/user", "/fo", "csv", "/nh"]).stdin(Stdio::null()).stderr(Stdio::null()).output()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let sid = text
        .trim()
        .rsplit(',')
        .next()
        .map(|s| s.trim().trim_matches('"'))
        .filter(|s| s.starts_with("S-1-") && s.bytes().all(|b| b.is_ascii_digit() || b == b'-' || b == b'S'))
        .ok_or_else(|| std::io::Error::other("cannot tell which account this is"))?
        .to_string();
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

    /// On Windows the folder loses inherited access and the broad groups: only this
    /// account and the system account remain.
    #[cfg(windows)]
    #[test]
    fn a_folder_is_closed_to_other_accounts() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("wallet");
        create_dir(&sub).unwrap();
        let system = std::env::var_os("SystemRoot").map(std::path::PathBuf::from).unwrap().join("System32");
        let out = std::process::Command::new(system.join("icacls.exe")).arg(&sub).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        // One line per entry: the path and this account on the first, SYSTEM next, then
        // the summary line. Nothing inherited ("(I)") is left.
        assert!(!text.contains("(I)"), "no inherited entries: {text}");
        let entries = text.lines().filter(|l| l.contains(":(")).count();
        assert_eq!(entries, 2, "this account and SYSTEM only: {text}");
    }
}
