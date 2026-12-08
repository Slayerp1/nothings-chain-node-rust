//! Telling the owner about a new release: the latest release of the project on GitHub, checked
//! at most once a day and only if the owner agreed to it.
//!
//! The app has no HTTP client of its own; it asks the system's `curl` (part of Windows 10 and
//! later, macOS and nearly every Linux) for one small JSON document over HTTPS. Nothing is
//! downloaded or installed: the window shows the version and its notes and opens the release
//! page in the browser, where the owner gets the files and checks their signatures.

use std::process::Command;
use std::time::Duration;

/// The project whose releases are watched.
pub const REPO: &str = "ailewang/nothings-chain-node-rust";
/// How often a running app looks again.
pub const EVERY: Duration = Duration::from_secs(24 * 3600);
/// The longest release notes kept for the window.
const MAX_NOTES: usize = 2_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    /// Without a leading `v`, such as `0.3.0`.
    pub version: String,
    pub title: String,
    pub notes: String,
    /// The release page on GitHub (checked to be one).
    pub url: String,
}

/// This build's version.
pub fn current() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// The latest release if it is newer than `current`, `None` if this build is up to date.
pub fn check(current: &str) -> Result<Option<Release>, String> {
    let body = fetch(&format!("https://api.github.com/repos/{REPO}/releases/latest"))?;
    let r = parse(&body)?;
    let newer = match (semver::Version::parse(&r.version), semver::Version::parse(current)) {
        (Ok(theirs), Ok(ours)) => theirs > ours,
        _ => return Err(format!("unreadable version {:?}", r.version)),
    };
    Ok(newer.then_some(r))
}

/// `curl` from the system folder on Windows (not whatever a `curl.exe` next to the app is).
fn curl() -> Command {
    if cfg!(windows) {
        let root = std::env::var_os("SystemRoot").map(std::path::PathBuf::from).unwrap_or_else(|| "C:\\Windows".into());
        let mut c = Command::new(root.join("System32").join("curl.exe"));
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW: no console flashes up
        }
        c
    } else {
        Command::new("curl")
    }
}

fn fetch(url: &str) -> Result<String, String> {
    let out = curl()
        .args(["--silent", "--show-error", "--fail", "--location", "--max-time", "20", "--max-filesize", "1000000", "--proto", "=https", "--proto-redir", "=https", "--tlsv1.2"])
        .args(["--header", "Accept: application/vnd.github+json", "--user-agent", "nothings-core-update-check", url])
        .output()
        .map_err(|e| format!("curl is not available: {e}"))?;
    if !out.status.success() {
        let why = String::from_utf8_lossy(&out.stderr).trim().chars().take(200).collect::<String>();
        return Err(if why.is_empty() { format!("curl failed ({})", out.status) } else { why });
    }
    String::from_utf8(out.stdout).map_err(|_| "the answer is not text".to_string())
}

/// The fields the window needs from GitHub's release JSON.
fn parse(body: &str) -> Result<Release, String> {
    let v: serde_json::Value = serde_json::from_str(body).map_err(|e| format!("unreadable answer: {e}"))?;
    let text = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    if v.get("draft").and_then(|d| d.as_bool()) == Some(true) || v.get("prerelease").and_then(|d| d.as_bool()) == Some(true) {
        return Err("the latest release is not final".into());
    }
    let tag = text("tag_name");
    let version = tag.trim().trim_start_matches('v').to_string();
    let url = text("html_url");
    // Only ever open a page of this project on GitHub.
    if !url.starts_with(&format!("https://github.com/{REPO}/releases/")) || url.contains(['"', ' ', '\n', '\\']) {
        return Err("the release link is not a page of this project".into());
    }
    let clean = |s: String, max: usize| -> String { s.chars().filter(|c| !c.is_control() || *c == '\n').take(max).collect() };
    Ok(Release { version, title: clean(text("name"), 120), notes: clean(text("body").replace('\r', ""), MAX_NOTES), url })
}

/// Open a release page in the browser.
pub fn open_page(url: &str) {
    if !url.starts_with(&format!("https://github.com/{REPO}/")) {
        return;
    }
    let mut c = if cfg!(windows) {
        let mut c = Command::new("rundll32");
        c.arg("url.dll,FileProtocolHandler");
        c
    } else if cfg!(target_os = "macos") {
        Command::new("open")
    } else {
        Command::new("xdg-open")
    };
    let _ = c.arg(url).spawn();
}

#[cfg(test)]
mod tests {
    use super::*;

    const ANSWER: &str = r#"{"tag_name":"v0.9.1","name":"Nothings 0.9.1","body":"- faster sync\r\n- fixes","draft":false,"prerelease":false,
        "html_url":"https://github.com/ailewang/nothings-chain-node-rust/releases/tag/v0.9.1","assets":[]}"#;

    #[test]
    fn a_release_is_read_and_only_its_own_page_is_trusted() {
        let r = parse(ANSWER).unwrap();
        assert_eq!(r.version, "0.9.1");
        assert_eq!(r.notes, "- faster sync\n- fixes");
        assert!(semver::Version::parse(&r.version).unwrap() > semver::Version::parse(current()).unwrap());
        let elsewhere = ANSWER.replace("github.com/ailewang/nothings-chain-node-rust", "evil.example/x");
        assert!(parse(&elsewhere).is_err());
        assert!(parse(&ANSWER.replace("\"prerelease\":false", "\"prerelease\":true")).is_err());
        assert!(parse("not json").is_err());
    }
}
