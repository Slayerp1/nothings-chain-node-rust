//! Gives the Windows executables the Nothings icon, and records the git commit the binaries
//! are built from (shown by `nothings --version`). Without git the commit is simply unknown.

fn main() {
    println!("cargo:rerun-if-changed=assets/nothings-core.ico");
    println!("cargo:rerun-if-changed=.git/HEAD");
    println!("cargo:rerun-if-changed=.git/refs/heads");
    if let Ok(out) = std::process::Command::new("git").args(["rev-parse", "--short=12", "HEAD"]).output()
        && out.status.success()
    {
        let commit = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !commit.is_empty() && commit.bytes().all(|b| b.is_ascii_hexdigit()) {
            println!("cargo:rustc-env=NOTHINGS_COMMIT={commit}");
        }
    }
    // Only when building on Windows for Windows (not for a Linux server from a Windows machine).
    #[cfg(windows)]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/nothings-core.ico");
        res.compile().expect("cannot embed the Windows icon");
    }
}
