//! Best-effort loopback-only browser opener for the setup wizard.

use std::process::{Command, Stdio};

pub fn is_loopback_wizard_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let Some((host, port)) = authority.rsplit_once(':') else {
        return false;
    };
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    matches!(host, "127.0.0.1" | "[::1]")
}

pub fn browser_disabled(no_browser: bool) -> bool {
    if no_browser {
        return true;
    }
    std::env::var_os("CI").is_some_and(|v| !v.is_empty())
}

pub fn open_loopback_url(url: &str, no_browser: bool) -> bool {
    if browser_disabled(no_browser) || !is_loopback_wizard_url(url) {
        return false;
    }
    let mut cmd = opener_command(url);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd.spawn().is_ok()
}

#[cfg(target_os = "macos")]
fn opener_command(url: &str) -> Command {
    let mut cmd = Command::new("open");
    cmd.arg(url);
    cmd
}

#[cfg(target_os = "windows")]
fn opener_command(url: &str) -> Command {
    let mut cmd = Command::new("cmd");
    cmd.args(["/C", "start", "", url]);
    cmd
}

#[cfg(all(unix, not(target_os = "macos")))]
fn opener_command(url: &str) -> Command {
    let mut cmd = Command::new("xdg-open");
    cmd.arg(url);
    cmd
}
