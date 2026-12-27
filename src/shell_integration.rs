//! Windows Explorer right-click integration.
//!
//! Adds a "667 Shield ile Tara" entry to the context menu of every file (runs
//! `shield667 inspect "<file>"`) and of folders (runs `shield667 scan
//! "<folder>"`). Installed under HKCU (no administrator rights needed) and
//! fully removable.
//!
//! Windows only; on other platforms the calls report that clearly.

use crate::log::EventLog;
use anyhow::{anyhow, Result};

/// Registry key for the per-user "all files" context-menu verb.
#[cfg(windows)]
const VERB_KEY: &str = r"HKCU\Software\Classes\*\shell\667ShieldInspect";
/// Registry key for the per-user folder context-menu verb.
#[cfg(windows)]
const DIR_VERB_KEY: &str = r"HKCU\Software\Classes\Directory\shell\667ShieldScan";
#[cfg_attr(not(windows), allow(dead_code))]
const MENU_LABEL: &str = "667 Shield ile Tara";

#[derive(Debug, Clone, Default)]
pub struct ShellStatus {
    pub supported: bool,
    pub installed: bool,
}

pub fn status() -> ShellStatus {
    ShellStatus {
        supported: cfg!(windows),
        installed: is_installed(),
    }
}

#[cfg(windows)]
fn is_installed() -> bool {
    std::process::Command::new(crate::platform::system_tool(r"reg"))
        .args(["query", VERB_KEY])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(not(windows))]
fn is_installed() -> bool {
    false
}

/// Install the context-menu entries pointing at this executable.
#[cfg(windows)]
pub fn install(log: &EventLog) -> Result<()> {
    use std::process::Command;
    let exe = std::env::current_exe()
        .map_err(|e| anyhow!("cannot locate own executable: {e}"))?;
    let exe = exe.display().to_string();
    // Keep a console window open so the user can read the report.
    let file_command = format!("cmd /k \"\"{exe}\" inspect \"%1\"\"");
    let dir_command = format!("cmd /k \"\"{exe}\" scan \"%1\"\"");

    let reg_add = |args: &[&str]| -> bool {
        Command::new(crate::platform::system_tool(r"reg")).arg("add").args(args).output().map(|o| o.status.success()).unwrap_or(false)
    };

    // Files: inspect the clicked file.
    if !reg_add(&[VERB_KEY, "/ve", "/d", MENU_LABEL, "/f"]) {
        return Err(anyhow!("failed to write {VERB_KEY}"));
    }
    if !reg_add(&[&format!("{VERB_KEY}\\command"), "/ve", "/d", &file_command, "/f"]) {
        return Err(anyhow!("failed to write {VERB_KEY}\\command"));
    }
    // Folders: deep-scan the clicked folder.
    if !reg_add(&[DIR_VERB_KEY, "/ve", "/d", MENU_LABEL, "/f"]) {
        return Err(anyhow!("failed to write {DIR_VERB_KEY}"));
    }
    if !reg_add(&[&format!("{DIR_VERB_KEY}\\command"), "/ve", "/d", &dir_command, "/f"]) {
        return Err(anyhow!("failed to write {DIR_VERB_KEY}\\command"));
    }
    log.action("shell", "installed Explorer right-click: 667 Shield ile Tara");
    Ok(())
}

#[cfg(not(windows))]
pub fn install(log: &EventLog) -> Result<()> {
    log.warn("shell", "Explorer integration is Windows-only");
    Err(anyhow!("Explorer right-click integration runs on Windows only"))
}

/// Remove the context-menu entries.
#[cfg(windows)]
pub fn uninstall(log: &EventLog) -> Result<()> {
    use std::process::Command;
    let del = |key: &str| -> bool {
        Command::new(crate::platform::system_tool(r"reg"))
            .args(["delete", key, "/f"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    };
    // Remove both verbs; a missing key is not an error (goal state reached).
    let a = del(VERB_KEY);
    let b = del(DIR_VERB_KEY);
    if a || b {
        log.action("shell", "removed Explorer right-click integration");
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn uninstall(_log: &EventLog) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_matches_platform() {
        assert_eq!(status().supported, cfg!(windows));
    }

    #[test]
    fn non_windows_install_errors() {
        if !cfg!(windows) {
            let log = EventLog::new(false);
            assert!(install(&log).is_err());
            assert!(uninstall(&log).is_ok());
        }
    }
}
