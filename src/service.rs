//! Background ("resident") operation and auto-start on login.
//!
//! By default the guards run inside the foreground `run`/`ui` process, tied to
//! its console window — close the window and protection stops. This module lets
//! the shield keep running after the launching terminal is closed, and start
//! itself automatically when the user logs in.
//!
//! Design — a user-session resident, not a Windows service. A session-0 service
//! could not read the logged-in user's clipboard (the clipper guard), reach
//! their browser-secret files, or show the dashboard. So the resident runs in
//! the user's own session: on Windows it is launched detached with no console
//! window, and auto-start is a per-user Task Scheduler logon task that needs no
//! administrator rights. Capabilities that genuinely require another OS report
//! a clear "Windows only" error rather than pretending to act.

use crate::log::EventLog;
use anyhow::{anyhow, Context, Result};
use std::path::PathBuf;
use std::process::Command;

/// Scheduled-task / autostart entry name (Windows Task Scheduler).
#[cfg(windows)]
const TASK_NAME: &str = "667 Shield";

/// Per-user state directory (holds the resident's PID file).
pub fn state_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            return PathBuf::from(local).join("667shield");
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join("Library/Application Support/667shield");
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(xdg) = std::env::var("XDG_STATE_HOME") {
            return PathBuf::from(xdg).join("667shield");
        }
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(".local/state/667shield");
        }
    }
    std::env::temp_dir().join("667shield")
}

/// File the resident writes its PID into, so `stop` can find it.
pub fn pid_file() -> PathBuf {
    state_dir().join("shield.pid")
}

/// Is a resident shield currently up? Uses the live dashboard probe, which is
/// authoritative (a stale PID file can't fake it).
pub fn is_running() -> bool {
    crate::webui::running_instance().is_some()
}

/// The actual resident entry point: run the guards + dashboard headless, record
/// the PID, and clean it up on exit. This is what `start` launches detached and
/// what the logon task runs. Blocks until the process is stopped.
pub fn run_resident() -> Result<()> {
    if is_running() {
        // Another resident already owns the port; don't start a second or
        // disturb its PID file.
        println!("667 Shield zaten çalışıyor.");
        return Ok(());
    }
    let pf = pid_file();
    if let Some(dir) = pf.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(&pf, std::process::id().to_string());

    let opts = crate::webui::ServeOptions {
        open_browser: false,
        start_guards: true,
        echo_log: false,
        notify_desktop: true,
    };
    let r = crate::webui::serve(opts);
    let _ = std::fs::remove_file(&pf);
    r
}

/// Start the shield in the background (detached from this terminal) right now.
pub fn start(log: &EventLog) -> Result<()> {
    if is_running() {
        println!("667 Shield zaten arka planda çalışıyor → http://127.0.0.1:6670");
        return Ok(());
    }
    let exe = std::env::current_exe().context("kendi exe yolu bulunamadı")?;
    let mut cmd = Command::new(&exe);
    cmd.args(["run", "--resident"]);
    detach(&mut cmd);

    let child = cmd.spawn().with_context(|| format!("arka plan süreci başlatılamadı: {}", exe.display()))?;
    log.action("service", format!("started background resident (pid {})", child.id()));
    println!("667 Shield arka planda başladı (pid {}).", child.id());
    println!("Bu pencereyi kapatsan da çalışmaya devam eder. Pano: http://127.0.0.1:6670");
    Ok(())
}

/// Stop a background resident started earlier.
pub fn stop(log: &EventLog) -> Result<()> {
    let pf = pid_file();
    let pid = std::fs::read_to_string(&pf)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok());

    let Some(pid) = pid else {
        if is_running() {
            return Err(anyhow!(
                "667 Shield çalışıyor ama PID kaydı yok — pano üzerinden kapat, ya da görev yöneticisinden shield667'i sonlandır."
            ));
        }
        println!("Arka planda çalışan 667 Shield yok.");
        return Ok(());
    };

    kill_pid(pid)?;
    let _ = std::fs::remove_file(&pf);
    log.action("service", format!("stopped background resident (pid {pid})"));
    println!("667 Shield durduruldu (pid {pid}).");
    Ok(())
}

/// Install auto-start on login (plus the right-click scan menu where
/// supported), and leave the shield running now.
pub fn install(log: &EventLog) -> Result<()> {
    install_autostart(log)?;
    // The right-click "scan" menu is a nice-to-have; a failure here must not
    // fail the whole install, so report it but carry on.
    match crate::shell_integration::install(log) {
        Ok(()) => println!("Sağ tık menüsü eklendi: \"667 Shield ile Tara\"."),
        Err(e) => println!("(Sağ tık menüsü eklenemedi: {e})"),
    }
    // Start immediately so protection is on without waiting for the next login.
    if !is_running() {
        start(log)?;
    } else {
        println!("667 Shield zaten çalışıyor → http://127.0.0.1:6670");
    }
    Ok(())
}

/// Remove auto-start, the right-click menu, and stop the resident.
pub fn uninstall(log: &EventLog) -> Result<()> {
    let _ = stop(log);
    let _ = crate::shell_integration::uninstall(log);
    uninstall_autostart(log)?;
    println!("Otomatik başlatma kaldırıldı.");
    Ok(())
}

// ------------------------------------------------------------- autostart

/// Register the logon auto-start entry.
#[cfg(windows)]
fn install_autostart(log: &EventLog) -> Result<()> {
    let exe = std::env::current_exe().context("kendi exe yolu bulunamadı")?;
    // schtasks takes the program and its arguments as one /tr string.
    let tr = format!("\"{}\" run --resident", exe.display());
    let out = Command::new("schtasks")
        .args([
            "/create", "/tn", TASK_NAME, "/tr", &tr, "/sc", "onlogon", "/rl", "limited", "/f",
        ])
        .output()
        .context("schtasks çalıştırılamadı")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(anyhow!("otomatik başlatma görevi oluşturulamadı: {}", err.trim()));
    }
    log.action("service", "installed logon autostart (Task Scheduler)");
    println!("Girişte otomatik başlatma kuruldu (Görev Zamanlayıcı: \"{TASK_NAME}\").");
    Ok(())
}

/// Remove the logon auto-start entry.
#[cfg(windows)]
fn uninstall_autostart(log: &EventLog) -> Result<()> {
    let out = Command::new("schtasks")
        .args(["/delete", "/tn", TASK_NAME, "/f"])
        .output()
        .context("schtasks çalıştırılamadı")?;
    // A "task not found" exit is fine — the goal state (no autostart) holds.
    if out.status.success() {
        log.action("service", "removed logon autostart");
    }
    Ok(())
}

/// Is logon auto-start currently installed?
#[cfg(windows)]
pub fn autostart_installed() -> bool {
    Command::new("schtasks")
        .args(["/query", "/tn", TASK_NAME])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(not(windows))]
fn install_autostart(log: &EventLog) -> Result<()> {
    log.warn("service", "logon autostart is Windows-only in this build");
    Err(anyhow!(
        "Girişte otomatik başlatma şu an yalnızca Windows'ta destekleniyor. \
         Arka planda çalıştırmak için: shield667 start"
    ))
}

#[cfg(not(windows))]
fn uninstall_autostart(_log: &EventLog) -> Result<()> {
    Ok(())
}

#[cfg(not(windows))]
pub fn autostart_installed() -> bool {
    false
}

// ------------------------------------------------------------- platform bits

/// Make `cmd` outlive the launching terminal and show no window.
#[cfg(windows)]
fn detach(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    use std::process::Stdio;
    // CREATE_NO_WINDOW (0x08000000): own hidden console, so closing the parent
    // CMD does not signal it. CREATE_NEW_PROCESS_GROUP (0x00000200): Ctrl+C in
    // the parent is not delivered to it.
    cmd.creation_flags(0x0800_0000 | 0x0000_0200);
    cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
}

#[cfg(unix)]
fn detach(cmd: &mut Command) {
    use std::process::Stdio;
    // Detaching from the controlling terminal (setsid) needs libc, which this
    // build avoids; the child is at least freed from our stdio and survives if
    // the parent exits. For a terminal that sends SIGHUP on close, prefer the
    // autostart entry for a truly persistent resident.
    cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
}

/// Terminate a process by PID using the platform's own tool (no extra crate).
#[cfg(windows)]
fn kill_pid(pid: u32) -> Result<()> {
    let out = Command::new("taskkill")
        .args(["/PID", &pid.to_string(), "/F"])
        .output()
        .context("taskkill çalıştırılamadı")?;
    if out.status.success() {
        Ok(())
    } else {
        Err(anyhow!("süreç durdurulamadı (pid {pid}): {}", String::from_utf8_lossy(&out.stderr).trim()))
    }
}

#[cfg(unix)]
fn kill_pid(pid: u32) -> Result<()> {
    let out = Command::new("kill")
        .arg(pid.to_string())
        .output()
        .context("kill çalıştırılamadı")?;
    if out.status.success() {
        Ok(())
    } else {
        // Already gone counts as stopped.
        let err = String::from_utf8_lossy(&out.stderr);
        if err.contains("No such process") {
            Ok(())
        } else {
            Err(anyhow!("süreç durdurulamadı (pid {pid}): {}", err.trim()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pid_file_is_under_state_dir() {
        assert!(pid_file().starts_with(state_dir()));
        assert_eq!(pid_file().file_name().unwrap(), "shield.pid");
    }

    #[test]
    fn autostart_is_windows_only_off_windows() {
        if !cfg!(windows) {
            assert!(!autostart_installed());
            let log = EventLog::new(false);
            assert!(install_autostart(&log).is_err());
            assert!(uninstall_autostart(&log).is_ok());
        }
    }
}
