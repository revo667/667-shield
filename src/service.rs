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
    #[cfg(windows)]
    let pf = if crate::platform::is_elevated() {
        crate::winaudit::protected_state_dir()?.join("resident.pid")
    } else {
        pid_file()
    };
    #[cfg(not(windows))]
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
    #[cfg(windows)]
    let pf = if crate::platform::is_elevated() {
        crate::winaudit::protected_state_dir()?.join("resident.pid")
    } else {
        pid_file()
    };
    #[cfg(not(windows))]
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
    if cfg!(target_os = "macos") {
        // launchd has already started the root guard and the user's resident
        // (starting one here would run it as root). No Finder menu yet.
        return Ok(());
    }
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
    if cfg!(target_os = "macos") {
        // Removing the launchd jobs needs root and comes first, so a refused
        // (non-root) attempt changes nothing.
        uninstall_autostart(log)?;
        let _ = stop(log);
    } else {
        let _ = stop(log);
        let _ = crate::shell_integration::uninstall(log);
        uninstall_autostart(log)?;
    }
    println!("Otomatik başlatma kaldırıldı.");
    #[cfg(windows)]
    restore_audit(log)?;
    Ok(())
}

/// Put back the Windows audit settings that live monitoring changed. Comes last
/// because it needs administrator rights, which the rest does not.
#[cfg(windows)]
pub fn restore_audit(log: &EventLog) -> Result<()> {
    // Nothing to undo if live monitoring never ran. Asking for the protected
    // folder would create it.
    let used = crate::trusted::list_path().is_some_and(|p| p.parent().is_some_and(|dir| dir.exists()));
    if !used {
        return Ok(());
    }
    const RETRY: &str = "Yönetici olarak yeniden dene: shield667 uninstall";
    if is_running() {
        // It would switch auditing on again.
        return Err(anyhow!("667 Shield hâlâ çalışıyor, Windows denetim ayarları geri alınmadı. {RETRY}"));
    }
    crate::winaudit::protected_state_dir()
        .and_then(|state| crate::winaudit::AuditSetup::restore(&state))
        .with_context(|| format!("Windows denetim ayarları geri alınamadı. {RETRY}"))?;
    log.action("service", "restored the Windows audit settings");
    println!("Windows denetim ayarları eski haline getirildi.");
    Ok(())
}

// ------------------------------------------------------------- autostart

/// Register the logon auto-start entry.
#[cfg(windows)]
fn install_autostart(log: &EventLog) -> Result<()> {
    let exe = std::env::current_exe().context("kendi exe yolu bulunamadı")?;
    // schtasks takes the program and its arguments as one /tr string.
    let tr = format!("\"{}\" run --resident", exe.display());
    let out = Command::new(crate::platform::system_tool(r"schtasks"))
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
    let out = Command::new(crate::platform::system_tool(r"schtasks"))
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
    Command::new(crate::platform::system_tool(r"schtasks"))
        .args(["/query", "/tn", TASK_NAME])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn install_autostart(log: &EventLog) -> Result<()> {
    log.warn("service", "logon autostart is Windows/macOS-only in this build");
    Err(anyhow!(
        "Girişte otomatik başlatma şu an yalnızca Windows ve macOS'ta destekleniyor. \
         Arka planda çalıştırmak için: shield667 start"
    ))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn uninstall_autostart(_log: &EventLog) -> Result<()> {
    Ok(())
}

#[cfg(all(unix, not(target_os = "macos")))]
pub fn autostart_installed() -> bool {
    false
}

// --------------------------------------------------------- macOS (launchd)
//
// `sudo 667shield install` sets up two launchd jobs:
//
// * a root LaunchDaemon (`guard`): the live Browser Shield for every browser,
//   armed. Live Endpoint Security monitoring needs root, so it cannot run in
//   the user's session;
// * a per-user LaunchAgent: the usual resident (dashboard, watchdog, clipboard
//   guard, notifications) in the user's own session at login. Clipboard and
//   pop-ups need that session, so this part cannot run as root.
//
// Both run a root-owned copy of the binary in /Library/PrivilegedHelperTools:
// a root daemon must never execute a file that the user, or malware running
// as the user, could replace.

/// Root-owned copy of the binary that both launchd jobs run.
#[cfg(target_os = "macos")]
pub const MAC_HELPER: &str = "/Library/PrivilegedHelperTools/667shield";
#[cfg(target_os = "macos")]
pub const GUARD_LABEL: &str = "com.667shield.guard";
#[cfg(target_os = "macos")]
const GUARD_PLIST: &str = "/Library/LaunchDaemons/com.667shield.guard.plist";
/// Where the root guard's events go (readable by the user).
#[cfg(target_os = "macos")]
pub const GUARD_LOG: &str = "/Library/Logs/667shield-guard.log";
#[cfg(target_os = "macos")]
const AGENT_LABEL: &str = "com.667shield.agent";

/// macOS: is the root live-guard daemon installed? The user-session resident
/// then leaves Browser Shield to it instead of running a second, polling one.
#[cfg(target_os = "macos")]
pub fn live_guard_installed() -> bool {
    std::path::Path::new(GUARD_PLIST).exists()
}

#[cfg(not(target_os = "macos"))]
pub fn live_guard_installed() -> bool {
    false
}

/// macOS: the guard daemon's latest monitoring state, read from its log.
#[cfg(target_os = "macos")]
pub fn live_guard_status() -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(GUARD_LOG).ok()?;
    let len = f.metadata().ok()?.len();
    f.seek(SeekFrom::Start(len.saturating_sub(64 * 1024))).ok()?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf).ok()?;
    String::from_utf8_lossy(&buf)
        .lines()
        .rev()
        .find(|l| l.contains("live monitoring") || l.contains("not running as root"))
        .map(|l| l.trim().to_string())
}

#[cfg(not(target_os = "macos"))]
pub fn live_guard_status() -> Option<String> {
    None
}

#[cfg(target_os = "macos")]
pub fn autostart_installed() -> bool {
    live_guard_installed()
}

#[cfg(target_os = "macos")]
fn install_autostart(log: &EventLog) -> Result<()> {
    if !crate::platform::is_root() {
        return Err(anyhow!("Mac'te kurulum yönetici izni ister: sudo 667shield install"));
    }
    let who = invoker()?;
    install_helper()?;

    // Root guard daemon (re-installing replaces the old one).
    write_file(std::path::Path::new(GUARD_PLIST), &guard_plist(&who.name), None)?;
    let _ = launchctl(&["bootout", &format!("system/{GUARD_LABEL}")]);
    bootstrap("system", GUARD_PLIST)?;
    log.action("service", format!("installed root guard daemon {GUARD_LABEL}"));

    // Per-user agent, owned by the user like their other LaunchAgents.
    let dir = who.home.join("Library/LaunchAgents");
    if !dir.exists() {
        std::fs::create_dir(&dir).with_context(|| format!("{} oluşturulamadı", dir.display()))?;
        std::os::unix::fs::lchown(&dir, Some(who.uid), Some(who.gid))?;
    }
    let agent = dir.join(format!("{AGENT_LABEL}.plist"));
    write_file(&agent, &agent_plist(), Some((who.uid, who.gid)))?;
    let domain = format!("gui/{}", who.uid);
    let _ = launchctl(&["bootout", &format!("{domain}/{AGENT_LABEL}")]);
    if let Err(e) = bootstrap(&domain, &agent.display().to_string()) {
        // Not logged in at the screen (e.g. over SSH): it starts at next login.
        println!("(Kullanıcı servisi şimdi başlatılamadı, bir sonraki girişte başlar: {e})");
    }
    log.action("service", format!("installed login agent {AGENT_LABEL} for {}", who.name));

    println!("Kuruldu:");
    println!("  • Root koruma servisi ({GUARD_LABEL}): her açılışta, canlı Browser Shield, dondurma açık.");
    println!("    Kayıt: {GUARD_LOG}");
    println!("  • Kullanıcı servisi ({AGENT_LABEL}): girişte panel, işlem izleyici ve pano koruması.");
    println!();
    println!("Canlı izleme için bir kez Tam Disk Erişimi ver:");
    println!("  Sistem Ayarları → Gizlilik ve Güvenlik → Tam Disk Erişimi → + →");
    println!("  Cmd+Shift+G → {MAC_HELPER}");
    println!("  Sonra servisi yeniden başlat: sudo launchctl kickstart -k system/{GUARD_LABEL}");
    println!("Durum: 667shield status");
    println!("Not: yeni bir sürümü kurduktan sonra bu izni yeniden vermen gerekebilir.");
    Ok(())
}

#[cfg(target_os = "macos")]
fn uninstall_autostart(log: &EventLog) -> Result<()> {
    if !live_guard_installed() && !std::path::Path::new(MAC_HELPER).exists() {
        return Ok(()); // nothing installed
    }
    if !crate::platform::is_root() {
        return Err(anyhow!("Kaldırmak için yönetici izni gerekir: sudo 667shield uninstall"));
    }
    let _ = launchctl(&["bootout", &format!("system/{GUARD_LABEL}")]);
    let _ = std::fs::remove_file(GUARD_PLIST);
    if let Ok(who) = invoker() {
        let _ = launchctl(&["bootout", &format!("gui/{}/{AGENT_LABEL}", who.uid)]);
        let _ = std::fs::remove_file(who.home.join(format!("Library/LaunchAgents/{AGENT_LABEL}.plist")));
    }
    let _ = std::fs::remove_file(MAC_HELPER);
    log.action("service", "removed root guard daemon and login agent");
    Ok(())
}

/// The user who ran `sudo 667shield install`.
#[cfg(target_os = "macos")]
struct Invoker {
    name: String,
    uid: u32,
    gid: u32,
    home: PathBuf,
}

#[cfg(target_os = "macos")]
fn invoker() -> Result<Invoker> {
    const HINT: &str = "kendi kullanıcınla sudo üzerinden çalıştır: sudo 667shield install";
    let name = std::env::var("SUDO_USER")
        .ok()
        .filter(|u| !u.is_empty() && u != "root")
        .ok_or_else(|| anyhow!(HINT))?;
    let num = |k: &str| {
        std::env::var(k)
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
            .ok_or_else(|| anyhow!(HINT))
    };
    let (uid, gid) = (num("SUDO_UID")?, num("SUDO_GID")?);
    let home = crate::platform::user_home(&name)
        .ok_or_else(|| anyhow!("{name} kullanıcısının ev klasörü bulunamadı"))?;
    Ok(Invoker { name, uid, gid, home })
}

/// Copy this binary to [`MAC_HELPER`], root-owned and not writable by
/// anyone else, and refuse to go on if it did not end up that way.
#[cfg(target_os = "macos")]
fn install_helper() -> Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let src = std::env::current_exe().context("kendi exe yolu bulunamadı")?;
    let dst = std::path::Path::new(MAC_HELPER);
    if src.canonicalize().ok() != dst.canonicalize().ok() {
        if let Some(dir) = dst.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = dst.with_extension("new");
        let _ = std::fs::remove_file(&tmp);
        // Not fs::copy: on APFS it clones the file, and a clone made by root
        // keeps the source's owner, leaving the user able to rewrite the
        // program root runs at boot. Write a fresh file and own it as root.
        let mut from = std::fs::File::open(&src).with_context(|| format!("{} okunamadı", src.display()))?;
        let mut to = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o755)
            .open(&tmp)
            .with_context(|| format!("{} yazılamadı", tmp.display()))?;
        std::io::copy(&mut from, &mut to)?;
        std::os::unix::fs::fchown(&to, Some(0), Some(0))?;
        drop(to);
        std::fs::rename(&tmp, dst).with_context(|| format!("{MAC_HELPER} yazılamadı"))?;
    }
    // The helper and its folder must be root's alone.
    for p in [dst, dst.parent().unwrap_or(dst)] {
        let m = std::fs::metadata(p)?;
        if m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(anyhow!(
                "{} root'a ait değil ya da başkaları yazabiliyor (uid {}, mod {:o}); kurulum durduruldu",
                p.display(),
                m.uid(),
                m.mode() & 0o7777
            ));
        }
    }
    Ok(())
}

/// Write `content` to `path` atomically, mode 0644, optionally owned by
/// `owner`. Safe in a user-writable folder even though we are root: the temp
/// file is created fresh (never through a planted symlink), chowned through
/// its open handle, then renamed over the target (which replaces a symlink
/// instead of following it).
#[cfg(target_os = "macos")]
fn write_file(path: &std::path::Path, content: &str, owner: Option<(u32, u32)>) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&tmp)
        .with_context(|| format!("{} yazılamadı", tmp.display()))?;
    f.write_all(content.as_bytes())?;
    if let Some((uid, gid)) = owner {
        std::os::unix::fs::fchown(&f, Some(uid), Some(gid))?;
    }
    drop(f);
    std::fs::rename(&tmp, path).with_context(|| format!("{} yazılamadı", path.display()))?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn launchctl(args: &[&str]) -> Result<()> {
    let out = Command::new("/bin/launchctl")
        .args(args)
        .output()
        .context("launchctl çalıştırılamadı")?;
    if out.status.success() {
        Ok(())
    } else {
        Err(anyhow!("launchctl {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()))
    }
}

/// `launchctl bootstrap`, retried briefly: right after a `bootout` the old job
/// can still be shutting down and the first attempt fails.
#[cfg(target_os = "macos")]
fn bootstrap(domain: &str, plist: &str) -> Result<()> {
    let mut last = Ok(());
    for _ in 0..10 {
        last = launchctl(&["bootstrap", domain, plist]);
        if last.is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
    last
}

#[cfg(target_os = "macos")]
fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// A launchd job that runs `args` at load, plus `extra` dict entries.
#[cfg(target_os = "macos")]
fn plist(label: &str, args: &[&str], extra: &str) -> String {
    let args: String = args
        .iter()
        .map(|a| format!("\t\t<string>{}</string>\n", xml_escape(a)))
        .collect();
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
         \t<key>Label</key>\n\
         \t<string>{}</string>\n\
         \t<key>ProgramArguments</key>\n\
         \t<array>\n{args}\t</array>\n\
         \t<key>RunAtLoad</key>\n\
         \t<true/>\n\
         {extra}</dict>\n\
         </plist>\n",
        xml_escape(label)
    )
}

/// The root guard: restarted if it crashes (not after a clean exit, e.g. when
/// there is no browser to guard), told whose browsers to guard, logging to
/// [`GUARD_LOG`].
#[cfg(target_os = "macos")]
fn guard_plist(user: &str) -> String {
    let extra = format!(
        "\t<key>KeepAlive</key>\n\
         \t<dict>\n\
         \t\t<key>SuccessfulExit</key>\n\
         \t\t<false/>\n\
         \t</dict>\n\
         \t<key>ThrottleInterval</key>\n\
         \t<integer>10</integer>\n\
         \t<key>EnvironmentVariables</key>\n\
         \t<dict>\n\
         \t\t<key>SHIELD667_USER</key>\n\
         \t\t<string>{}</string>\n\
         \t</dict>\n\
         \t<key>StandardOutPath</key>\n\
         \t<string>{GUARD_LOG}</string>\n\
         \t<key>StandardErrorPath</key>\n\
         \t<string>{GUARD_LOG}</string>\n",
        xml_escape(user)
    );
    plist(GUARD_LABEL, &[MAC_HELPER, "guard"], &extra)
}

/// The user's login agent: the normal resident, once per login.
#[cfg(target_os = "macos")]
fn agent_plist() -> String {
    plist(AGENT_LABEL, &[MAC_HELPER, "run", "--resident"], "")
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
    let out = Command::new(crate::platform::system_tool(r"taskkill"))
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
    fn autostart_needs_windows_or_macos_root() {
        let log = EventLog::new(false);
        #[cfg(target_os = "macos")]
        if !crate::platform::is_root() {
            // Must refuse before touching anything when not root.
            assert!(install_autostart(&log).is_err());
        }
        if cfg!(all(unix, not(target_os = "macos"))) {
            assert!(!autostart_installed());
            assert!(install_autostart(&log).is_err());
            assert!(uninstall_autostart(&log).is_ok());
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn guard_daemon_plist_runs_the_root_owned_copy() {
        let p = guard_plist("ali&<veli>");
        assert!(p.contains("<string>com.667shield.guard</string>"));
        assert!(p.contains("<string>/Library/PrivilegedHelperTools/667shield</string>\n\t\t<string>guard</string>"));
        assert!(p.contains("<key>SuccessfulExit</key>\n\t\t<false/>"));
        assert!(p.contains("<string>ali&amp;&lt;veli&gt;</string>"));
        assert!(p.contains("/Library/Logs/667shield-guard.log"));
        let a = agent_plist();
        assert!(a.contains("<string>run</string>\n\t\t<string>--resident</string>"));
        assert!(!a.contains("KeepAlive"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn write_file_replaces_a_planted_symlink_instead_of_following_it() {
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "keep").unwrap();
        let target = dir.path().join("agent.plist");
        std::os::unix::fs::symlink(&victim, &target).unwrap();
        std::os::unix::fs::symlink(&victim, target.with_extension("tmp")).unwrap();
        write_file(&target, "new", None).unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "new");
        assert!(!std::fs::symlink_metadata(&target).unwrap().file_type().is_symlink());
    }
}
