//! Platform-specific defensive actions, selected at compile time.
//!
//! Where a capability has a safe, built-in system command it is driven through
//! that (kept auditable and dependency-light). Where only a native OS API will
//! do (suspending a process on Windows), it is called directly. Capabilities
//! not wired up yet return a clear "planned" error rather than pretending to act.

use crate::log::EventLog;
use crate::threat_db::ThreatDb;
use anyhow::{anyhow, Result};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::process::Command;
use sysinfo::{Signal, System};

/// Process names (without extension) killed by the panic switch.
const BROWSERS_AND_MESSENGERS: &[&str] = &[
    "chrome", "msedge", "edge", "brave", "opera", "opera_gx", "firefox", "vivaldi",
    "discord", "discordptb", "discordcanary", "telegram",
];

// ------------------------------------------------------------------ browsers

/// Kill all running browsers and messengers (panic-switch step 2). Returns how
/// many processes were signalled.
pub fn kill_browsers_and_messengers(log: &EventLog) -> usize {
    let mut sys = System::new();
    crate::refresh_process_table(&mut sys);
    let mut killed = 0;
    for proc_ in sys.processes().values() {
        let name = proc_.name().to_string_lossy().to_ascii_lowercase();
        let stem = name.strip_suffix(".exe").unwrap_or(&name);
        if BROWSERS_AND_MESSENGERS.contains(&stem)
            && proc_.kill_with(Signal::Kill).unwrap_or_else(|| proc_.kill())
        {
            killed += 1;
        }
    }
    log.action("panic", format!("terminated {killed} browser/messenger process(es)"));
    killed
}

// -------------------------------------------------------------- session lock

/// Candidate session-store paths worth locking during a panic (best effort;
/// only those that exist are touched).
pub fn session_store_paths() -> Vec<PathBuf> {
    let mut v = Vec::new();
    #[cfg(windows)]
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            let a = PathBuf::from(&appdata);
            v.push(a.join(r"discord\Local Storage\leveldb"));
            v.push(a.join(r"Telegram Desktop\tdata"));
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            let h = PathBuf::from(&home);
            v.push(h.join("Library/Application Support/discord/Local Storage/leveldb"));
            v.push(h.join("Library/Application Support/Telegram Desktop/tdata"));
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(home) = std::env::var("HOME") {
            let h = PathBuf::from(&home);
            v.push(h.join(".config/discord/Local Storage/leveldb"));
            v.push(h.join(".local/share/TelegramDesktop/tdata"));
        }
    }
    v.retain(|p| p.exists());
    v
}

/// Make session stores read-only (panic step 3) so nothing can tamper with or
/// replace them while quarantined. This does not stop a process from reading
/// them. Returns how many paths were locked.
pub fn lock_session_files(log: &EventLog) -> usize {
    set_session_readonly(true, log)
}

/// Restore write access to session stores (panic release).
pub fn unlock_session_files(log: &EventLog) -> usize {
    set_session_readonly(false, log)
}

fn set_session_readonly(readonly: bool, log: &EventLog) -> usize {
    let mut n = 0;
    for p in session_store_paths() {
        match set_readonly_recursive(&p, readonly) {
            Ok(c) => {
                n += c;
                log.action(
                    "panic",
                    format!("{} {} ({c} entries)", if readonly { "locked" } else { "unlocked" }, p.display()),
                );
            }
            Err(e) => log.warn("panic", format!("could not set perms on {}: {e}", p.display())),
        }
    }
    n
}

fn set_readonly_recursive(path: &Path, readonly: bool) -> Result<usize> {
    let mut count = 0;
    for entry in walkdir::WalkDir::new(path).into_iter().filter_map(|e| e.ok()) {
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };
        if std::fs::set_permissions(entry.path(), toggled_perms(meta.permissions(), readonly)).is_ok() {
            count += 1;
        }
    }
    if count == 0 {
        return Err(anyhow!("no entries adjusted"));
    }
    Ok(count)
}

/// Remove write access (`readonly`) or give it back. On Unix
/// `Permissions::set_readonly(false)` would make the entry world-writable, so
/// only the owner's write bit is restored there.
fn toggled_perms(mut perms: std::fs::Permissions, readonly: bool) -> std::fs::Permissions {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = perms.mode();
        perms.set_mode(if readonly { mode & !0o222 } else { mode | 0o200 });
    }
    #[cfg(not(unix))]
    perms.set_readonly(readonly);
    perms
}

// -------------------------------------------------------------------- network

/// Drop network connectivity (panic step 1).
pub fn network_release(log: &EventLog) -> Result<()> {
    #[cfg(windows)]
    {
        run("ipconfig", &["/release"], log)
    }
    #[cfg(target_os = "macos")]
    {
        // Power down Wi-Fi; en0 is the usual airport device on Macs.
        run("networksetup", &["-setairportpower", "en0", "off"], log)
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        run("nmcli", &["networking", "off"], log)
    }
}

/// Restore network connectivity (panic release).
pub fn network_restore(log: &EventLog) -> Result<()> {
    #[cfg(windows)]
    {
        run("ipconfig", &["/renew"], log)
    }
    #[cfg(target_os = "macos")]
    {
        run("networksetup", &["-setairportpower", "en0", "on"], log)
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        run("nmcli", &["networking", "on"], log)
    }
}

/// Flush the DNS resolver cache.
pub fn flush_dns(log: &EventLog) -> Result<()> {
    #[cfg(windows)]
    {
        run("ipconfig", &["/flushdns"], log)
    }
    #[cfg(target_os = "macos")]
    {
        run("dscacheutil", &["-flushcache"], log)
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        // No universal command; resolved is common.
        run("resolvectl", &["flush-caches"], log)
    }
}

// ------------------------------------------------------------------- firewall

/// Add outbound-block firewall rules for known C2 ports.
pub fn firewall_block_c2_ports(db: &ThreatDb, log: &EventLog) -> Result<usize> {
    #[cfg(windows)]
    {
        let mut n = 0;
        for port in &db.c2_ports {
            let name = format!("667Shield-Block-{port}");
            let remote = format!("remoteport={port}");
            let ok = run(
                "netsh",
                &[
                    "advfirewall", "firewall", "add", "rule",
                    &format!("name={name}"),
                    "dir=out", "action=block", "protocol=TCP", &remote,
                ],
                log,
            )
            .is_ok();
            if ok {
                n += 1;
            }
        }
        log.action("firewall", format!("added {n} outbound C2 port-block rule(s)"));
        Ok(n)
    }
    #[cfg(not(windows))]
    {
        let _ = (db, log);
        Err(anyhow!(
            "port-level firewall blocking on this platform requires a pf/nftables module (planned); \
             hosts-level C2 null-routing is active in the meantime"
        ))
    }
}

/// Remove the firewall rules added by [`firewall_block_c2_ports`].
pub fn firewall_reset(db: &ThreatDb, log: &EventLog) -> Result<usize> {
    #[cfg(windows)]
    {
        let mut n = 0;
        for port in &db.c2_ports {
            let name = format!("667Shield-Block-{port}");
            if run("netsh", &["advfirewall", "firewall", "delete", "rule", &format!("name={name}")], log).is_ok() {
                n += 1;
            }
        }
        Ok(n)
    }
    #[cfg(not(windows))]
    {
        let _ = (db, log);
        Ok(0)
    }
}

// ------------------------------------------------------------- containment

/// Fully contain a process caught stealing: freeze it so it cannot continue,
/// and cut its internet so anything it already read cannot be sent out. On
/// macOS/Linux the freeze alone stops all transmission; on Windows the
/// per-program firewall block also keeps it offline if it is ever resumed.
/// Returns true if at least one containment action succeeded.
pub fn contain_process(pid: u32, exe_path: Option<&str>, log: &EventLog) -> bool {
    let mut ok = false;
    match suspend_process(pid, log) {
        Ok(()) => ok = true,
        Err(e) => log.info("response", format!("freeze pid {pid}: {e}")),
    }
    if let Some(exe) = exe_path {
        match block_process_network(exe, log) {
            Ok(()) => ok = true,
            Err(e) => log.info("response", format!("per-process net block: {e}")),
        }
    }
    if ok {
        log.action("response", format!("contained pid {pid} — it can no longer send data out"));
    } else {
        log.warn("response", format!("could not contain pid {pid}"));
    }
    ok
}

// -------------------------------------------------------- tree containment

/// What [`contain_tree`] achieved.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub enum Contained {
    /// These processes are frozen: the reader first, then its descendants.
    Frozen(Vec<u32>),
    /// The reader had already exited. What it read may be gone with it.
    AlreadyGone,
    /// The reader could not be frozen and may still be running. `frozen` holds
    /// the descendants that were frozen all the same, never the reader.
    Failed { reason: String, frozen: Vec<u32> },
}

impl Contained {
    /// Every process this left frozen, and so has to be resumed or ended.
    pub fn frozen_pids(&self) -> &[u32] {
        match self {
            Contained::Frozen(pids) | Contained::Failed { frozen: pids, .. } => pids,
            Contained::AlreadyGone => &[],
        }
    }
}

/// How often the process list is read again, looking for children that were
/// started while their siblings were being frozen.
const TREE_PASSES: usize = 3;

/// Freeze a process caught stealing together with everything it started, and
/// cut its program's internet access (unless that program is a shared runtime
/// such as `java`, which other software needs too). Never goes upward, so the
/// launcher or shell that started it keeps running.
///
/// `protected` says which descendants (pid, name, exe) must not be frozen;
/// such a process is skipped with everything below it. It is not asked about
/// `pid` itself. If the reader cannot be frozen, its descendants still are.
///
/// Windows counts suspensions: a process frozen twice is not woken by a single
/// resume. So do not call this for a `pid` that is already frozen, and let
/// `protected` return true for descendants that are.
pub fn contain_tree(
    pid: u32,
    exe: Option<&str>,
    protected: &mut dyn FnMut(u32, &str, Option<&Path>) -> bool,
    log: &EventLog,
) -> Contained {
    contain_tree_with(pid, exe, protected, &mut |pid| suspend_process(pid, log), log)
}

/// [`contain_tree`] with the freezing itself passed in, so that tests can make
/// it fail.
fn contain_tree_with(
    pid: u32,
    exe: Option<&str>,
    protected: &mut dyn FnMut(u32, &str, Option<&Path>) -> bool,
    suspend: &mut dyn FnMut(u32) -> Result<()>,
    log: &EventLog,
) -> Contained {
    if freeze_forbidden(pid) {
        let reason = format!("refusing to freeze pid {pid} (system process or the shield itself)");
        log.warn("response", format!("could not contain: {reason}"));
        return Contained::Failed { reason, frozen: Vec::new() };
    }
    // Windows hands pids out again quickly. (On Unix a process can change its
    // own exe with exec, so a new name there does not mean a new process.)
    let reader = find_process(pid)
        .filter(|now| !cfg!(windows) || same_file_name(exe, now.exe.as_deref()));
    let outcome = match reader {
        None => Contained::AlreadyGone,
        Some(reader) => match suspend(pid) {
            Err(_) if find_process(pid).is_none() => Contained::AlreadyGone,
            result => {
                let mut below = freeze_descendants(pid, &reader, protected, suspend, log);
                match result {
                    Ok(()) => {
                        below.insert(0, pid);
                        Contained::Frozen(below)
                    }
                    Err(e) => Contained::Failed { reason: e.to_string(), frozen: below },
                }
            }
        },
    };
    match &outcome {
        Contained::Frozen(all) => log.action(
            "response",
            format!("contained pid {pid} — frozen together with {} process(es) it started", all.len() - 1),
        ),
        Contained::AlreadyGone => {
            log.warn("response", format!("pid {pid} had exited before it could be frozen"))
        }
        Contained::Failed { reason, frozen } => log.warn(
            "response",
            format!("could not contain pid {pid}: {reason} (froze {} process(es) it started)", frozen.len()),
        ),
    }
    // Last, because netsh is slow. Also useful when the reader is gone: it
    // stops a second run of the program from going online.
    if let Some(exe) = exe {
        if is_shared_runtime(exe) {
            log.info("response", format!("{exe} is shared by many programs — its network is left alone"));
        } else if let Err(e) = block_process_network(exe, log) {
            log.info("response", format!("per-process net block: {e}"));
        }
    }
    outcome
}

/// Freeze what `root` started and return those pids. `root` itself may still be
/// running if it could not be frozen.
fn freeze_descendants(
    root: u32,
    root_stamp: &ProcessStamp,
    protected: &mut dyn FnMut(u32, &str, Option<&Path>) -> bool,
    suspend: &mut dyn FnMut(u32) -> Result<()>,
    log: &EventLog,
) -> Vec<u32> {
    let mut frozen = Vec::new();
    // Keyed with the start time, so a reused pid is judged again.
    let mut spared: HashSet<(u32, u64)> = HashSet::new();
    let mut failed: HashSet<(u32, u64)> = HashSet::new();
    for _ in 0..TREE_PASSES {
        let rows = process_rows();
        // A root that still runs can exit, and its pid can then mean another
        // process with children of its own.
        if !find_process(root).is_some_and(|now| root_stamp.same_start(&now)) {
            break;
        }
        let by_pid: HashMap<u32, &Row> = rows.iter().map(|r| (r.pid, r)).collect();
        let mut stamps: HashMap<u32, ProcessStamp> = HashMap::new();
        let open = unprotected_descendants(root, parent_links(&rows), &mut |pid| {
            let row = by_pid[&pid];
            if frozen.contains(&pid) {
                return false;
            }
            if freeze_forbidden(pid) || spared.contains(&(pid, row.started)) {
                return true;
            }
            // Gone already: nothing to freeze, but its children still count.
            let Some(stamp) = find_process(pid) else {
                return false;
            };
            if protected(pid, &row.name, stamp.exe.as_deref().map(Path::new)) {
                spared.insert((pid, row.started));
                return true;
            }
            stamps.insert(pid, stamp);
            false
        });
        let mut found_new = false;
        for pid in open {
            let key = (pid, by_pid[&pid].started);
            let Some(stamp) = stamps.get(&pid).filter(|_| !failed.contains(&key)) else {
                continue;
            };
            found_new = true;
            // Judging can take a while (signature checks), so make sure the
            // pid is still the process that was judged. If not, the next pass
            // looks at it again.
            if find_process(pid).as_ref() != Some(stamp) {
                continue;
            }
            match suspend(pid) {
                Ok(()) => frozen.push(pid),
                Err(e) => {
                    failed.insert(key);
                    log.warn("response", format!("could not freeze child pid {pid}: {e}"));
                }
            }
        }
        if !found_new {
            break;
        }
    }
    frozen
}

/// One process in a snapshot of the process list.
struct Row {
    pid: u32,
    parent: u32,
    /// Seconds since the epoch; 0 when it could not be read.
    started: u64,
    name: String,
}

fn process_rows() -> Vec<Row> {
    let mut sys = System::new();
    crate::refresh_process_table(&mut sys);
    sys.processes()
        .values()
        // Linux lists threads as well; they are frozen with their process.
        .filter(|p| p.thread_kind().is_none())
        .map(|p| Row {
            pid: p.pid().as_u32(),
            parent: p.parent().map_or(0, |pp| pp.as_u32()),
            started: p.start_time(),
            name: p.name().to_string_lossy().into_owned(),
        })
        .collect()
}

/// The (pid, parent) links that can be true. Windows keeps a dead parent's pid
/// in the child, and that pid may belong to a newer, unrelated process by now:
/// a real parent started no later than its child. Unknown times prove nothing,
/// so those links are dropped too.
fn parent_links(rows: &[Row]) -> Vec<(u32, u32)> {
    let started: HashMap<u32, u64> = rows.iter().map(|r| (r.pid, r.started)).collect();
    rows.iter()
        .filter(|r| started.get(&r.parent).is_some_and(|&p| p != 0 && p <= r.started))
        .map(|r| (r.pid, r.parent))
        .collect()
}

/// Every process below `pid`, nearest first, from (pid, parent) pairs. `pid`
/// itself is never included, not even when the pairs form a cycle.
pub fn descendants(pid: u32, table: &[(u32, u32)]) -> Vec<u32> {
    let mut found = Vec::new();
    let mut seen = HashSet::from([pid]);
    let mut queue = VecDeque::from([pid]);
    while let Some(parent) = queue.pop_front() {
        for &(child, _) in table.iter().filter(|(_, p)| *p == parent) {
            if seen.insert(child) {
                found.push(child);
                queue.push_back(child);
            }
        }
    }
    found
}

/// [`descendants`] without the protected ones and everything below them.
/// `protected` is asked once per process, and never about one that is only
/// reachable through a protected process.
fn unprotected_descendants(
    pid: u32,
    mut links: Vec<(u32, u32)>,
    protected: &mut dyn FnMut(u32) -> bool,
) -> Vec<u32> {
    let mut allowed = HashSet::new();
    loop {
        let found = descendants(pid, &links);
        // `insert` is false for a process that was already asked about.
        match found.iter().copied().find(|&p| allowed.insert(p) && protected(p)) {
            Some(p) => links.retain(|&(child, _)| child != p),
            None => return found,
        }
    }
}

/// Is this program a runtime or system tool that runs other people's code?
/// Blocking its network would break unrelated software, and trusting it would
/// trust every script.
pub fn is_shared_runtime(exe: &str) -> bool {
    const RUNTIMES: &[&str] = &[
        "java", "javaw", "python", "pythonw", "node", "powershell", "pwsh", "cmd", "wscript",
        "cscript", "mshta", "rundll32", "regsvr32",
    ];
    // Language runtimes are also installed as python3.exe or python3.12.exe.
    const VERSIONED: &[&str] = &["java", "javaw", "python", "pythonw", "node", "pwsh"];
    let name = file_name(exe).to_ascii_lowercase();
    let stem = name.strip_suffix(".exe").unwrap_or(&name);
    RUNTIMES.contains(&stem)
        || VERSIONED.iter().filter_map(|r| stem.strip_prefix(r)).any(|version| {
            version.starts_with(|c: char| c.is_ascii_digit())
                && version.chars().all(|c| c.is_ascii_digit() || c == '.')
        })
}

/// Last part of a path in either notation, whatever platform this runs on.
fn file_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// Can both paths name the same program? Only the file name is compared, since
/// one folder can be written in several ways. An unknown path rules nothing out.
pub(crate) fn same_file_name(a: Option<&str>, b: Option<&str>) -> bool {
    match (a.filter(|s| !s.is_empty()), b) {
        (Some(a), Some(b)) => file_name(a).to_lowercase() == file_name(b).to_lowercase(),
        _ => true,
    }
}

// -------------------------------------------------------- process identity

/// Which process a pid stood for at one moment. A pid alone is not enough: the
/// OS gives it to a new process once the old one has exited.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessStamp {
    pub exe: Option<String>,
    /// Start time in the OS's own unit, only good for comparing; 0 if unknown.
    pub started: u64,
}

impl ProcessStamp {
    /// Certainly the same process? Unknown details count as "no".
    pub fn same_as(&self, other: &ProcessStamp) -> bool {
        self.exe.is_some() && self.exe == other.exe && self.same_start(other)
    }

    /// Like [`Self::same_as`] for a process that may have changed its exe.
    fn same_start(&self, other: &ProcessStamp) -> bool {
        // Linux start times are derived from the boot time, which can shift by
        // a second when the clock is corrected.
        let slack = if cfg!(target_os = "linux") { 1 } else { 0 };
        self.started != 0
            && other.started != 0
            && self.started.abs_diff(other.started) <= slack
    }
}

/// The process that has this pid now, or `None` if there is none (an exited
/// process that is only waiting to be cleaned up counts as none).
pub fn find_process(pid: u32) -> Option<ProcessStamp> {
    #[cfg(windows)]
    {
        win::find_process(pid)
    }
    #[cfg(unix)]
    {
        use sysinfo::{Pid, ProcessRefreshKind, ProcessStatus, ProcessesToUpdate, UpdateKind};
        let pid = Pid::from_u32(pid);
        let mut sys = System::new();
        sys.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[pid]),
            true,
            ProcessRefreshKind::nothing().with_exe(UpdateKind::Always),
        );
        let p = sys.process(pid)?;
        if matches!(p.status(), ProcessStatus::Zombie | ProcessStatus::Dead) {
            return None;
        }
        let exe = p.exe().map(|e| e.to_string_lossy().into_owned()).filter(|e| !e.is_empty());
        Some(ProcessStamp { exe, started: p.start_time() })
    }
}

/// What [`kill_if_same`] found at the pid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    Killed,
    /// Nothing has this pid any more.
    Gone,
    /// The pid belongs to another process now, which was left alone.
    Different,
}

/// Kill a process, but only if the pid still means the process in `stamp`.
pub fn kill_if_same(pid: u32, stamp: &ProcessStamp, log: &EventLog) -> Result<Ended> {
    if freeze_forbidden(pid) {
        return Err(anyhow!("refusing to kill pid {pid} (system process or the shield itself)"));
    }
    #[cfg(windows)]
    let ended = win::kill_if_same(pid, stamp)?;
    #[cfg(unix)]
    let ended = match find_process(pid) {
        None => Ended::Gone,
        Some(now) if !stamp.same_as(&now) => Ended::Different,
        Some(_) => {
            run("kill", &["-KILL", &pid.to_string()], log)?;
            Ended::Killed
        }
    };
    if ended == Ended::Killed {
        log.action("response", format!("terminated pid {pid}"));
    }
    Ok(ended)
}

// -------------------------------------------------- per-program network

/// Build a deterministic, filesystem-safe firewall rule name for an exe path.
/// (Used by the Windows firewall path and by tests.)
#[cfg_attr(not(windows), allow(dead_code))]
fn net_rule_name(exe_path: &str) -> String {
    let safe: String = exe_path
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    format!("667Shield-NetBlock-{safe}")
}

/// Block all network traffic for a specific program (by full exe path).
pub fn block_process_network(exe_path: &str, log: &EventLog) -> Result<()> {
    #[cfg(windows)]
    {
        let name = net_rule_name(exe_path);
        // Outbound block (stop exfil) and inbound block (stop reverse shells).
        run("netsh", &["advfirewall", "firewall", "add", "rule", &format!("name={name}"), "dir=out", "action=block", &format!("program={exe_path}"), "enable=yes"], log)?;
        let _ = run("netsh", &["advfirewall", "firewall", "add", "rule", &format!("name={name}"), "dir=in", "action=block", &format!("program={exe_path}"), "enable=yes"], log);
        log.action("response", format!("cut all internet access for {exe_path}"));
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (exe_path, log);
        Err(anyhow!("handled by freeze on this platform (a suspended process transmits nothing)"))
    }
}

/// Restore network access for a program previously blocked.
pub fn unblock_process_network(exe_path: &str, log: &EventLog) -> Result<()> {
    #[cfg(windows)]
    {
        let name = net_rule_name(exe_path);
        run("netsh", &["advfirewall", "firewall", "delete", "rule", &format!("name={name}")], log)?;
        log.action("response", format!("restored internet access for {exe_path}"));
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (exe_path, log);
        Ok(())
    }
}

// ----------------------------------------------------------------------- EDR

/// Is this process running as root (uid 0)? Asked once from `id -u`, so no
/// libc binding is needed.
#[cfg(unix)]
pub fn is_root() -> bool {
    static ROOT: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ROOT.get_or_init(|| {
        Command::new("id")
            .arg("-u")
            .output()
            .map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "0")
            .unwrap_or(false)
    })
}

/// When running as root on someone's behalf (under `sudo`, or as the macOS
/// guard daemon, which is told its user through `SHIELD667_USER`), that user's
/// name. Their browsers and files are the ones to protect, not root's.
#[cfg(unix)]
pub fn guarded_user() -> Option<String> {
    if !is_root() {
        return None;
    }
    ["SHIELD667_USER", "SUDO_USER"]
        .iter()
        .find_map(|k| std::env::var(k).ok().filter(|u| !u.is_empty() && u != "root"))
}

/// Home directory of [`guarded_user`], if there is one.
#[cfg(unix)]
pub fn guarded_user_home() -> Option<PathBuf> {
    user_home(&guarded_user()?)
}

/// A local user's home directory, from the OS user database.
#[cfg(unix)]
pub fn user_home(user: &str) -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        // "NFSHomeDirectory: /Users/name"
        let out = Command::new("/usr/bin/dscl")
            .args([".", "-read", &format!("/Users/{user}"), "NFSHomeDirectory"])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        let dir = text.split_once(':')?.1.trim();
        (!dir.is_empty()).then(|| PathBuf::from(dir))
    }
    #[cfg(not(target_os = "macos"))]
    {
        // "name:x:uid:gid:gecos:/home/name:/bin/sh"
        let out = Command::new("getent").args(["passwd", user]).output().ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        let dir = text.trim().split(':').nth(5)?;
        (!dir.is_empty()).then(|| PathBuf::from(dir))
    }
}

/// PIDs that must never be frozen: the shield itself (it would hang) and the
/// OS's own earliest processes (idle/System on Windows, init and kernel
/// threads on Unix).
fn freeze_forbidden(pid: u32) -> bool {
    pid <= 4 || pid == std::process::id()
}

/// Suspend (freeze) a process without killing it, so e.g. ransomware stops
/// encrypting while it is analysed.
pub fn suspend_process(pid: u32, log: &EventLog) -> Result<()> {
    if freeze_forbidden(pid) {
        return Err(anyhow!("refusing to freeze pid {pid} (system process or the shield itself)"));
    }
    #[cfg(unix)]
    {
        run("kill", &["-STOP", &pid.to_string()], log)?;
        log.action("edr", format!("suspended pid {pid} (SIGSTOP)"));
        Ok(())
    }
    #[cfg(windows)]
    {
        win::set_suspended(pid, true)?;
        log.action("edr", format!("suspended pid {pid} (NtSuspendProcess)"));
        Ok(())
    }
}

/// Resume a previously suspended process.
pub fn resume_process(pid: u32, log: &EventLog) -> Result<()> {
    #[cfg(unix)]
    {
        run("kill", &["-CONT", &pid.to_string()], log)?;
        log.action("edr", format!("resumed pid {pid} (SIGCONT)"));
        Ok(())
    }
    #[cfg(windows)]
    {
        win::set_suspended(pid, false)?;
        log.action("edr", format!("resumed pid {pid} (NtResumeProcess)"));
        Ok(())
    }
}

#[cfg(windows)]
mod win {
    use super::{Ended, ProcessStamp};
    use anyhow::{anyhow, Result};
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_INVALID_PARAMETER, FILETIME, HANDLE, STILL_ACTIVE,
    };
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, GetProcessTimes, OpenProcess, QueryFullProcessImageNameW,
        TerminateProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SUSPEND_RESUME,
        PROCESS_TERMINATE,
    };

    // Not in the public SDK headers but stable since NT 5; it suspends every
    // thread of a process in one call, as Process Explorer and Resource
    // Monitor do. Resolved from ntdll at load time, no import library needed.
    #[link(name = "ntdll.dll", kind = "raw-dylib", modifiers = "+verbatim")]
    extern "system" {
        fn NtSuspendProcess(process: HANDLE) -> i32;
        fn NtResumeProcess(process: HANDLE) -> i32;
    }

    pub fn set_suspended(pid: u32, suspend: bool) -> Result<()> {
        // SAFETY: plain Win32/NT calls on a handle we opened and always close.
        unsafe {
            let h = OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid);
            if h.is_null() {
                return Err(anyhow!(
                    "cannot open pid {pid}: {} (already gone, or needs administrator?)",
                    std::io::Error::last_os_error()
                ));
            }
            let status = if suspend { NtSuspendProcess(h) } else { NtResumeProcess(h) };
            CloseHandle(h);
            if status < 0 {
                Err(anyhow!("{} pid {pid} failed (NTSTATUS {status:#010x})", if suspend { "suspend" } else { "resume" }))
            } else {
                Ok(())
            }
        }
    }

    pub fn find_process(pid: u32) -> Option<ProcessStamp> {
        // SAFETY: the handle is ours, checked for null and closed below.
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                // Only this error means "no such pid"; any other one means the
                // process exists but may not be looked at.
                return (GetLastError() != ERROR_INVALID_PARAMETER)
                    .then_some(ProcessStamp { exe: None, started: 0 });
            }
            let found = stamp(h);
            CloseHandle(h);
            found
        }
    }

    pub fn kill_if_same(pid: u32, expected: &ProcessStamp) -> Result<Ended> {
        // SAFETY: as above. The pid cannot be reused while the handle is open,
        // so the process that is checked is the one that is killed.
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE, 0, pid);
            if h.is_null() {
                let err = std::io::Error::last_os_error();
                return match find_process(pid) {
                    None => Ok(Ended::Gone),
                    Some(now) if !expected.same_as(&now) => Ok(Ended::Different),
                    Some(_) => Err(anyhow!("cannot open pid {pid}: {err}")),
                };
            }
            let result = match stamp(h) {
                None => Ok(Ended::Gone),
                Some(now) if !expected.same_as(&now) => Ok(Ended::Different),
                Some(_) if TerminateProcess(h, 1) != 0 => Ok(Ended::Killed),
                Some(_) => Err(anyhow!("cannot terminate pid {pid}: {}", std::io::Error::last_os_error())),
            };
            CloseHandle(h);
            result
        }
    }

    /// Identity of an open process, or `None` once it has exited (its pid
    /// lives on while someone holds a handle).
    ///
    /// # Safety
    /// `h` must be a valid process handle with query access.
    unsafe fn stamp(h: HANDLE) -> Option<ProcessStamp> {
        let mut code = 0u32;
        if GetExitCodeProcess(h, &mut code) != 0 && code != STILL_ACTIVE as u32 {
            return None;
        }
        let zero = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
        let started = if GetProcessTimes(h, &mut created, &mut exited, &mut kernel, &mut user) != 0 {
            (created.dwHighDateTime as u64) << 32 | created.dwLowDateTime as u64
        } else {
            0
        };
        let mut buf = vec![0u16; 32 * 1024];
        let mut len = buf.len() as u32;
        let exe = (QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) != 0 && len > 0)
            .then(|| String::from_utf16_lossy(&buf[..len as usize]));
        Some(ProcessStamp { exe, started })
    }
}

// --------------------------------------------------------------------- helper

/// Run a system command, logging the invocation and surfacing non-zero exits.
fn run(cmd: &str, args: &[&str], log: &EventLog) -> Result<()> {
    log.info("platform", format!("$ {cmd} {}", args.join(" ")));
    let out = Command::new(cmd)
        .args(args)
        .output()
        .map_err(|e| anyhow!("failed to launch {cmd}: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        Err(anyhow!("{cmd} exited with {}: {}", out.status, stderr.trim()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn net_rule_name_is_safe_and_deterministic() {
        let a = net_rule_name(r"C:\Users\x\AppData\Local\Temp\stealer.exe");
        let b = net_rule_name(r"C:\Users\x\AppData\Local\Temp\stealer.exe");
        assert_eq!(a, b, "same path must map to same rule name");
        assert!(a.starts_with("667Shield-NetBlock-"));
        assert!(a.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
    }

    #[test]
    fn never_freezes_self_or_system_processes() {
        let log = EventLog::new(false);
        for pid in [0, 1, 4, std::process::id()] {
            assert!(suspend_process(pid, &log).is_err(), "pid {pid} must be refused");
        }
    }

    #[test]
    fn descendants_follow_the_tree_down_and_survive_cycles() {
        assert_eq!(descendants(1, &[(2, 1), (3, 2), (4, 9), (1, 3)]), [2, 3]);
        assert!(descendants(7, &[(7, 7), (2, 1)]).is_empty());
    }

    #[test]
    fn shared_runtimes_are_recognised_by_file_name() {
        for exe in [r"C:\x\JAVAW.EXE", "C:/x/python.exe", "/usr/bin/node", "powershell.exe", "rundll32",
            "python3.exe", r"C:\Py\Python3.12.exe", "pythonw3.exe", "python3.12", "node22.exe", "java8.exe"] {
            assert!(is_shared_runtime(exe), "{exe}");
        }
        for exe in ["CoolGame.exe", r"C:\java\CoolGame.exe", "java.exe.exe", "",
            "nodepad.exe", "javascript-tool.exe", "python3-helper.exe", "python3.12.game.exe", "cmd1.exe", "rundll.exe"] {
            assert!(!is_shared_runtime(exe), "{exe}");
        }
    }

    fn row(pid: u32, parent: u32, started: u64) -> Row {
        Row { pid, parent, started, name: format!("p{pid}") }
    }

    #[test]
    fn a_reused_parent_pid_is_not_a_parent() {
        // 20 started before "its parent" 10 did, so 10 is a newer process that
        // got the real parent's old pid. 40's start time is unknown.
        let rows = [row(10, 1, 500), row(20, 10, 400), row(30, 10, 500), row(40, 10, 0), row(50, 99, 600)];
        assert_eq!(parent_links(&rows), [(30, 10)]);
    }

    #[test]
    fn a_protected_process_shields_everything_below_it() {
        let links = [(2, 1), (3, 2), (4, 3), (5, 1)];
        let mut asked = Vec::new();
        let open = unprotected_descendants(1, links.to_vec(), &mut |pid| {
            asked.push(pid);
            pid == 2
        });
        assert_eq!(open, [5]);
        assert!(!asked.contains(&3) && !asked.contains(&4), "asked about {asked:?}");
    }

    #[test]
    fn the_shield_is_never_contained() {
        let log = EventLog::new(false);
        let out = contain_tree(std::process::id(), None, &mut |_, _, _| false, &log);
        assert!(matches!(out, Contained::Failed { .. }), "{out:?}");
    }

    /// A process this test started, with one child of its own. Always resumed
    /// and killed at the end, also when an assertion fails.
    struct Tree {
        root: std::process::Child,
        frozen: Vec<u32>,
        below: Vec<u32>,
    }

    impl Tree {
        fn start() -> Self {
            #[cfg(unix)]
            let mut cmd = Command::new("/bin/sh");
            #[cfg(unix)]
            cmd.args(["-c", "sleep 60 & wait"]);
            #[cfg(windows)]
            let mut cmd = Command::new("cmd.exe");
            #[cfg(windows)]
            cmd.args(["/c", "ping -n 60 127.0.0.1"]);
            let root = cmd.stdout(std::process::Stdio::null()).spawn().unwrap();
            let mut tree = Tree { root, frozen: Vec::new(), below: Vec::new() };
            for _ in 0..100 {
                tree.below = descendants(tree.root.id(), &parent_links(&process_rows()));
                if !tree.below.is_empty() {
                    return tree;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            panic!("the child process never appeared");
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let log = EventLog::new(false);
            for pid in &self.frozen {
                let _ = resume_process(*pid, &log);
            }
            for pid in &self.below {
                if let Some(stamp) = find_process(*pid) {
                    let _ = kill_if_same(*pid, &stamp, &log);
                }
            }
            let _ = self.root.kill();
            let _ = self.root.wait();
        }
    }

    #[test]
    fn contains_the_reader_and_its_child() {
        let log = EventLog::new(false);
        let mut tree = Tree::start();
        let pid = tree.root.id();
        let out = contain_tree(pid, None, &mut |_, _, _| false, &log);
        let Contained::Frozen(frozen) = out else { panic!("{out:?}") };
        tree.frozen = frozen.clone();
        assert_eq!(frozen[0], pid, "the reader is frozen first");
        assert!(tree.below.iter().all(|p| frozen.contains(p)), "{frozen:?} lacks {:?}", tree.below);
        assert!(log.snapshot().iter().any(|e| e.message.contains(&format!("contained pid {pid}"))));
        #[cfg(unix)]
        for p in &frozen {
            let ps = Command::new("ps").args(["-o", "state=", "-p", &p.to_string()]).output().unwrap();
            assert!(String::from_utf8_lossy(&ps.stdout).trim().starts_with('T'), "pid {p} still runs");
        }
    }

    #[test]
    fn a_protected_child_keeps_running() {
        let log = EventLog::new(false);
        let mut tree = Tree::start();
        let pid = tree.root.id();
        let out = contain_tree(pid, None, &mut |_, _, _| true, &log);
        if let Contained::Frozen(f) = &out {
            tree.frozen = f.clone();
        }
        assert_eq!(out, Contained::Frozen(vec![pid]));
    }

    #[test]
    fn children_are_frozen_even_if_the_reader_cannot_be() {
        let log = EventLog::new(false);
        let mut tree = Tree::start();
        let pid = tree.root.id();
        let mut refuse_reader = |p: u32| if p == pid { Err(anyhow!("access denied")) } else { suspend_process(p, &log) };
        let out = contain_tree_with(pid, None, &mut |_, _, _| false, &mut refuse_reader, &log);
        tree.frozen = out.frozen_pids().to_vec();
        let Contained::Failed { reason, frozen } = &out else { panic!("{out:?}") };
        assert!(reason.contains("access denied"));
        assert!(!frozen.contains(&pid));
        assert!(!tree.below.is_empty() && tree.below.iter().all(|p| frozen.contains(p)), "{frozen:?}");
        assert!(!log.snapshot().iter().any(|e| e.message.contains("contained pid")), "the reader still runs");

        // Protection holds here too.
        let mut never = |_: u32| Err(anyhow!("access denied"));
        let out = contain_tree_with(pid, None, &mut |_, _, _| true, &mut never, &log);
        assert!(out.frozen_pids().is_empty());
    }

    #[test]
    fn a_reader_that_exited_is_reported_as_gone() {
        let log = EventLog::new(false);
        let mut tree = Tree::start();
        let pid = tree.root.id();
        // Killed but not waited for: a zombie on Unix, an exited process with
        // an open handle on Windows. Neither may count as frozen.
        tree.root.kill().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert_eq!(contain_tree(pid, None, &mut |_, _, _| false, &log), Contained::AlreadyGone);
        assert!(!log.snapshot().iter().any(|e| e.message.contains("contained pid")));
    }

    #[test]
    fn kill_refuses_a_different_process() {
        let log = EventLog::new(false);
        let mut tree = Tree::start();
        let pid = tree.root.id();
        let real = find_process(pid).unwrap();
        let other_exe = ProcessStamp { exe: Some("/other/program".into()), ..real.clone() };
        let other_start = ProcessStamp { started: real.started + 100_000_000, ..real.clone() };
        for stamp in [other_exe, other_start] {
            assert_eq!(kill_if_same(pid, &stamp, &log).unwrap(), Ended::Different);
        }
        assert!(tree.root.try_wait().unwrap().is_none(), "must still be running");
        assert_eq!(kill_if_same(pid, &real, &log).unwrap(), Ended::Killed);
        tree.root.wait().unwrap();
        assert_eq!(kill_if_same(pid, &real, &log).unwrap(), Ended::Gone);
    }

    #[test]
    fn session_paths_do_not_panic() {
        // Just exercising path construction; most won't exist in CI.
        let _ = session_store_paths();
    }

    #[test]
    fn readonly_roundtrip_on_tempdir() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("sess.dat");
        std::fs::write(&f, b"token").unwrap();

        let n = set_readonly_recursive(dir.path(), true).unwrap();
        assert!(n >= 1);
        let md = std::fs::metadata(&f).unwrap();
        assert!(md.permissions().readonly());

        set_readonly_recursive(dir.path(), false).unwrap();
        let md = std::fs::metadata(&f).unwrap();
        assert!(!md.permissions().readonly());
    }

    #[cfg(unix)]
    #[test]
    fn unlock_never_grants_group_or_world_write() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("sess.dat");
        std::fs::write(&f, b"token").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();

        set_readonly_recursive(dir.path(), true).unwrap();
        assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o400);

        set_readonly_recursive(dir.path(), false).unwrap();
        for p in [dir.path(), f.as_path()] {
            let mode = std::fs::metadata(p).unwrap().permissions().mode();
            assert_eq!(mode & 0o022, 0, "{} must not be group/world-writable", p.display());
        }
        assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
    }
}
