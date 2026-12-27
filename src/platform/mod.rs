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
    /// `frozen` holds what it had started and could still be frozen.
    AlreadyGone { frozen: Vec<u32> },
    /// The reader could not be frozen and may still be running. `frozen` holds
    /// the descendants that were frozen all the same, never the reader.
    Failed { reason: String, frozen: Vec<u32> },
}

impl Contained {
    /// Every process this left frozen, and so has to be resumed or ended.
    pub fn frozen_pids(&self) -> &[u32] {
        match self {
            Contained::Frozen(pids)
            | Contained::AlreadyGone { frozen: pids }
            | Contained::Failed { frozen: pids, .. } => pids,
        }
    }
}

/// An outcome with the identity of every process it is about, taken while they
/// were being frozen: later on, a pid alone could mean another process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Containment {
    pub outcome: Contained,
    /// The frozen processes, and the reader (first) if it could not be frozen.
    pub processes: Vec<(u32, ProcessStamp)>,
}

/// How often the process list is read again, looking for children that were
/// started while their siblings were being frozen.
const TREE_PASSES: usize = 3;

/// Children of a reader that has exited are followed if they started at most
/// this long ago.
const ORPHAN_SECS: u64 = 60;

/// Freeze a process caught stealing together with everything it started, and
/// cut its program's internet access (unless that program is a shared runtime
/// such as `java`, which other software needs too). Never goes upward, so the
/// launcher or shell that started it keeps running.
///
/// `started` is the reader's start time as [`find_process`] gave it when the
/// read was noticed (see [`ProcessStamp::started`] for the unit). If the pid
/// has another start time now, the reader is gone. Without it, whatever has the
/// pid is taken to be the reader. `exe` is only used to block its network.
///
/// `protected` says which descendants (pid, name, exe) must not be frozen;
/// such a process is skipped with everything below it. It is not asked about
/// `pid` itself. If the reader cannot be frozen, or has already exited, its
/// descendants still are.
///
/// Windows counts suspensions: a process frozen twice is not woken by a single
/// resume. So do not call this for a `pid` that is already frozen, and let
/// `protected` return true for descendants that are.
pub fn contain_tree(
    pid: u32,
    exe: Option<&str>,
    started: Option<u64>,
    protected: &mut dyn FnMut(u32, &str, Option<&Path>) -> bool,
    log: &EventLog,
) -> Containment {
    let done = contain_tree_with(&RealOs { log }, pid, started, protected, log);
    // Last, because netsh is slow. Also useful when the reader is gone: it
    // stops a second run of the program from going online.
    if let Some(exe) = exe.filter(|_| !freeze_forbidden(pid)) {
        if is_shared_runtime(exe) {
            log.info("response", format!("{exe} is shared by many programs — its network is left alone"));
        } else if let Err(e) = block_process_network(exe, log) {
            log.info("response", format!("per-process net block: {e}"));
        }
    }
    done
}

/// What containment needs from the OS. Tests act out races with a made-up one.
trait Os {
    fn rows(&self) -> Vec<Row>;
    fn find(&self, pid: u32) -> Option<ProcessStamp>;
    fn suspend(&self, pid: u32) -> Result<()>;
    fn resume(&self, pid: u32);
    /// The current time, in the unit of [`ProcessStamp::started`].
    fn now(&self) -> u64;
}

struct RealOs<'a> {
    log: &'a EventLog,
}

impl Os for RealOs<'_> {
    fn rows(&self) -> Vec<Row> {
        process_rows()
    }
    fn find(&self, pid: u32) -> Option<ProcessStamp> {
        find_process(pid)
    }
    fn suspend(&self, pid: u32) -> Result<()> {
        suspend_process(pid, self.log)
    }
    fn resume(&self, pid: u32) {
        if let Err(e) = resume_process(pid, self.log) {
            self.log.warn("response", format!("could not resume pid {pid}: {e}"));
        }
    }
    fn now(&self) -> u64 {
        start_time_now()
    }
}

/// The process whose descendants are being frozen.
enum Root {
    /// It exists, frozen or not.
    Alive(ProcessStamp),
    /// It has exited; `started` is its start time if that was known.
    Exited { started: Option<u64> },
}

fn contain_tree_with(
    os: &dyn Os,
    pid: u32,
    started: Option<u64>,
    protected: &mut dyn FnMut(u32, &str, Option<&Path>) -> bool,
    log: &EventLog,
) -> Containment {
    if freeze_forbidden(pid) {
        let reason = format!("refusing to freeze pid {pid} (system process or the shield itself)");
        log.warn("response", format!("could not contain: {reason}"));
        return Containment { outcome: Contained::Failed { reason, frozen: Vec::new() }, processes: Vec::new() };
    }
    let since = os.now().saturating_sub(ORPHAN_SECS * TICKS_PER_SEC);
    let started = started.filter(|&s| s != 0);
    let mut root = match os.find(pid) {
        // The start time decides, not the exe: a program can rename its own.
        Some(now) if started.is_none_or(|s| now.started == 0 || same_time(s, now.started)) => Root::Alive(now),
        _ => Root::Exited { started },
    };

    let mut processes = Vec::new();
    let mut failure = None;
    if let Root::Alive(reader) = &root {
        match freeze_verified(os, pid, reader) {
            Freeze::Done(stamp) => processes.push((pid, stamp)),
            Freeze::Gone => root = exited(reader),
            Freeze::Failed(e) => failure = Some((e.to_string(), reader.clone())),
        }
    }
    let below = freeze_descendants(os, pid, &mut root, since, protected, log);
    let children: Vec<u32> = below.iter().map(|(p, _)| *p).collect();

    let outcome = if !processes.is_empty() {
        log.action(
            "response",
            format!("contained pid {pid} — frozen together with {} process(es) it started", children.len()),
        );
        Contained::Frozen(std::iter::once(pid).chain(children).collect())
    } else if let (Some((reason, reader)), Root::Alive(_)) = (failure, &root) {
        log.warn(
            "response",
            format!("could not contain pid {pid}: {reason} (froze {} process(es) it started)", children.len()),
        );
        processes.push((pid, reader));
        Contained::Failed { reason, frozen: children }
    } else {
        log.warn(
            "response",
            format!("pid {pid} had exited before it could be frozen (froze {} process(es) it started)", children.len()),
        );
        Contained::AlreadyGone { frozen: children }
    };
    processes.extend(below);
    Containment { outcome, processes }
}

fn exited(was: &ProcessStamp) -> Root {
    Root::Exited { started: Some(was.started).filter(|&s| s != 0) }
}

enum Freeze {
    /// Frozen, with its identity read while frozen.
    Done(ProcessStamp),
    /// The expected process no longer exists.
    Gone,
    Failed(anyhow::Error),
}

/// Freeze `pid` and make sure it was `expected` that got frozen. A frozen
/// process cannot exit, so once checked its pid cannot change hands.
fn freeze_verified(os: &dyn Os, pid: u32, expected: &ProcessStamp) -> Freeze {
    let result = os.suspend(pid);
    let now = os.find(pid);
    let same = now.as_ref().is_some_and(|now| expected.unchanged(now));
    match (result, now) {
        (Ok(()), Some(now)) if same => Freeze::Done(now),
        (Ok(()), Some(_)) => {
            os.resume(pid);
            Freeze::Gone
        }
        (Err(e), Some(_)) if same => Freeze::Failed(e),
        _ => Freeze::Gone,
    }
}

/// Freeze what `pid` started and return those processes. `root` becomes
/// [`Root::Exited`] if the process turns out to be gone meanwhile.
fn freeze_descendants(
    os: &dyn Os,
    pid: u32,
    root: &mut Root,
    since: u64,
    protected: &mut dyn FnMut(u32, &str, Option<&Path>) -> bool,
    log: &EventLog,
) -> Vec<(u32, ProcessStamp)> {
    let mut frozen: Vec<(u32, ProcessStamp)> = Vec::new();
    // Keyed with the start time, so a reused pid is judged again.
    let mut spared: HashSet<(u32, u64)> = HashSet::new();
    let mut failed: HashSet<(u32, u64)> = HashSet::new();
    for _ in 0..TREE_PASSES {
        let rows = os.rows();
        let holder = os.find(pid);
        if let Root::Alive(stamp) = &*root {
            if !holder.as_ref().is_some_and(|now| stamp.unchanged(now)) {
                *root = exited(stamp);
            }
        }
        let links = links_from(pid, root, holder.map(|h| h.started), since, &rows);
        let started: HashMap<u32, u64> = rows.iter().map(|r| (r.pid, r.started)).collect();
        let key = |pid: u32| (pid, started[&pid]);
        let mut again = false;

        // Identify every candidate now, while the list is fresh: judging them
        // can take long (signature checks), and pids can change hands.
        let mut stamps: HashMap<u32, ProcessStamp> = HashMap::new();
        for child in descendants(pid, &links) {
            if frozen.iter().any(|(p, _)| *p == child) || failed.contains(&key(child)) {
                continue;
            }
            match os.find(child) {
                Some(now) if same_time(now.started, started[&child]) => {
                    stamps.insert(child, now);
                }
                // Another process already; the next pass sees its real parent.
                Some(_) => again = true,
                None => {}
            }
        }

        let names: HashMap<u32, &str> = rows.iter().map(|r| (r.pid, r.name.as_str())).collect();
        let open = unprotected_descendants(pid, links, &mut |child| {
            if freeze_forbidden(child) || spared.contains(&key(child)) {
                return true;
            }
            // Without a stamp there is nothing to freeze here (frozen, gone or
            // replaced), but what it had started still counts.
            let Some(stamp) = stamps.get(&child) else {
                return false;
            };
            let spare = protected(child, names[&child], stamp.exe.as_deref().map(Path::new));
            if spare {
                spared.insert(key(child));
            }
            spare
        });
        for child in open {
            let Some(judged) = stamps.get(&child) else {
                continue;
            };
            again = true;
            // On Unix exec may have turned it into another program since it was
            // judged; then the next pass judges it again.
            let current = os.find(child);
            if !current.is_some_and(|now| judged.unchanged(&now) && (cfg!(windows) || judged.exe == now.exe)) {
                continue;
            }
            match freeze_verified(os, child, judged) {
                Freeze::Done(stamp) => frozen.push((child, stamp)),
                Freeze::Gone => {}
                Freeze::Failed(e) => {
                    failed.insert(key(child));
                    log.warn("response", format!("could not freeze child pid {child}: {e}"));
                }
            }
        }
        if !again {
            break;
        }
    }
    frozen
}

/// One process in a snapshot of the process list.
struct Row {
    pid: u32,
    parent: u32,
    /// See [`ProcessStamp::started`].
    started: u64,
    name: String,
}

fn process_rows() -> Vec<Row> {
    #[cfg(windows)]
    {
        win::process_rows()
    }
    #[cfg(unix)]
    {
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
}

/// The (pid, parent) links that can be true. Windows keeps a dead parent's pid
/// in the child, and that pid may belong to a newer, unrelated process by now:
/// a real parent started no later than its child. Unknown times prove nothing,
/// so those links are dropped.
///
/// Direct children of `pid` depend on `root`:
/// * alive: the same rule, but if its start time cannot be read they are all
///   accepted, or hiding it would be a way out;
/// * exited: only children started after `since`, not before the reader itself,
///   and before `holder` (the start time of whatever has the pid now, whose own
///   children are none of our business).
fn links_from(pid: u32, root: &Root, holder: Option<u64>, since: u64, rows: &[Row]) -> Vec<(u32, u32)> {
    let started: HashMap<u32, u64> = rows.iter().map(|r| (r.pid, r.started)).collect();
    let known = |r: &Row| r.started != 0;
    rows.iter()
        .filter(|r| match root {
            _ if r.parent != pid => {
                known(r) && started.get(&r.parent).is_some_and(|&p| p != 0 && p <= r.started)
            }
            Root::Alive(now) => now.started == 0 || known(r) && now.started <= r.started + START_SLACK,
            Root::Exited { started } => {
                known(r)
                    && r.started >= since
                    && started.is_none_or(|s| s <= r.started + START_SLACK)
                    && holder.is_none_or(|h| r.started < h)
            }
        })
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

// -------------------------------------------------------- process identity

/// [`ProcessStamp::started`] counts this many per second.
#[cfg(windows)]
const TICKS_PER_SEC: u64 = 10_000_000;
#[cfg(unix)]
const TICKS_PER_SEC: u64 = 1;

/// Start times this far apart can still mean the same process. Linux ones are
/// derived from the boot time, which shifts by a second when the clock is
/// corrected. On Windows (1 ms) it only allows for rounding between two system
/// calls; no pid is given out again that quickly.
const START_SLACK: u64 = if cfg!(target_os = "linux") {
    1
} else if cfg!(windows) {
    10_000
} else {
    0
};

/// Do two start times fit the same process? Two unknown ones do: a process
/// whose start time cannot be read stays that way.
fn same_time(a: u64, b: u64) -> bool {
    (a == 0) == (b == 0) && a.abs_diff(b) <= START_SLACK
}

/// The current time, in the unit of [`ProcessStamp::started`].
fn start_time_now() -> u64 {
    let since_1970 = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    let ticks = (since_1970.as_nanos() * TICKS_PER_SEC as u128 / 1_000_000_000) as u64;
    // Windows counts from 1601.
    ticks + if cfg!(windows) { 11_644_473_600 * TICKS_PER_SEC } else { 0 }
}

/// Which process a pid stood for at one moment. A pid alone is not enough: the
/// OS gives it to a new process once the old one has exited.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessStamp {
    pub exe: Option<String>,
    /// Start time: 100 ns steps since 1601 (`FILETIME`) on Windows, seconds
    /// since 1970 elsewhere. 0 if it could not be read.
    pub started: u64,
}

impl ProcessStamp {
    /// Certainly the same process, so that it may be killed? The start time
    /// decides. Outside Windows it is only known to the second, so the exe has
    /// to agree as well; on Windows a program may have renamed its exe.
    pub fn same_as(&self, other: &ProcessStamp) -> bool {
        self.started != 0
            && same_time(self.started, other.started)
            && (cfg!(windows) || self.exe.is_some() && self.exe == other.exe)
    }

    /// Did this process start at `started`?
    pub(crate) fn started_at(&self, started: u64) -> bool {
        same_time(self.started, started)
    }

    /// No sign of being another process: enough to freeze or resume it.
    pub(crate) fn unchanged(&self, other: &ProcessStamp) -> bool {
        same_time(self.started, other.started)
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

/// Does this process run with administrator rights?
#[cfg(windows)]
pub fn is_elevated() -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let mut token = std::ptr::null_mut();
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut size = std::mem::size_of::<TOKEN_ELEVATION>() as u32;
    // SAFETY: every pointer is to a live local; the token is closed once.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let ok = GetTokenInformation(token, TokenElevation, (&raw mut elevation).cast(), size, &mut size);
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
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
    use super::{Ended, ProcessStamp, Row};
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
        fn NtQuerySystemInformation(class: i32, info: *mut core::ffi::c_void, len: u32, needed: *mut u32) -> i32;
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

    /// One entry of `NtQuerySystemInformation(SystemProcessInformation)`, up to
    /// the fields used here. The layout has not changed since Vista.
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ProcessEntry {
        next: u32,
        _threads: u32,
        _private_set: i64,
        _hard_faults: u32,
        _threads_peak: u32,
        _cycles: u64,
        created: i64,
        _user: i64,
        _kernel: i64,
        /// In bytes.
        name_len: u16,
        _name_max: u16,
        name: *const u16,
        _priority: i32,
        pid: usize,
        parent: usize,
    }

    /// Every process with its parent and exact start time. Unlike opening each
    /// process, this also works for those that deny access.
    pub fn process_rows() -> Vec<Row> {
        const SYSTEM_PROCESS_INFORMATION: i32 = 5;
        const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;
        let mut buf: Vec<u64> = vec![0; 64 * 1024];
        loop {
            let size = buf.len() * 8;
            let mut needed = 0u32;
            // SAFETY: the buffer is writable and `size` bytes long.
            let status = unsafe {
                NtQuerySystemInformation(SYSTEM_PROCESS_INFORMATION, buf.as_mut_ptr().cast(), size as u32, &mut needed)
            };
            // More may start until the next try, hence the spare room.
            if status == STATUS_INFO_LENGTH_MISMATCH && size < 64 << 20 {
                buf.resize((size.max(needed as usize) + 64 * 1024) / 4, 0);
                continue;
            }
            if status < 0 {
                return Vec::new();
            }
            break;
        }
        let mut rows = Vec::new();
        let (mut at, end) = (0usize, buf.len() * 8);
        while at + std::mem::size_of::<ProcessEntry>() <= end {
            // SAFETY: in bounds (checked above); the kernel filled the buffer,
            // and each name points into it.
            let (entry, name) = unsafe {
                let entry: ProcessEntry = buf.as_ptr().cast::<u8>().add(at).cast::<ProcessEntry>().read_unaligned();
                let name = if entry.name.is_null() {
                    String::new()
                } else {
                    String::from_utf16_lossy(std::slice::from_raw_parts(entry.name, entry.name_len as usize / 2))
                };
                (entry, name)
            };
            rows.push(Row {
                pid: entry.pid as u32,
                parent: entry.parent as u32,
                started: entry.created.max(0) as u64,
                name,
            });
            if entry.next == 0 {
                break;
            }
            at += entry.next as usize;
        }
        rows
    }

    pub fn find_process(pid: u32) -> Option<ProcessStamp> {
        // SAFETY: the handle is ours, checked for null and closed below.
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                // Only this error means "no such pid"; any other one means the
                // process exists but may not be looked at.
                if GetLastError() == ERROR_INVALID_PARAMETER {
                    return None;
                }
                // The process list still tells when it started.
                let rows = process_rows();
                let started = match rows.iter().find(|r| r.pid == pid) {
                    Some(row) => row.started,
                    None if rows.is_empty() => 0,
                    None => return None,
                };
                return Some(ProcessStamp { exe: None, started });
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

/// Resolve built-in tools independently of the executable directory and PATH.
/// An embedded NUL forces CreateProcess to fail even if the lookup failed.
#[cfg(windows)]
pub fn system_tool(name: &str) -> PathBuf {
    use windows_sys::Win32::UI::Shell::FOLDERID_System;
    let base = PathBuf::from(crate::browser_shield::known_folder(&FOLDERID_System));
    if !base.is_absolute() || !Path::new(name).components().all(|c| matches!(c, std::path::Component::Normal(_))) {
        return PathBuf::from("\0");
    }
    base.join(name).with_extension("exe")
}

#[cfg(windows)]
#[test]
fn system_tools_are_absolute_and_cannot_escape() {
    assert!(system_tool("netsh").is_absolute());
    assert!(system_tool(r"WindowsPowerShell\v1.0\powershell").is_file());
    assert_eq!(system_tool(r"..\foo"), PathBuf::from("\0"));
    assert_eq!(system_tool(r"C:\foo"), PathBuf::from("\0"));
}

/// Run a system command, logging the invocation and surfacing non-zero exits.
fn run(cmd: &str, args: &[&str], log: &EventLog) -> Result<()> {
    log.info("platform", format!("$ {cmd} {}", args.join(" ")));
    #[cfg(windows)]
    let program = system_tool(cmd);
    #[cfg(not(windows))]
    let program = cmd;
    let out = Command::new(program)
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
    use std::cell::RefCell;
    use std::collections::BTreeMap;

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

    fn stamp(started: u64) -> ProcessStamp {
        ProcessStamp { exe: Some("x".into()), started }
    }

    /// Two seconds: far enough apart that no platform takes one for the other.
    const STEP: u64 = 2 * TICKS_PER_SEC;

    #[test]
    fn a_reused_parent_pid_is_not_a_parent() {
        // 20 started before "its parent" 10 did, so 10 is a newer process that
        // got the real parent's old pid. 40's start time is unknown.
        let rows = [
            row(10, 1, 5 * STEP), row(20, 10, 4 * STEP), row(30, 10, 5 * STEP), row(40, 10, 0),
            row(50, 99, 6 * STEP), row(60, 30, 4 * STEP), row(70, 30, 6 * STEP),
        ];
        let links = links_from(10, &Root::Alive(stamp(5 * STEP)), None, 0, &rows);
        assert_eq!(links, [(30, 10), (70, 30)]);
    }

    #[test]
    fn an_unreadable_root_keeps_its_direct_children_only() {
        let rows = [
            row(10, 1, 0), row(20, 10, 4 * STEP), row(30, 20, 5 * STEP), row(40, 20, 3 * STEP),
            row(50, 1, 0), row(60, 50, 5 * STEP),
        ];
        let links = links_from(10, &Root::Alive(ProcessStamp { exe: None, started: 0 }), None, 0, &rows);
        assert_eq!(links, [(20, 10), (30, 20)]);
    }

    #[test]
    fn only_recent_children_of_an_exited_reader_are_followed() {
        let rows = [
            row(20, 10, 50 * STEP), // child of an earlier owner of pid 10
            row(30, 10, 110 * STEP),
            row(40, 30, 111 * STEP),
            row(50, 10, 130 * STEP), // child of the new owner
            row(60, 10, 0),
            row(70, 11, 110 * STEP),
        ];
        let exited = |started| Root::Exited { started };
        let since = 100 * STEP;
        assert_eq!(links_from(10, &exited(None), Some(120 * STEP), since, &rows), [(30, 10), (40, 30)]);
        assert_eq!(links_from(10, &exited(None), None, since, &rows), [(30, 10), (40, 30), (50, 10)]);
        // Older than the reader itself: not its child, however recent.
        assert_eq!(links_from(10, &exited(Some(120 * STEP)), None, since, &rows), [(40, 30), (50, 10)]);
        // The new owner cannot be dated, so nothing can be told apart.
        assert_eq!(links_from(10, &exited(None), Some(0), since, &rows), [(40, 30)]);
    }

    /// A made-up process list, to act out what real processes do too quickly.
    #[derive(Default)]
    struct FakeOs {
        /// pid -> (parent, start time)
        live: RefCell<BTreeMap<u32, (u32, u64)>>,
        cannot_freeze: Vec<u32>,
        /// Take these over (pid, start time) right after the first snapshot.
        reused_after_snapshot: RefCell<Vec<(u32, u64)>>,
        frozen: RefCell<Vec<u32>>,
    }

    impl FakeOs {
        fn new(live: &[(u32, u32, u64)]) -> Self {
            let live = live.iter().map(|&(pid, parent, started)| (pid, (parent, started * STEP))).collect();
            FakeOs { live: RefCell::new(live), ..Default::default() }
        }
        fn contain(&self, pid: u32, started: Option<u64>) -> Containment {
            contain_tree_with(self, pid, started, &mut |_, _, _| false, &EventLog::new(false))
        }
    }

    impl Os for FakeOs {
        fn rows(&self) -> Vec<Row> {
            let rows = self.live.borrow().iter().map(|(&pid, &(parent, started))| row(pid, parent, started)).collect();
            for (pid, started) in self.reused_after_snapshot.take() {
                self.live.borrow_mut().insert(pid, (1, started * STEP));
            }
            rows
        }
        fn find(&self, pid: u32) -> Option<ProcessStamp> {
            self.live.borrow().get(&pid).map(|&(_, started)| stamp(started))
        }
        fn suspend(&self, pid: u32) -> Result<()> {
            if self.cannot_freeze.contains(&pid) {
                return Err(anyhow!("access denied"));
            }
            self.frozen.borrow_mut().push(pid);
            Ok(())
        }
        fn resume(&self, pid: u32) {
            self.frozen.borrow_mut().retain(|p| *p != pid);
        }
        fn now(&self) -> u64 {
            1000 * STEP
        }
    }

    #[test]
    fn a_reader_that_hides_its_start_time_does_not_save_its_children() {
        let mut os = FakeOs::new(&[(10, 1, 0), (20, 10, 5), (30, 20, 6)]);
        os.cannot_freeze = vec![10];
        let out = os.contain(10, None);
        assert_eq!(out.outcome, Contained::Failed { reason: "access denied".into(), frozen: vec![20, 30] });
        let pids: Vec<u32> = out.processes.iter().map(|(p, _)| *p).collect();
        assert_eq!(pids, [10, 20, 30], "the reader is recorded too");
    }

    #[test]
    fn a_pid_reused_after_the_snapshot_is_not_frozen() {
        let os = FakeOs::new(&[(10, 1, 4), (20, 10, 5), (30, 10, 5)]);
        os.reused_after_snapshot.replace(vec![(20, 9)]);
        let mut asked = Vec::new();
        let out = contain_tree_with(&os, 10, None, &mut |pid, _, _| { asked.push(pid); false }, &EventLog::new(false));
        assert_eq!(out.outcome, Contained::Frozen(vec![10, 30]));
        assert_eq!(asked, [30], "never judged as the child it is not");
        assert_eq!(*os.frozen.borrow(), [10, 30]);
    }

    #[test]
    fn a_pid_reused_while_judging_is_not_frozen() {
        let os = FakeOs::new(&[(10, 1, 4), (20, 10, 5), (30, 10, 5)]);
        // Judging 20 takes so long that 30 is replaced meanwhile.
        let out = contain_tree_with(
            &os,
            10,
            None,
            &mut |_, _, _| {
                os.live.borrow_mut().insert(30, (1, 9 * STEP));
                false
            },
            &EventLog::new(false),
        );
        assert_eq!(out.outcome, Contained::Frozen(vec![10, 20]));
        assert_eq!(*os.frozen.borrow(), [10, 20]);
    }

    #[test]
    fn stamps_are_those_of_the_frozen_processes() {
        let os = FakeOs::new(&[(10, 1, 4), (20, 10, 5)]);
        let out = os.contain(10, None);
        assert_eq!(out.processes, [(10, stamp(4 * STEP)), (20, stamp(5 * STEP))]);
    }

    #[test]
    fn reuse_of_the_reader_pid_is_decided_by_start_time() {
        // Known start time and another one now: the reader is gone, and the
        // process that has its pid now is left alone with its children.
        let os = FakeOs::new(&[(10, 1, 990), (20, 10, 995), (30, 10, 980)]);
        let out = os.contain(10, Some(970 * STEP));
        // 30 is older than the new owner, so it can only be the reader's.
        assert_eq!(out.outcome, Contained::AlreadyGone { frozen: vec![30] });
        // The same start time, or no knowledge: a live pid is the reader.
        for started in [Some(990 * STEP), None, Some(0)] {
            let os = FakeOs::new(&[(10, 1, 990)]);
            assert_eq!(os.contain(10, started).outcome, Contained::Frozen(vec![10]));
        }
    }

    #[test]
    fn children_of_a_reader_that_already_exited_are_frozen() {
        let recent = FakeOs::new(&[(20, 10, 1000), (30, 20, 1000)]);
        let out = recent.contain(10, None);
        assert_eq!(out.outcome, Contained::AlreadyGone { frozen: vec![20, 30] });
        assert_eq!(out.processes.len(), 2);

        let os = FakeOs::new(&[(20, 10, 1000), (30, 20, 1000)]);
        let out = contain_tree_with(&os, 10, None, &mut |_, _, _| true, &EventLog::new(false));
        assert_eq!(out.outcome, Contained::AlreadyGone { frozen: vec![] }, "protection holds here too");
    }

    #[test]
    fn a_reader_that_exits_midway_is_reported_as_gone() {
        let mut os = FakeOs::new(&[(10, 1, 999), (20, 10, 1000)]);
        os.cannot_freeze = vec![10];
        let out = contain_tree_with(
            &os,
            10,
            None,
            &mut |_, _, _| {
                os.live.borrow_mut().remove(&10);
                false
            },
            &EventLog::new(false),
        );
        assert_eq!(out.outcome, Contained::AlreadyGone { frozen: vec![20] });
    }

    #[test]
    fn snapshot_and_lookup_agree_on_start_times() {
        let me = std::process::id();
        let mine = find_process(me).unwrap();
        let listed = process_rows().into_iter().find(|r| r.pid == me).unwrap();
        assert!(mine.started != 0 && same_time(mine.started, listed.started), "{mine:?} vs {}", listed.started);
        assert!(!listed.name.is_empty());
        let age = start_time_now().saturating_sub(mine.started) / TICKS_PER_SEC;
        assert!(age < 3600, "this test did not start {age} s ago");
    }

    #[cfg(windows)]
    #[test]
    fn renaming_its_exe_does_not_hide_a_reader() {
        let log = EventLog::new(false);
        let dir = tempfile::tempdir().unwrap();
        let (old, new) = (dir.path().join("old.exe"), dir.path().join("new.exe"));
        let root = std::env::var("SystemRoot").unwrap();
        std::fs::copy(format!(r"{root}\System32\ping.exe"), &old).unwrap();
        let mut child =
            Command::new(&old).args(["-n", "60", "127.0.0.1"]).stdout(std::process::Stdio::null()).spawn().unwrap();
        let pid = child.id();
        let before = find_process(pid);
        let renamed = std::fs::rename(&old, &new);
        let out = contain_tree(pid, None, before.as_ref().map(|s| s.started), &mut |_, _, _| false, &log);
        let ended = kill_if_same(pid, &before.unwrap(), &log);
        let _ = child.kill();
        let _ = child.wait();
        renamed.unwrap();
        assert_eq!(out.outcome.frozen_pids()[0], pid);
        assert_eq!(ended.unwrap(), Ended::Killed);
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
        let out = contain_tree(std::process::id(), None, None, &mut |_, _, _| false, &log).outcome;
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
                let pid = tree.root.id();
                let root = Root::Alive(find_process(pid).unwrap());
                tree.below = descendants(pid, &links_from(pid, &root, None, 0, &process_rows()));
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
        let started = find_process(pid).unwrap().started;
        let out = contain_tree(pid, None, Some(started), &mut |_, _, _| false, &log).outcome;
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
        let out = contain_tree(pid, None, None, &mut |_, _, _| true, &log).outcome;
        if let Contained::Frozen(f) = &out {
            tree.frozen = f.clone();
        }
        assert_eq!(out, Contained::Frozen(vec![pid]));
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
        let out = contain_tree(pid, None, None, &mut |_, _, _| false, &log).outcome;
        tree.frozen = out.frozen_pids().to_vec();
        // Unix hands orphans to another parent; Windows still names the reader.
        let expected = if cfg!(windows) { tree.below.clone() } else { Vec::new() };
        assert_eq!(out, Contained::AlreadyGone { frozen: expected });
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
        let unknown = ProcessStamp { started: 0, ..real.clone() };
        for stamp in [other_start, unknown] {
            assert_eq!(kill_if_same(pid, &stamp, &log).unwrap(), Ended::Different);
        }
        // Windows start times are exact, so a renamed exe is still the same
        // process there. Whole seconds need the exe as a second opinion.
        if cfg!(unix) {
            assert_eq!(kill_if_same(pid, &other_exe, &log).unwrap(), Ended::Different);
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
