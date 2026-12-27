//! Live process watchdog — scan running processes for known stealer/dropper
//! indicators and (on confirmation) terminate them. On Windows it also notices
//! browsers that were started for remote control ([`is_hijack_launch`]).

use crate::browser_shield::printable;
use crate::log::EventLog;
use crate::platform::ProcessStamp;
use crate::{incident, platform};
use crate::threat_db::ThreatDb;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use sysinfo::{Pid, ProcessesToUpdate, Signal, System};

/// A flagged process.
#[derive(Debug, Clone)]
pub struct Finding {
    pub pid: u32,
    pub name: String,
    pub exe: Option<String>,
    pub reason: String,
}

/// Scan the current process table once, returning everything that matches a
/// stealer indicator. `sys` is reused across scans to avoid re-allocating.
pub fn scan_once(sys: &mut System, db: &ThreatDb) -> Vec<Finding> {
    crate::refresh_process_table(sys);
    let mut findings = Vec::new();
    for (pid, proc_) in sys.processes() {
        let name = proc_.name().to_string_lossy().to_string();
        if let Some(reason) = db.is_suspicious_process(&name) {
            findings.push(Finding {
                pid: pid.as_u32(),
                name,
                exe: proc_.exe().map(|p| p.display().to_string()),
                reason,
            });
        }
    }
    findings
}

/// Terminate a process by pid. Requires `confirm`; a dry run only logs intent.
/// Returns true if a kill signal was delivered (or would be, in dry run).
pub fn terminate(pid: u32, confirm: bool, log: &EventLog) -> bool {
    if !confirm {
        log.warn("watchdog", format!("DRY RUN — would terminate pid {pid}"));
        return false;
    }
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    match sys.process(Pid::from_u32(pid)) {
        Some(p) => {
            let ok = p.kill_with(Signal::Kill).unwrap_or_else(|| p.kill());
            if ok {
                log.action("watchdog", format!("terminated pid {pid}"));
            } else {
                log.warn("watchdog", format!("failed to terminate pid {pid} (permission?)"));
            }
            ok
        }
        None => {
            log.info("watchdog", format!("pid {pid} already gone"));
            false
        }
    }
}

/// True if the command line `args` (`args[0]` is the program) opens a remote
/// debugging channel onto one of the `real_user_data` folders. Without
/// `--user-data-dir` the browser uses its real folder. As in Chromium, a flag
/// takes a value only after `=`.
///
/// Paths are compared as text, so a junction or symlink that leads to a real
/// folder is not recognised.
pub fn is_hijack_launch(args: &[String], real_user_data: &[PathBuf]) -> bool {
    let mut debugging = false;
    let mut user_data_dir = None;
    // Chromium trims each argument before looking at it.
    for arg in args.iter().skip(1).map(|a| a.trim()).take_while(|a| *a != "--") {
        let Some((name, value)) = split_flag(arg) else {
            continue;
        };
        match name.as_str() {
            "remote-debugging-port" | "remote-debugging-pipe" => debugging = true,
            // The last one wins, as in Chromium.
            "user-data-dir" => user_data_dir = Some(value.unwrap_or("")),
            _ => {}
        }
    }
    if !debugging {
        return false;
    }
    let Some(dir) = user_data_dir.and_then(path_parts) else {
        return true;
    };
    // A share, an 8.3 short name or an NTFS stream suffix may lead to a real
    // folder, and only the disk could tell.
    if dir[0] == "//"
        || dir.iter().any(|part| has_short_name_mark(part))
        || dir.iter().skip(1).any(|part| part.contains(':'))
    {
        return true;
    }
    let real: Vec<_> = real_user_data
        .iter()
        .filter_map(|p| path_parts(&p.to_string_lossy()))
        .collect();
    // A leading separator alone is absolute on Unix but follows the current
    // drive on Windows, so it only counts next to real folders of that kind.
    if dir[0].is_empty() && !real.iter().any(|r| r[0].is_empty()) {
        return true;
    }
    real.iter().any(|r| dir.starts_with(r))
}

/// Split `--name=value` (also `-name` and `/name`) into the lowercased name and
/// the value.
fn split_flag(arg: &str) -> Option<(String, Option<&str>)> {
    let body = arg
        .strip_prefix("--")
        .or_else(|| arg.strip_prefix('-'))
        .or_else(|| arg.strip_prefix('/'))?;
    let (name, value) = match body.split_once('=') {
        Some((name, value)) => (name, Some(value)),
        None => (body, None),
    };
    Some((name.to_ascii_lowercase(), value))
}

/// Whether `part` holds `~` and a digit, as 8.3 short names do.
fn has_short_name_mark(part: &str) -> bool {
    part.as_bytes()
        .windows(2)
        .any(|w| w[0] == b'~' && w[1].is_ascii_digit())
}

/// Lowercased components of an absolute path, the root first, resolved without
/// touching the disk. Trailing dots and spaces are dropped from each component,
/// as Windows does. None if the path is relative or empty, or if a component is
/// nothing but dots and spaces, so that a later `..` cannot be resolved.
fn path_parts(path: &str) -> Option<Vec<String>> {
    let path = path.trim_matches('"').replace('\\', "/").to_lowercase();
    let path = path.strip_prefix("//?/").unwrap_or(&path);
    let (root, tail) = if let Some(tail) = path.strip_prefix("//") {
        ("//", tail)
    } else if let Some(tail) = path.strip_prefix('/') {
        ("", tail)
    } else {
        let (drive, tail) = path.split_once('/').unwrap_or((path, ""));
        if !drive.ends_with(':') || drive.len() != 2 {
            return None;
        }
        (drive, tail)
    };
    let mut parts = vec![root.to_string()];
    for part in tail.split('/') {
        match part {
            "" | "." => {}
            ".." => parts.truncate((parts.len() - 1).max(1)),
            _ => {
                let part = part.trim_end_matches(['.', ' ']);
                if part.is_empty() {
                    return None;
                }
                parts.push(part.to_string());
            }
        }
    }
    Some(parts)
}

/// Programs that open a remote debugging port onto the user's own logins when
/// told to: the Chromium browsers, and Discord, which is built on Chromium.
#[cfg_attr(not(windows), allow(dead_code))]
fn can_be_remote_controlled(name: &str) -> bool {
    const NAMES: [&str; 8] = [
        "chrome.exe", "msedge.exe", "brave.exe", "vivaldi.exe", "opera.exe", "discord.exe", "discordptb.exe",
        "discordcanary.exe",
    ];
    NAMES.iter().any(|n| n.eq_ignore_ascii_case(name))
}

/// `parent` is what has the pid of a process' parent now. It can only be the
/// real one if it started first.
#[cfg_attr(not(windows), allow(dead_code))]
fn real_parent(parent: Option<ProcessStamp>, child_started: u64) -> Option<ProcessStamp> {
    parent.filter(|p| p.started != 0 && p.started <= child_started)
}

/// Who started a browser for remote control.
#[cfg_attr(not(windows), allow(dead_code))]
enum Launcher {
    /// It has exited.
    Gone,
    /// Still running: not one to freeze, or it could not be frozen.
    Known(String),
    /// Frozen, with the number of the incident.
    Contained(String, u64),
}

#[cfg_attr(not(windows), allow(dead_code))]
fn hijack_text(name: &str, pid: u32, launcher: &Launcher) -> String {
    let launcher = match launcher {
        Launcher::Gone => "Başlatan program kapanmış.".to_string(),
        Launcher::Known(who) => format!("Başlatan program: {}.", printable(who)),
        Launcher::Contained(who, id) => format!("Başlatan program {} donduruldu (olay {id}).", printable(who)),
    };
    format!(
        "{} (pid {pid}) uzaktan denetime açık başlatıldı; çerezlerin bu yolla okunabilir. \
         Tarayıcıyı hemen kapat. {launcher}",
        printable(name)
    )
}

/// Looks for browsers started for remote control. Command lines are read for
/// those programs only, and once per process.
#[cfg(windows)]
struct HijackWatch {
    trust: crate::browser_shield::Trust,
    /// Processes looked at, by pid and start time, with the tries so far.
    seen: std::collections::HashMap<(Pid, u64), u32>,
    /// Those that were reported.
    reported: std::collections::HashSet<Pid>,
}

#[cfg(windows)]
impl HijackWatch {
    /// A command line may not be readable yet, or never.
    const TRIES: u32 = 3;

    fn new() -> Self {
        Self {
            trust: crate::browser_shield::Trust::any_browser(),
            seen: Default::default(),
            reported: Default::default(),
        }
    }

    /// Look at the browsers in `sys` that are new since the last time.
    fn check(&mut self, sys: &mut System, log: &EventLog) {
        use sysinfo::{ProcessRefreshKind, UpdateKind};
        self.seen.retain(|(pid, started), _| sys.process(*pid).is_some_and(|p| p.start_time() == *started));
        self.reported.retain(|pid| self.seen.keys().any(|(p, _)| p == pid));
        let fresh = |p: &&sysinfo::Process| {
            can_be_remote_controlled(&p.name().to_string_lossy())
                && self.seen.get(&(p.pid(), p.start_time())).is_none_or(|&tries| tries < Self::TRIES)
        };
        let pids: Vec<Pid> = sys.processes().values().filter(fresh).map(|p| p.pid()).collect();
        if pids.is_empty() {
            return;
        }
        let kind = ProcessRefreshKind::nothing().with_cmd(UpdateKind::Always);
        sys.refresh_processes_specifics(ProcessesToUpdate::Some(&pids), false, kind);
        let real = crate::browsers::user_data_dirs();
        for pid in pids {
            let Some(process) = sys.process(pid) else { continue };
            let args: Vec<String> = process.cmd().iter().map(|a| a.to_string_lossy().into_owned()).collect();
            let tries = self.seen.entry((pid, process.start_time())).or_default();
            *tries = if args.is_empty() { *tries + 1 } else { Self::TRIES };
            // A browser hands some of its flags on to its own helpers.
            let helper = process.parent().is_some_and(|p| self.reported.contains(&p));
            if !is_hijack_launch(&args, &real) {
                continue;
            }
            self.reported.insert(pid);
            if !helper {
                let name = process.name().to_string_lossy().into_owned();
                self.report(pid.as_u32(), &name, process.parent().map(|p| p.as_u32()), log);
            }
        }
    }

    /// Contain who started the browser, if that is no trusted program, and tell
    /// the user. The browser itself is never frozen.
    fn report(&mut self, pid: u32, name: &str, parent: Option<u32>, log: &EventLog) {
        use crate::browser_shield::Verdict;
        let started = platform::find_process(pid).map_or(0, |p| p.started);
        let parent = parent.and_then(|p| Some((p, real_parent(platform::find_process(p), started)?)));
        let launcher = match parent {
            None => Launcher::Gone,
            Some((parent, stamp)) => {
                let exe = stamp.exe.as_deref();
                let who = exe.map_or_else(|| format!("pid {parent}"), |e| e.rsplit('\\').next().unwrap_or(e).to_string());
                let trust = &mut self.trust;
                let mut verdict = |pid, name: &str, exe: Option<&std::path::Path>| trust.verdict(pid, name, exe);
                if parent == std::process::id()
                    || verdict(parent, &who, exe.map(std::path::Path::new)) != Verdict::Intruder
                {
                    Launcher::Known(who)
                } else {
                    let reader = incident::Reader { pid: parent, exe, started: Some(stamp.started) };
                    let what = format!("{name} uzaktan denetime açık başlatıldı");
                    let mut protected = |p: u32, name: &str, exe: Option<&std::path::Path>| {
                        p == pid || verdict(p, name, exe) != Verdict::Intruder
                    };
                    let done = incident::shared().contain(&reader, &what, &mut protected, log);
                    match incident::shared().is_frozen(parent) {
                        true => Launcher::Contained(who, done.id),
                        false => Launcher::Known(who),
                    }
                }
            }
        };
        log.urgent("watchdog", hijack_text(name, pid, &launcher));
    }
}

/// Run the watchdog loop until `stop` is set. On each tick it scans and reports
/// findings; if `auto_kill` is set, confirmed terminations happen automatically.
pub fn run(
    db: &ThreatDb,
    log: &EventLog,
    period: Duration,
    auto_kill: bool,
    stop: Arc<AtomicBool>,
) {
    let mut sys = System::new();
    log.info(
        "watchdog",
        format!("process watchdog started (period {:?}, auto_kill={auto_kill})", period),
    );
    let mut known_pids: std::collections::HashSet<u32> = Default::default();
    #[cfg(windows)]
    let mut hijacks = HijackWatch::new();
    while !stop.load(Ordering::Relaxed) {
        let findings = scan_once(&mut sys, db);
        #[cfg(windows)]
        hijacks.check(&mut sys, log);
        for f in &findings {
            // Only shout once per pid, so the log isn't flooded each tick.
            if known_pids.insert(f.pid) {
                log.alert(
                    "watchdog",
                    format!("suspicious process pid={} name={} — {}", f.pid, f.name, f.reason),
                );
                if let Some(exe) = &f.exe {
                    log.info("watchdog", format!("  pid={} exe={}", f.pid, exe));
                }
                // Contain immediately so it cannot exfiltrate while the user
                // decides what to do (reversible: resume / unblock / release).
                // Browser Shield may have frozen it already.
                if !incident::shared().is_frozen(f.pid) {
                    platform::contain_process(f.pid, f.exe.as_deref(), log);
                }
                if auto_kill {
                    terminate(f.pid, true, log);
                }
            }
        }
        // Forget pids that are no longer flagged so a reused pid re-alerts.
        known_pids.retain(|p| findings.iter().any(|f| f.pid == *p));
        sleep_interruptible(period, &stop);
    }
    log.info("watchdog", "process watchdog stopped");
}

fn sleep_interruptible(total: Duration, stop: &AtomicBool) {
    let step = Duration::from_millis(100);
    let mut elapsed = Duration::ZERO;
    while elapsed < total {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        std::thread::sleep(step);
        elapsed += step;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_finds_self_if_named_suspiciously() {
        // We can't rename our own process, but we can assert the scan runs and
        // that a clean system doesn't flag the test binary.
        let mut sys = System::new();
        let db = ThreatDb::embedded().unwrap();
        let findings = scan_once(&mut sys, &db);
        // The cargo test harness isn't a stealer; just assert no panic and that
        // any finding carries a reason.
        for f in &findings {
            assert!(!f.reason.is_empty());
        }
    }

    #[test]
    fn dry_run_terminate_is_noop() {
        let log = EventLog::new(false);
        assert!(!terminate(u32::MAX, false, &log));
        assert!(log.snapshot().iter().any(|e| e.message.contains("DRY RUN")));
    }

    const REAL: &str = r"C:\Users\me\AppData\Local\Google\Chrome\User Data";

    fn hijack(args: &[&str]) -> bool {
        let args: Vec<String> = std::iter::once("chrome.exe")
            .chain(args.iter().copied())
            .map(String::from)
            .collect();
        is_hijack_launch(&args, &[PathBuf::from(REAL)])
    }

    fn debugging(dir: &str) -> bool {
        hijack(&["--remote-debugging-port=9222", &format!("--user-data-dir={dir}")])
    }

    #[test]
    fn debugging_flag_on_the_real_profile_is_a_hijack() {
        for flag in ["--remote-debugging-port=9222", "--remote-debugging-pipe"] {
            assert!(hijack(&[flag]), "{flag} without --user-data-dir");
            assert!(hijack(&[flag, &format!("--user-data-dir={REAL}")]), "{flag} real dir");
            assert!(
                !hijack(&[flag, r"--user-data-dir=C:\Temp\playwright_chromiumdev_profile"]),
                "{flag} automation profile"
            );
        }
    }

    #[test]
    fn no_debugging_flag_is_not_a_hijack() {
        assert!(!hijack(&[]));
        assert!(!hijack(&[&format!("--user-data-dir={REAL}"), "https://example.com"]));
        assert!(!hijack(&["--remote-debugging-portal", "remote-debugging-pipe"]));
        // The program path is not a flag.
        assert!(!is_hijack_launch(&["--remote-debugging-pipe".to_string()], &[]));
        assert!(!is_hijack_launch(&[], &[]));
    }

    #[test]
    fn flags_are_read_in_every_accepted_spelling() {
        assert!(hijack(&["--remote-debugging-port", "9222"]));
        assert!(hijack(&["-remote-debugging-port=9222"]));
        assert!(hijack(&["/remote-debugging-pipe"]));
        assert!(hijack(&["--Remote-Debugging-PIPE"]));
        for dir_flag in ["--user-data-dir", "-user-data-dir", "/User-Data-Dir"] {
            let pipe = "--remote-debugging-pipe";
            assert!(!hijack(&[pipe, &format!(r"{dir_flag}=C:\Temp\p")]), "{dir_flag}=");
            // Chromium takes a value only after `=`; what follows is a URL.
            assert!(hijack(&[pipe, dir_flag, r"C:\Temp\p"]), "{dir_flag} value");
        }
    }

    #[test]
    fn last_user_data_dir_wins() {
        let real = format!("--user-data-dir={REAL}");
        let other = r"--user-data-dir=C:\Temp\p";
        assert!(hijack(&["--remote-debugging-pipe", other, &real]));
        assert!(!hijack(&["--remote-debugging-pipe", &real, other]));
        assert!(hijack(&["--remote-debugging-pipe", other, "--user-data-dir", r"C:\x"]));
    }

    #[test]
    fn user_data_paths_are_compared_lexically() {
        assert!(debugging(&REAL.to_uppercase()));
        assert!(debugging(&REAL.replace('\\', "/")));
        assert!(debugging(&format!(r"{REAL}\\")));
        assert!(debugging(&format!("\"{REAL}\"")));
        assert!(debugging(&format!(r"\\?\{REAL}")));
        assert!(debugging(&format!(r"{REAL}\.\Profile 1")));
        assert!(debugging(&format!(r"{REAL}\x\..")));
        assert!(debugging(r"C:\Temp\..\Users\me\AppData\Local\Google\Chrome\User Data"));
        assert!(!debugging(&format!("{REAL} Test")));
        assert!(!debugging(&format!(r"{REAL}\..\Other")));
    }

    #[test]
    fn unix_style_paths_work_too() {
        let args = |dir: &str| {
            let dir = format!("--user-data-dir={dir}");
            ["chrome", "--remote-debugging-pipe", &dir].map(String::from)
        };
        let real = [PathBuf::from("/home/me/.config/google-chrome")];
        assert!(is_hijack_launch(&args("/home/me/.config/google-chrome/"), &real));
        assert!(!is_hijack_launch(&args("/tmp/profile"), &real));
    }

    #[test]
    fn unprovable_user_data_dir_is_a_hijack() {
        assert!(debugging(""));
        assert!(debugging("\"\""));
        assert!(debugging("profile"));
        assert!(debugging(r"..\User Data"));
        assert!(debugging("C:profile"));
        // Rooted on whatever drive is current.
        assert!(debugging(r"\Users\me\AppData\Local\Google\Chrome\User Data"));
        assert!(hijack(&["--remote-debugging-pipe", "--user-data-dir"]));
    }

    #[test]
    fn trailing_dots_and_spaces_are_ignored_as_windows_does() {
        assert!(debugging(&format!("{REAL}.")));
        assert!(debugging(&format!("{REAL} . ")));
        assert!(debugging(&REAL.replace(r"\Google", r".\Google. ")));
        assert!(!debugging(&format!("{REAL}.old")));
    }

    #[test]
    fn segments_of_only_dots_or_spaces_are_unprovable() {
        assert!(debugging(&REAL.replace(r"\User Data", r"\...\..\User Data")));
        assert!(debugging(&REAL.replace(r"\User Data", r"\ \..\User Data")));
        assert!(debugging(r"C:\Temp\...\p"));
    }

    #[test]
    fn whitespace_around_arguments_is_trimmed_as_chromium_does() {
        assert!(hijack(&[" --remote-debugging-port=9222"]));
        assert!(hijack(&["--remote-debugging-pipe\r\n"]));
        let real = format!("--user-data-dir={REAL}\t");
        assert!(hijack(&["--remote-debugging-pipe", &real]));
        assert!(!hijack(&[" -- ", "--remote-debugging-pipe"]));
    }

    #[test]
    fn stream_suffixes_are_unprovable() {
        assert!(debugging(&format!("{REAL}::$INDEX_ALLOCATION")));
        assert!(debugging(r"C:\Temp\p:stream"));
    }

    #[test]
    fn short_names_and_unc_paths_are_unprovable() {
        assert!(debugging(r"C:\Users\me\AppData\Local\Google\Chrome\USERDA~1"));
        assert!(debugging(r"C:\PROGRA~2\profile"));
        assert!(debugging(r"\\localhost\C$\Temp\p"));
        assert!(debugging("//server/share/p"));
        assert!(debugging(r"\\?\UNC\server\share\p"));
        // A tilde without a digit is an ordinary name.
        assert!(!debugging(r"C:\Temp\~profile"));
    }

    #[test]
    fn arguments_after_double_dash_are_not_flags() {
        assert!(!hijack(&["--", "--remote-debugging-pipe"]));
        assert!(hijack(&["--remote-debugging-pipe", "--", r"--user-data-dir=C:\Temp\p"]));
    }

    #[test]
    fn programs_with_a_debugging_port_are_known_by_name() {
        for name in ["chrome.exe", "MSEDGE.EXE", "brave.exe", "vivaldi.exe", "opera.exe", "Discord.exe", "DiscordPTB.exe"] {
            assert!(can_be_remote_controlled(name), "{name}");
        }
        for name in ["firefox.exe", "chrome", "chrome.exe.exe", "chromedriver.exe", "node.exe", ""] {
            assert!(!can_be_remote_controlled(name), "{name}");
        }
    }

    #[test]
    fn a_parent_is_only_blamed_if_it_was_there_first() {
        let stamp = |started| Some(ProcessStamp { exe: Some("x.exe".into()), started });
        assert!(real_parent(stamp(100), 200).is_some());
        assert!(real_parent(stamp(200), 200).is_some());
        // The pid of the real parent was given to a newer process.
        assert!(real_parent(stamp(300), 200).is_none());
        assert!(real_parent(None, 200).is_none());
        // Nothing is known, so nobody is blamed.
        assert!(real_parent(stamp(0), 200).is_none());
        assert!(real_parent(stamp(100), 0).is_none());
    }

    #[test]
    fn the_hijack_alert_asks_to_close_the_browser() {
        for launcher in [Launcher::Gone, Launcher::Known("explorer.exe".into()), Launcher::Contained("evil.exe".into(), 3)] {
            let text = hijack_text("chrome.exe", 42, &launcher);
            assert!(text.contains("chrome.exe") && text.contains("42") && text.contains("Tarayıcıyı hemen kapat"), "{text}");
        }
        let text = hijack_text("chrome.exe", 42, &Launcher::Contained("evil.exe".into(), 3));
        assert!(text.contains("evil.exe") && text.contains("olay 3"), "{text}");
        let forged = hijack_text("chrome.exe", 42, &Launcher::Known("a\nb".into()));
        assert!(!forged.contains('\n'));
    }
}
