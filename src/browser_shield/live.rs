//! Is the protection live, and the Windows guard that makes it so.
//!
//! On Windows the polling guards run all the time and check whatever is not
//! proven to be watched live. A supervisor sets up file-read auditing
//! ([`crate::winaudit`]) and proves it by reading a guarded file itself: only
//! when that read comes back as an event are the audited folders taken off the
//! polling guards. If anything goes wrong later, they go straight back.
//!
//! What can be decided without Windows is kept apart, so it is tested on every
//! platform.

use crate::browsers::Installed;
use crate::platform::ProcessStamp;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// How accesses to the secret files are noticed right now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiveState {
    /// Every access is seen as it happens. A self-test has shown it.
    Live,
    /// At least some files are only looked at every few seconds, so a quick
    /// copy can be missed. Says why.
    Polling(String),
    /// Browser Shield is not running in this process.
    Off,
}

static STATE: Mutex<LiveState> = Mutex::new(LiveState::Off);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// The state of the Browser Shield running in this process.
pub fn live_state() -> LiveState {
    lock(&STATE).clone()
}

pub(super) fn set_state(state: LiveState) {
    *lock(&STATE) = state;
}

/// Sets the state to [`LiveState::Off`] when the guard ends.
pub(super) struct OffWhenDone;

impl Drop for OffWhenDone {
    fn drop(&mut self) {
        set_state(LiveState::Off);
    }
}

/// Why live monitoring cannot even be tried.
pub fn live_blocker(elevated: bool) -> Option<&'static str> {
    (!elevated).then_some("yönetici izni yok")
}

#[cfg_attr(not(windows), allow(dead_code))]
mod plan {
    use super::*;

    /// How long our own read may take to come back as an event.
    pub const SELF_TEST_TIMEOUT: Duration = Duration::from_secs(5);

    /// A start time no process has. It stands for a reader that has exited:
    /// whatever has its pid now is another process and must be left alone.
    pub const GONE: u64 = 1;

    /// A path as it is compared: Windows ignores case and accepts both slashes.
    pub fn norm(path: &str) -> String {
        let path = path.replace('/', "\\").to_lowercase();
        let path = path.strip_prefix(r"\\?\").unwrap_or(&path);
        // The rest of `file::$DATA` names a part of the same file.
        let end = path.char_indices().find(|&(i, c)| c == ':' && i > 1).map_or(path.len(), |(i, _)| i);
        path[..end].to_string()
    }

    fn split(path: &str) -> (&str, &str) {
        path.rsplit_once('\\').unwrap_or(("", path))
    }

    fn is_leveldb_data(name: &str) -> bool {
        name.ends_with(".ldb") || name.ends_with(".log")
    }

    /// The secret files, as they appear in events.
    pub struct Guarded {
        files: HashSet<String>,
        /// LevelDB folders: new data files keep appearing there.
        leveldb: HashSet<String>,
    }

    impl Guarded {
        pub fn new(browsers: &[Installed]) -> Self {
            let mut guarded = Guarded { files: HashSet::new(), leveldb: HashSet::new() };
            let mut real: std::collections::HashMap<&Path, Option<PathBuf>> = Default::default();
            for file in browsers.iter().flat_map(|b| &b.secret_files) {
                guarded.add(&file.to_string_lossy());
                // Events carry the real name, without links and short (8.3) names.
                if let (Some(dir), Some(name)) = (file.parent(), file.file_name()) {
                    let real = real.entry(dir).or_insert_with(|| std::fs::canonicalize(dir).ok());
                    if let Some(real) = real {
                        guarded.add(&real.join(name).to_string_lossy());
                    }
                }
            }
            guarded
        }

        fn add(&mut self, path: &str) {
            let path = norm(path);
            let (dir, name) = split(&path);
            if is_leveldb_data(name) && split(dir).1 == "leveldb" {
                self.leveldb.insert(dir.to_string());
            }
            self.files.insert(path);
        }

        /// Is this one of the files, an SQLite companion of one (they hold
        /// recent rows too), or a data file in a guarded LevelDB folder?
        pub fn matches(&self, path: &str) -> bool {
            let path = norm(path);
            if self.files.contains(&path) {
                return true;
            }
            if ["-wal", "-shm", "-journal"].iter().filter_map(|c| path.strip_suffix(c)).any(|p| self.files.contains(p)) {
                return true;
            }
            let (dir, name) = split(&path);
            is_leveldb_data(name) && self.leveldb.contains(dir)
        }
    }

    enum Phase {
        /// The folders are not audited yet.
        Setup,
        /// Until the queue is empty, an event of ours could be an old one.
        Draining,
        /// Reading a guarded file, since then.
        Testing(Instant),
        /// Proven; if set, being tested once more since then.
        Live(Option<Instant>),
    }

    /// Whether live monitoring has been shown to work.
    pub struct Proof {
        phase: Phase,
        dropped: u64,
    }

    impl Proof {
        pub fn new() -> Self {
            Proof { phase: Phase::Setup, dropped: 0 }
        }

        /// The folders have been set up (again): test it (again).
        pub fn audited(&mut self, now: Instant) {
            match self.phase {
                Phase::Setup => self.phase = Phase::Draining,
                Phase::Live(None) => self.phase = Phase::Live(Some(now)),
                _ => {}
            }
        }

        /// No event is waiting.
        pub fn idle(&mut self, now: Instant) {
            if let Phase::Draining = self.phase {
                self.phase = Phase::Testing(now);
            }
        }

        pub fn is_draining(&self) -> bool {
            matches!(self.phase, Phase::Draining)
        }

        /// Our own read was reported. True if that makes the protection live.
        pub fn own_event(&mut self) -> bool {
            let first = matches!(self.phase, Phase::Testing(_));
            if first || matches!(self.phase, Phase::Live(_)) {
                self.phase = Phase::Live(None);
            }
            first
        }

        /// `dropped` events were lost in total. True if there are new ones; then
        /// it has to be proven anew.
        pub fn lost(&mut self, dropped: u64) -> bool {
            let more = dropped > self.dropped;
            self.dropped = dropped;
            if more && !matches!(self.phase, Phase::Setup) {
                self.phase = Phase::Draining;
            }
            more
        }

        /// Should a guarded file be read now and then for the self-test?
        pub fn wants_read(&self) -> bool {
            matches!(self.phase, Phase::Testing(_) | Phase::Live(Some(_)))
        }

        pub fn expired(&self, now: Instant) -> bool {
            matches!(self.phase, Phase::Testing(t) | Phase::Live(Some(t)) if now.duration_since(t) >= SELF_TEST_TIMEOUT)
        }

        pub fn is_live(&self) -> bool {
            matches!(self.phase, Phase::Live(_))
        }
    }

    /// The state to report. `gaps` are folders that could not be audited.
    pub fn state_of(live: bool, gaps: &[(PathBuf, String)], why_not: &str) -> LiveState {
        match gaps {
            _ if !live => LiveState::Polling(why_not.into()),
            [] => LiveState::Live,
            [(dir, why), rest @ ..] => {
                let more = if rest.is_empty() { String::new() } else { format!(" ve {} klasör daha", rest.len()) };
                LiveState::Polling(format!(
                    "bazı klasörler canlı izlenemiyor: {} ({why}){more}. Bunlar birkaç saniyede bir yoklanıyor, \
                     geri kalanı canlı izleniyor",
                    dir.display()
                ))
            }
        }
    }

    fn same_exe(a: &str, b: &str) -> bool {
        let real = |p: &str| std::fs::canonicalize(p).ok();
        norm(a) == norm(b) || ((a.contains('~') || b.contains('~')) && real(a).is_some_and(|a| Some(a) == real(b)))
    }

    /// Start time of the process that `live` found at the pid of an event, if it
    /// is the one that caused it; otherwise [`GONE`]. `name` is asked for the
    /// file name of a process that hides its path.
    pub fn reader_started(exe: &str, live: Option<&ProcessStamp>, name: impl FnOnce() -> Option<String>) -> u64 {
        let Some(live) = live.filter(|l| l.started != 0) else { return GONE };
        let same = match &live.exe {
            Some(now) => same_exe(exe, now),
            None => name().is_some_and(|n| n.to_lowercase() == split(&norm(exe)).1),
        };
        if same {
            live.started
        } else {
            GONE
        }
    }

    /// `current` with the files that `detected` has for the same browsers. Files
    /// that are missing right now stay, as a browser replaces its files; only
    /// LevelDB never uses an old name again.
    pub fn merge_rescan(current: &[Installed], detected: &[Installed]) -> Vec<Installed> {
        let merge = |old: &Installed| {
            let mut merged = old.clone();
            if let Some(new) = detected.iter().find(|d| d.name == old.name) {
                let is_old = |f: &PathBuf| is_leveldb_data(&f.to_string_lossy()) && !new.secret_files.contains(f);
                merged.secret_files.retain(|f| !is_old(f));
                for file in &new.secret_files {
                    if !merged.secret_files.contains(file) {
                        merged.secret_files.push(file.clone());
                    }
                }
            }
            merged
        };
        current.iter().map(merge).collect()
    }

    /// The folders that directly hold the secret files.
    pub fn folders(browsers: &[Installed]) -> Vec<PathBuf> {
        let mut dirs: Vec<PathBuf> =
            browsers.iter().flat_map(|b| &b.secret_files).filter_map(|f| f.parent()).map(PathBuf::from).collect();
        dirs.sort();
        dirs.dedup();
        dirs
    }

    /// What the polling guards and the supervisor share.
    pub struct Shared {
        browsers: Mutex<Vec<Installed>>,
        /// Folders proven to be watched live; empty unless they really are.
        live: Mutex<HashSet<PathBuf>>,
    }

    impl Shared {
        pub fn new(browsers: Vec<Installed>) -> Self {
            Shared { browsers: Mutex::new(browsers), live: Mutex::default() }
        }

        pub fn browsers(&self) -> Vec<Installed> {
            lock(&self.browsers).clone()
        }

        pub fn set_browsers(&self, browsers: Vec<Installed>) {
            *lock(&self.browsers) = browsers;
        }

        pub fn set_live(&self, dirs: &[PathBuf]) {
            *lock(&self.live) = dirs.iter().cloned().collect();
        }

        /// Browser `index` with only the files that are not watched live.
        pub fn to_poll(&self, index: usize) -> Installed {
            let mut browser = lock(&self.browsers)[index].clone();
            let live = lock(&self.live);
            browser.secret_files.retain(|f| !f.parent().is_some_and(|dir| live.contains(dir)));
            browser
        }
    }
}

#[cfg(any(windows, test))]
use plan::*;

#[cfg(windows)]
pub(super) use plan::GONE;
#[cfg(windows)]
pub(super) use windows::run;

#[cfg(windows)]
mod windows {
    use super::super::{printable, scan, sleep_interruptible, Access, Trust, Verdict};
    use super::*;
    use crate::incident::{self, Reader};
    use crate::log::EventLog;
    use crate::winaudit::{protected_state_dir, AuditSetup, ReadEvent, Subscription};
    use crate::{browsers, platform, trusted};
    use std::collections::HashMap;
    use std::io::Read;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{channel, Receiver, TryRecvError};
    use std::sync::Arc;
    use sysinfo::System;

    /// How often to look for new profiles and files, and to test again that
    /// events still arrive.
    const RESCAN: Duration = Duration::from_secs(60);
    /// How long setting up the folders may take.
    const SETUP_TIMEOUT: Duration = Duration::from_secs(30);
    /// How often to settle what does not depend on an event.
    const HOUSEKEEPING: Duration = Duration::from_secs(2);
    /// A process already reported is not reported (or contained) again for this
    /// long.
    const REALERT_AFTER: Duration = Duration::from_secs(10);
    /// A frozen process cannot read. Events of reads from before arrive within
    /// this time; later ones mean that somebody resumed it.
    const LATE_EVENTS: Duration = Duration::from_secs(10);

    /// Guard `browsers` until `stop` is set.
    pub fn run(browsers: Vec<Installed>, armed: bool, log: &EventLog, period: Duration, stop: &Arc<AtomicBool>) {
        let _off = OffWhenDone;
        set_state(LiveState::Polling("canlı izleme hazırlanıyor".into()));
        let count = browsers.len();
        let shared = Arc::new(Shared::new(browsers));
        let polls: Vec<_> = (0..count)
            .map(|index| {
                let (shared, log, stop) = (shared.clone(), log.clone(), stop.clone());
                std::thread::spawn(move || poll(&shared, index, armed, &log, period, &stop))
            })
            .collect();
        Supervisor::new(shared, armed, log).run(stop);
        for p in polls {
            let _ = p.join();
        }
    }

    /// The polling guard for one browser. It has nothing to do while all of its
    /// files are watched live.
    fn poll(shared: &Shared, index: usize, armed: bool, log: &EventLog, period: Duration, stop: &AtomicBool) {
        let me = std::process::id();
        let mut trust = Trust::any_browser();
        let mut responder = Responder::new(armed);
        let mut sys = System::new();
        while !stop.load(Ordering::Relaxed) {
            let browser = shared.to_poll(index);
            let found = if browser.secret_files.is_empty() {
                trust.recheck(log)
            } else {
                scan(&browser, &mut trust, &mut sys, me, log)
            };
            for access in found {
                if responder.is_due(&access) {
                    responder.respond(&access, &mut trust, log);
                }
            }
            sleep_interruptible(period, stop);
        }
    }

    /// Contains intruders, each once.
    struct Responder {
        armed: bool,
        /// By pid and start time: when it was handled, and its incident.
        handled: HashMap<(u32, u64), (Instant, Option<u64>)>,
    }

    impl Responder {
        fn new(armed: bool) -> Self {
            Responder { armed, handled: HashMap::new() }
        }

        /// False if this process was handled a moment ago. Then the file is only
        /// added to its incident.
        fn is_due(&self, access: &Access) -> bool {
            let key = (access.pid, access.started.unwrap_or_default());
            match self.handled.get(&key) {
                Some((at, id)) if at.elapsed() < REALERT_AFTER => {
                    if let Some(id) = id {
                        incident::shared().note_file(*id, &access.file);
                    }
                    false
                }
                _ => true,
            }
        }

        /// Contain a process judged to be an intruder, and tell the user.
        fn respond(&mut self, access: &Access, trust: &mut Trust, log: &EventLog) {
            let id = self.armed.then(|| contain(access, trust, log));
            self.handled.retain(|_, (at, _)| at.elapsed() < REALERT_AFTER);
            self.handled.insert((access.pid, access.started.unwrap_or_default()), (Instant::now(), id));
        }
    }

    /// Freeze an intruder with what it started. Returns the incident.
    fn contain(access: &Access, trust: &mut Trust, log: &EventLog) -> u64 {
        // Without a start time there is no telling who has the pid now.
        let started = Some(access.started.unwrap_or(GONE));
        let reader = Reader { pid: access.pid, exe: access.exe.as_deref(), started };
        let mut protected = |pid: u32, name: &str, exe: Option<&Path>| trust.verdict(pid, name, exe) != Verdict::Intruder;
        let done = incident::shared().contain(&reader, &access.file, &mut protected, log);
        if done.news {
            if let Some(i) = incident::shared().list().iter().find(|i| i.id == done.id) {
                let (name, pid) = (printable(&access.name), access.pid);
                log.urgent("browser-shield", format!("{name} (pid {pid}, olay {}): {}", i.id, i.user_text()));
            }
        }
        done.id
    }

    /// File name of a running process, which is known even if its path is not.
    fn process_name(pid: u32) -> Option<String> {
        use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate};
        let pid = Pid::from_u32(pid);
        let mut sys = System::new();
        sys.refresh_processes_specifics(ProcessesToUpdate::Some(&[pid]), true, ProcessRefreshKind::nothing());
        sys.process(pid).map(|p| p.name().to_string_lossy().into_owned())
    }

    /// An open event subscription and what is known about it.
    struct Session {
        events: Subscription,
        /// Where the backup of the audit settings is.
        state: PathBuf,
        proof: Proof,
        covered: Vec<PathBuf>,
        gaps: Vec<(PathBuf, String)>,
        next_read: Instant,
        /// Which file the self-test tries next.
        turn: usize,
    }

    impl Session {
        fn open() -> Result<Self, String> {
            let state = protected_state_dir().map_err(|e| format!("{e:#}"))?;
            let events = Subscription::open().map_err(|e| format!("{e:#}"))?;
            let (covered, gaps) = (Vec::new(), Vec::new());
            Ok(Session { events, state, proof: Proof::new(), covered, gaps, next_read: Instant::now(), turn: 0 })
        }

        /// The self-test: read a byte of a guarded file ourselves. A browser may
        /// hold some of them exclusively, so go on until one can be read.
        fn read_own(&mut self, browsers: &[Installed]) {
            let files = browsers.iter().flat_map(|b| &b.secret_files);
            let mut files: Vec<_> =
                files.filter(|f| f.parent().is_some_and(|dir| self.covered.iter().any(|c| c == dir))).collect();
            // Not a database if possible: opening one could get in the way of
            // the browser for a moment.
            files.sort_by_key(|f| !f.ends_with("Local State"));
            for _ in 0..files.len() {
                let file = files[self.turn % files.len()];
                let read = std::fs::File::open(file).and_then(|mut f| f.read(&mut [0; 1]));
                if read.is_ok_and(|n| n > 0) {
                    return;
                }
                self.turn += 1;
            }
        }
    }

    /// Result of the slow part of a rescan, done on a thread of its own.
    struct Found {
        browsers: Vec<Installed>,
        audit: Option<Result<AuditSetup, String>>,
    }

    struct Job {
        result: Receiver<Found>,
        started: Instant,
        overdue: bool,
    }

    struct Supervisor<'a> {
        shared: Arc<Shared>,
        guarded: Guarded,
        log: &'a EventLog,
        trust: Trust,
        responder: Responder,
        session: Option<Session>,
        job: Option<Job>,
        next_rescan: Instant,
        next_housekeeping: Instant,
        /// Why it is not live.
        reason: String,
        /// What the log was last told about it.
        said: String,
        /// Newest incident that the trusted list was compared with.
        settled: u64,
        /// What the `trust` command was last told.
        exported: Vec<trusted::Open>,
    }

    impl<'a> Supervisor<'a> {
        fn new(shared: Arc<Shared>, armed: bool, log: &'a EventLog) -> Self {
            let now = Instant::now();
            Supervisor {
                guarded: Guarded::new(&shared.browsers()),
                shared,
                log,
                trust: Trust::any_browser(),
                responder: Responder::new(armed),
                session: None,
                job: None,
                next_rescan: now,
                next_housekeeping: now,
                reason: String::new(),
                said: String::new(),
                settled: 0,
                exported: Vec::new(),
            }
        }

        fn run(&mut self, stop: &AtomicBool) {
            let blocker = live_blocker(platform::is_elevated());
            if let Some(why) = blocker {
                self.fall_back(why.into());
                // The polling guards have only just started, so nothing new.
                self.next_rescan += RESCAN;
            }
            while !stop.load(Ordering::Relaxed) {
                let mut wait = Duration::from_millis(100);
                match &mut self.session {
                    None => std::thread::sleep(wait),
                    Some(session) => {
                        if session.proof.is_draining() {
                            // Busy browsers may never leave a longer pause.
                            wait = Duration::ZERO;
                        }
                        match session.events.next(wait) {
                            Some(event) => self.event(event),
                            None => session.proof.idle(Instant::now()),
                        }
                    }
                }
                self.check_session();
                self.finish_rescan();
                let now = Instant::now();
                if now >= self.next_rescan && self.job.is_none() {
                    self.next_rescan = now + RESCAN;
                    self.start_rescan(blocker.is_none());
                }
                if now >= self.next_housekeeping {
                    self.next_housekeeping = now + HOUSEKEEPING;
                    self.housekeeping();
                }
            }
            // Whoever stopped the guard may want to restore the audit settings,
            // so none may be made after that.
            if let Some(job) = self.job.take() {
                let _ = job.result.recv_timeout(SETUP_TIMEOUT.saturating_sub(job.started.elapsed()));
            }
        }

        /// Somebody read a file.
        fn event(&mut self, event: ReadEvent) {
            if !event.unresolved && !self.guarded.matches(&event.file) {
                return;
            }
            // First of all: a moment later the pid may mean another process.
            let live = platform::find_process(event.pid);
            if event.pid == std::process::id() {
                if self.session.as_mut().is_some_and(|s| s.proof.own_event()) {
                    self.log.info("browser-shield", "canlı izleme etkin: dosyalara her erişim anında görülüyor");
                    self.said.clear();
                    self.publish();
                }
                return;
            }
            let started = reader_started(&event.exe, live.as_ref(), || process_name(event.pid));
            let mut access = Access {
                pid: event.pid,
                name: event.exe.rsplit(['\\', '/']).next().unwrap_or_default().to_string(),
                exe: Some(event.exe),
                file: event.file,
                started: Some(started),
            };
            if event.unresolved {
                access.file.push_str(" (kısa ad çözülemedi)");
            }
            if let Some(since) = incident::shared().frozen_for(access.pid, access.started) {
                if since < LATE_EVENTS {
                    incident::shared().add_file(access.pid, &access.file);
                    return;
                }
                incident::shared().resumed_elsewhere(access.pid, self.log);
            }
            if self.responder.is_due(&access) && self.trust.judge(&access, self.log) == Verdict::Intruder {
                self.responder.respond(&access, &mut self.trust, self.log);
            }
        }

        /// Notice when live monitoring stops working.
        fn check_session(&mut self) {
            let Some(session) = &mut self.session else { return };
            let now = Instant::now();
            if let Some(e) = session.events.error() {
                return self.fall_back(format!("Windows olay aboneliği durdu: {e}"));
            }
            if session.proof.expired(now) {
                let secs = SELF_TEST_TIMEOUT.as_secs();
                return self.fall_back(format!(
                    "deneme okuması {secs} saniye içinde Windows güvenlik günlüğünde görülmedi"
                ));
            }
            let lost = session.proof.lost(session.events.dropped());
            if session.proof.wants_read() && now >= session.next_read {
                session.next_read = now + Duration::from_millis(500);
                session.read_own(&self.shared.browsers());
            }
            if lost {
                self.reason = "bazı okuma olayları kaçırıldı, canlı izleme yeniden sınanıyor".into();
                self.warn_once();
                self.publish();
            }
        }

        /// Live monitoring is not possible for now; it is tried again with the
        /// next rescan. The polling guards take over at once.
        fn fall_back(&mut self, why: String) {
            self.session = None;
            self.reason = why;
            self.warn_once();
            self.publish();
        }

        fn warn_once(&mut self) {
            if self.said != self.reason {
                self.log.warn(
                    "browser-shield",
                    format!(
                        "canlı izleme yok: {}. Dosyalar birkaç saniyede bir yoklanıyor; çok hızlı bir kopyalama gözden kaçabilir",
                        self.reason
                    ),
                );
                self.said.clone_from(&self.reason);
            }
        }

        /// Tell the polling guards and everybody else what is live.
        fn publish(&self) {
            let live = self.session.as_ref().filter(|s| s.proof.is_live());
            self.shared.set_live(live.map_or(&[], |s| &s.covered));
            set_state(state_of(live.is_some(), live.map_or(&[], |s| &s.gaps), &self.reason));
        }

        /// Look for new profiles and files, and set up auditing for them. Both
        /// can take long, so they run on another thread.
        fn start_rescan(&mut self, live: bool) {
            if live && self.session.is_none() {
                match Session::open() {
                    Ok(session) => {
                        self.session = Some(session);
                        self.reason = "canlı izleme hazırlanıyor".into();
                        self.publish();
                    }
                    Err(why) => self.fall_back(why),
                }
            }
            let state = self.session.as_ref().map(|s| s.state.clone());
            let current = self.shared.browsers();
            let (send, result) = channel();
            std::thread::spawn(move || {
                let browsers = merge_rescan(&current, &browsers::detect_installed());
                let audit =
                    state.map(|state| AuditSetup::apply(&folders(&browsers), &state).map_err(|e| format!("{e:#}")));
                let _ = send.send(Found { browsers, audit });
            });
            self.job = Some(Job { result, started: Instant::now(), overdue: false });
        }

        fn finish_rescan(&mut self) {
            let Some(job) = &mut self.job else { return };
            let found = match job.result.try_recv() {
                Ok(found) => found,
                Err(TryRecvError::Empty) => {
                    if !job.overdue && job.started.elapsed() >= SETUP_TIMEOUT {
                        job.overdue = true;
                        if self.session.is_some() {
                            let secs = SETUP_TIMEOUT.as_secs();
                            self.fall_back(format!("Windows denetim ayarları {secs} saniyede tamamlanmadı"));
                        }
                    }
                    return;
                }
                Err(TryRecvError::Disconnected) => {
                    self.job = None;
                    return self.fall_back("profil taraması beklenmedik şekilde durdu".into());
                }
            };
            self.job = None;
            self.guarded = Guarded::new(&found.browsers);
            self.shared.set_browsers(found.browsers);
            let Some(session) = &mut self.session else { return };
            match found.audit {
                None => {}
                Some(Err(why)) => self.fall_back(why),
                Some(Ok(setup)) if setup.covered.is_empty() => {
                    let first = setup.failed.into_iter().next();
                    self.fall_back(first.map_or_else(
                        || "izlenecek klasör yok".into(),
                        |(dir, why)| format!("{}: {why}", dir.display()),
                    ));
                }
                Some(Ok(setup)) => {
                    if setup.failed != session.gaps {
                        for (dir, why) in &setup.failed {
                            self.log.warn(
                                "browser-shield",
                                format!("{} canlı izlenemiyor, yoklanıyor: {why}", dir.display()),
                            );
                        }
                    }
                    session.covered = setup.covered;
                    session.gaps = setup.failed;
                    session.proof.audited(Instant::now());
                    self.publish();
                }
            }
        }

        fn housekeeping(&mut self) {
            for access in self.trust.recheck(self.log) {
                self.responder.respond(&access, &mut self.trust, self.log);
            }
            self.settle_trusted();
            if let Some(session) = &self.session {
                let open = trusted::Open::all(incident::shared());
                if open != self.exported {
                    if let Err(e) = trusted::export(&session.state, &open) {
                        self.log.warn("browser-shield", format!("{e:#}"));
                    }
                    self.exported = open;
                }
            }
        }

        /// Close the incidents of programs the user has vouched for since, and
        /// let them go on.
        fn settle_trusted(&mut self) {
            let changed = self.trust.reload_trusted(self.log);
            let incidents = incident::shared().list();
            let newest = incidents.first().map_or(0, |i| i.id);
            if !changed && newest == self.settled {
                return;
            }
            self.settled = newest;
            for i in incidents.iter().filter(|i| i.open) {
                if !self.trust.vouched(i.pid, i.reader_started(), Path::new(&i.exe)) {
                    continue;
                }
                let Ok(done) = incident::shared().trust(i.id) else { continue };
                for pid in done.resume {
                    if let Err(e) = platform::resume_process(pid, self.log) {
                        self.log.warn("browser-shield", format!("pid {pid} devam ettirilemedi: {e}"));
                    }
                }
                self.log.action("browser-shield", format!("olay {} kapatıldı: {} güvenilenler listesinde", i.id, i.exe));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browsers::Family;

    const PROFILE: &str = r"C:\Users\u\AppData\Local\Google\Chrome\User Data\Default";

    fn browser(name: &str, files: &[&str]) -> Installed {
        Installed {
            name: name.into(),
            family: Family::Chromium,
            process_stems: vec![],
            secret_files: files.iter().map(PathBuf::from).collect(),
            team_ids: vec![],
        }
    }

    fn guarded() -> Guarded {
        Guarded::new(&[browser(
            "x",
            &[
                &format!(r"{PROFILE}\Login Data"),
                &format!(r"{PROFILE}\Network/Cookies"),
                r"C:\Users\u\AppData\Roaming\discord\Local Storage/leveldb\000005.ldb",
            ],
        )])
    }

    #[test]
    fn events_match_however_the_path_is_spelled() {
        let g = guarded();
        for path in [
            format!(r"{PROFILE}\Login Data"),
            format!(r"{PROFILE}\Login Data").to_uppercase(),
            format!(r"{PROFILE}\Network\Cookies"),
            format!("{PROFILE}/Network/Cookies"),
            format!(r"\\?\{PROFILE}\Login Data"),
            format!(r"{PROFILE}\Login Data::$DATA"),
        ] {
            assert!(g.matches(&path), "{path}");
        }
    }

    #[test]
    fn companions_and_new_leveldb_files_match() {
        let g = guarded();
        let db = r"C:\Users\u\AppData\Roaming\discord\Local Storage\leveldb";
        for path in [
            format!(r"{PROFILE}\Login Data-wal"),
            format!(r"{PROFILE}\Login Data-journal"),
            format!(r"{PROFILE}\Network\Cookies-shm"),
            format!(r"{db}\000099.ldb"),
            format!(r"{db}\000100.LOG"),
        ] {
            assert!(g.matches(&path), "{path}");
        }
    }

    #[test]
    fn other_files_do_not_match() {
        let g = guarded();
        let db = r"C:\Users\u\AppData\Roaming\discord\Local Storage\leveldb";
        for path in [
            format!(r"{PROFILE}\History"),
            format!(r"{PROFILE}\Login Data For Account"),
            format!(r"{PROFILE}\Login Data-walrus"),
            format!(r"{PROFILE}\000001.ldb"),
            format!(r"{db}\LOCK"),
            format!(r"{db}\MANIFEST-000001"),
            format!(r"{db}\sub\1.ldb"),
            r"C:\Users\v\AppData\Local\Google\Chrome\User Data\Default\Login Data".into(),
            String::new(),
        ] {
            assert!(!g.matches(&path), "{path}");
        }
    }

    #[test]
    fn a_link_to_the_profile_matches_by_its_real_folder() {
        // On Windows this is how `C:\Users\RUNNER~1` meets its long name.
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("Login Data");
        std::fs::write(&file, "x").unwrap();
        let real = std::fs::canonicalize(d.path()).unwrap().join("Login Data");
        let g = Guarded::new(&[browser("x", &[file.to_str().unwrap()])]);
        assert!(g.matches(file.to_str().unwrap()));
        assert!(g.matches(real.to_str().unwrap()));
    }

    #[test]
    fn live_only_after_our_own_read_came_back() {
        let t0 = Instant::now();
        let mut p = Proof::new();
        assert!(!p.is_live() && !p.wants_read());
        // Events of ours before the folders are set up prove nothing.
        assert!(!p.own_event());
        p.audited(t0);
        assert!(!p.own_event(), "the queue has to run dry first");
        p.idle(t0);
        assert!(p.wants_read() && !p.is_live());
        assert!(!p.expired(t0 + Duration::from_millis(4900)));
        assert!(p.own_event());
        assert!(p.is_live() && !p.wants_read());
        assert!(!p.expired(t0 + Duration::from_secs(3600)));
        assert!(!p.own_event(), "announced once");
    }

    #[test]
    fn a_self_test_without_an_answer_expires() {
        let t0 = Instant::now();
        let mut p = Proof::new();
        p.audited(t0);
        p.idle(t0);
        // More idling does not extend the deadline.
        p.idle(t0 + Duration::from_secs(4));
        assert!(p.expired(t0 + SELF_TEST_TIMEOUT));
        assert!(!p.is_live());
    }

    #[test]
    fn lost_events_end_live_until_a_new_self_test() {
        let t0 = Instant::now();
        let mut p = Proof::new();
        p.audited(t0);
        p.idle(t0);
        p.own_event();
        assert!(!p.lost(0));
        assert!(p.lost(3));
        assert!(!p.is_live());
        assert!(!p.lost(3), "the same loss is reported once");
        assert!(!p.own_event(), "may have been queued before the loss");
        p.idle(t0);
        assert!(p.own_event() && p.is_live());
    }

    #[test]
    fn a_repeated_self_test_keeps_live_until_it_fails() {
        let t0 = Instant::now();
        let mut p = Proof::new();
        p.audited(t0);
        p.idle(t0);
        p.own_event();
        let t1 = t0 + Duration::from_secs(60);
        p.audited(t1);
        assert!(p.is_live() && p.wants_read());
        assert!(!p.own_event() && p.is_live() && !p.wants_read());
        p.audited(t1);
        assert!(p.expired(t1 + SELF_TEST_TIMEOUT));
    }

    #[test]
    fn live_state_names_what_is_not_live() {
        let gap = |n: u32| (PathBuf::from(format!(r"C:\p{n}")), "sabit bağlantı".to_string());
        assert_eq!(state_of(true, &[], "x"), LiveState::Live);
        assert_eq!(state_of(false, &[], "sebep"), LiveState::Polling("sebep".into()));
        assert_eq!(state_of(false, &[gap(1)], "sebep"), LiveState::Polling("sebep".into()));
        let LiveState::Polling(why) = state_of(true, &[gap(1), gap(2)], "") else { panic!("must not be live") };
        assert!(why.contains(r"C:\p1") && why.contains("sabit bağlantı") && why.contains("1 klasör daha"), "{why}");
    }

    #[test]
    fn without_administrator_rights_it_says_so() {
        assert_eq!(live_blocker(false), Some("yönetici izni yok"));
        assert_eq!(live_blocker(true), None);
    }

    #[test]
    fn the_reader_must_be_the_process_in_the_event() {
        let exe = r"C:\Games\CoolGame.exe";
        let stamp = |exe: Option<&str>, started| ProcessStamp { exe: exe.map(String::from), started };
        let started = |live: Option<ProcessStamp>, name: Option<&str>| {
            reader_started(exe, live.as_ref(), || name.map(String::from))
        };
        assert_eq!(started(Some(stamp(Some(exe), 500)), None), 500);
        assert_eq!(started(Some(stamp(Some(r"c:/games/COOLGAME.exe"), 500)), None), 500);
        // Exited, or its pid belongs to something else by now.
        assert_eq!(started(None, None), GONE);
        assert_eq!(started(Some(stamp(Some(r"C:\Windows\explorer.exe"), 500)), None), GONE);
        // It hides its path: the name from the process list has to do.
        assert_eq!(started(Some(stamp(None, 500)), Some("coolgame.EXE")), 500);
        assert_eq!(started(Some(stamp(None, 500)), Some("other.exe")), GONE);
        assert_eq!(started(Some(stamp(None, 500)), None), GONE);
        // Without a start time nothing would keep the wrong one from freezing.
        assert_eq!(started(Some(stamp(Some(exe), 0)), None), GONE);
    }

    #[test]
    fn a_rescan_adds_files_but_no_other_browsers() {
        let now = [browser("A", &["a1", "leveldb/1.ldb", "leveldb/2.ldb", "gone"]), browser("Test", &["t1"])];
        let found = [browser("A", &["a1", "a2", "leveldb/2.ldb", "leveldb/3.ldb"]), browser("B", &["b1"])];
        let merged = merge_rescan(&now, &found);
        let files = |i: usize| -> Vec<&str> { merged[i].secret_files.iter().map(|f| f.to_str().unwrap()).collect() };
        assert_eq!(merged.len(), 2);
        // A file that is being replaced stays guarded; LevelDB's old ones never
        // come back.
        assert_eq!(files(0), ["a1", "leveldb/2.ldb", "gone", "a2", "leveldb/3.ldb"]);
        assert_eq!(files(1), ["t1"]);
    }

    #[test]
    fn only_proven_folders_are_left_out_of_polling() {
        let shared = Shared::new(vec![browser("A", &["/p/Default/Cookies", "/p/Local State"])]);
        assert_eq!(shared.to_poll(0).secret_files.len(), 2);
        shared.set_live(&[PathBuf::from("/p/Default")]);
        assert_eq!(shared.to_poll(0).secret_files, [PathBuf::from("/p/Local State")]);
        shared.set_live(&[]);
        assert_eq!(shared.to_poll(0).secret_files.len(), 2);
    }
}
