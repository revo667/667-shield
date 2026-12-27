//! Incident records: which program read the user's browser secrets, what it
//! read and what was done about it.
//!
//! Kept in memory only, newest [`MAX_INCIDENTS`]. A record remembers exactly
//! which processes were contained, so that ending or resuming them later can
//! never hit an unrelated process that got the same pid since.

use crate::log::EventLog;
use crate::platform::{self, Contained, Containment, Ended, ProcessStamp};
use anyhow::{anyhow, Result};
use serde::Serialize;
use std::collections::VecDeque;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Older incidents are dropped beyond this many.
const MAX_INCIDENTS: usize = 200;

/// The reason of a [`Contained::Failed`] that is no failure.
const RESUMED: &str = "resumed by the user";

/// What to do whenever secrets may have been read.
const ADVICE: &str =
    "Çerezlerin okunmuş olabilir. Önemli hesaplarında tüm oturumları kapat ve şifrelerini değiştir.";

/// The incidents of this process, fed by every guard running in it.
pub fn shared() -> &'static Incidents {
    static SHARED: Incidents = Incidents::new();
    &SHARED
}

impl Contained {
    /// What to tell the user. The files were read before anything could be
    /// done, so no outcome promises that the secrets are safe.
    pub fn user_text(&self) -> String {
        let what = match self {
            Contained::Frozen(_) => "Program donduruldu.",
            Contained::AlreadyGone { frozen } if frozen.is_empty() => "Program dondurulamadan kapandı.",
            Contained::AlreadyGone { .. } => {
                "Program dondurulamadan kapandı, geride bıraktığı işlemler donduruldu."
            }
            Contained::Failed { reason, .. } if reason == RESUMED => {
                "Programı sen devam ettirdin, şu anda çalışıyor olabilir."
            }
            Contained::Failed { .. } => {
                "Program durdurulamadı, hâlâ çalışıyor olabilir. İnternet bağlantını kes."
            }
        };
        format!("{what} {ADVICE}")
    }
}

/// How the user closed an incident.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Ending {
    Terminated,
    Trusted,
}

/// One program caught reading browser secrets.
#[derive(Debug, Clone, Serialize)]
pub struct Incident {
    pub id: u64,
    /// Local time of the first read.
    pub time: String,
    pub pid: u32,
    pub exe: String,
    /// Files it read, in order, each listed once.
    pub files: Vec<String>,
    pub outcome: Contained,
    /// Still waiting for the user to end or trust the program.
    pub open: bool,
    /// `None` while open.
    pub ending: Option<Ending>,
    /// When something was last frozen for it.
    #[serde(skip)]
    frozen_at: Option<Instant>,
    /// The processes this incident is about, as they were when frozen.
    #[serde(skip)]
    processes: Vec<(u32, ProcessStamp)>,
}

/// A process that read a secret file, as it was when the read was noticed.
#[derive(Debug, Clone, Copy)]
pub struct Reader<'a> {
    pub pid: u32,
    pub exe: Option<&'a str>,
    /// See [`platform::contain_tree`].
    pub started: Option<u64>,
}

/// What [`Incidents::contain`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    pub id: u64,
    /// Worth telling the user: a new incident, or its outcome has changed.
    pub news: bool,
}

/// What [`Incidents::trust`] leaves for the caller to do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Trusted {
    /// Still frozen: resume these.
    pub resume: Vec<u32>,
    /// Was frozen, but the pid is gone or means another process now.
    pub skipped: Vec<u32>,
}

impl Incident {
    /// What to tell the user about it now.
    pub fn user_text(&self) -> String {
        match self.ending {
            None => self.outcome.user_text(),
            Some(Ending::Terminated) => format!("Program sonlandırıldı. {ADVICE}"),
            Some(Ending::Trusted) => "Bu programa güvendin, çalışmaya devam ediyor.".into(),
        }
    }

    /// When the reader started, if it could be identified.
    pub fn reader_started(&self) -> Option<u64> {
        self.stamp(self.pid).map(|s| s.started).filter(|&s| s != 0)
    }

    /// The frozen processes with their start times.
    pub fn frozen(&self) -> Vec<(u32, u64)> {
        let pids = self.outcome.frozen_pids().iter();
        pids.filter_map(|&pid| Some((pid, self.stamp(pid)?.started))).collect()
    }

    fn stamp(&self, pid: u32) -> Option<&ProcessStamp> {
        self.processes.iter().find(|(p, _)| *p == pid).map(|(_, s)| s)
    }

    /// Is this pid one of the frozen processes, and still the same one?
    fn holds_frozen(&self, pid: u32) -> bool {
        self.outcome.frozen_pids().contains(&pid)
            && self
                .stamp(pid)
                .is_some_and(|s| platform::find_process(pid).is_some_and(|now| s.unchanged(&now)))
    }

    /// The frozen pids, split into those still frozen and the others.
    fn sort_frozen(&self) -> Trusted {
        let (resume, skipped) =
            self.outcome.frozen_pids().iter().copied().partition(|&pid| self.holds_frozen(pid));
        Trusted { resume, skipped }
    }

    fn close(&mut self, ending: Ending) {
        self.open = false;
        self.ending = Some(ending);
    }

    fn add_file(&mut self, file: &str) {
        if !self.files.iter().any(|f| f == file) {
            self.files.push(file.to_string());
        }
    }
}

/// Take over a newer outcome for the same reader without forgetting a process
/// that an earlier one left frozen.
fn merge_outcome(old: &mut Contained, new: Contained) {
    let mut all = old.frozen_pids().to_vec();
    if let Contained::Frozen(pids) = &new {
        // Keeps the reader first when only its descendants were frozen so far.
        if !matches!(old, Contained::Frozen(_)) {
            all.retain(|p| !pids.contains(p));
            all.splice(0..0, pids.iter().copied());
        }
    }
    for p in new.frozen_pids() {
        if !all.contains(p) {
            all.push(*p);
        }
    }
    *old = match (&*old, new) {
        (Contained::Frozen(_), _) | (_, Contained::Frozen(_)) => Contained::Frozen(all),
        (_, Contained::Failed { reason, .. }) => Contained::Failed { reason, frozen: all },
        (_, Contained::AlreadyGone { .. }) => Contained::AlreadyGone { frozen: all },
    };
}

#[derive(Default)]
struct Store {
    last_id: u64,
    /// Oldest first.
    items: VecDeque<Incident>,
}

/// Thread-safe, bounded list of incidents.
#[derive(Default)]
pub struct Incidents {
    inner: Mutex<Store>,
    /// Held while containing: see [`Incidents::contain`].
    turn: Mutex<()>,
}

impl Incidents {
    pub const fn new() -> Self {
        Self { inner: Mutex::new(Store { last_id: 0, items: VecDeque::new() }), turn: Mutex::new(()) }
    }

    /// Freeze the reader of `file` with everything it started, and record it.
    /// One that is frozen already only gets the file added. The other arguments
    /// are those of [`platform::contain_tree`]; frozen processes count as
    /// `protected` without asking.
    ///
    /// Every guard has to contain through here. One reader is often noticed
    /// twice at the same time, and freezing it twice would take two resumes on
    /// Windows.
    pub fn contain(
        &self,
        reader: &Reader,
        file: &str,
        protected: &mut dyn FnMut(u32, &str, Option<&Path>) -> bool,
        log: &EventLog,
    ) -> Recorded {
        let _turn = self.turn.lock().unwrap_or_else(|e| e.into_inner());
        let &Reader { pid, exe, started } = reader;
        if self.frozen_for(pid, started).is_some() {
            if let Some(id) = self.add_file(pid, file) {
                return Recorded { id, news: false };
            }
        }
        let name = exe.unwrap_or("<unknown>");
        // A second firewall rule for the same program would only pile up.
        let blocked = self.lock().items.iter().any(|i| i.open && i.exe == name);
        let done = platform::contain_tree(
            pid,
            exe.filter(|_| !blocked),
            started,
            &mut |p, name, exe| self.is_frozen(p) || protected(p, name, exe),
            log,
        );
        self.record(pid, name, file, done, log)
    }

    /// How long ago this process was frozen, if it still is as far as we know.
    /// With a `started` of another process that had the pid, the answer is `None`.
    pub fn frozen_for(&self, pid: u32, started: Option<u64>) -> Option<Duration> {
        let store = self.lock();
        let incident = store.items.iter().find(|i| i.open && i.holds_frozen(pid))?;
        let same = started.is_none_or(|s| incident.stamp(pid).is_some_and(|stamp| stamp.started_at(s)));
        same.then(|| incident.frozen_at.map(|at| at.elapsed()).unwrap_or_default())
    }

    /// A process we froze reads files again: some other program resumed it.
    /// Resuming it here as well makes sure that no suspension of ours is left,
    /// so that it can be frozen anew and one resume still wakes it.
    pub fn resumed_elsewhere(&self, pid: u32, log: &EventLog) {
        if self.is_frozen(pid) {
            let _ = platform::resume_process(pid, log);
            self.mark_resumed(pid);
        }
    }

    /// Note another file in an open incident.
    pub fn note_file(&self, id: u64, file: &str) {
        if let Ok(incident) = self.lock().open(id) {
            incident.add_file(file);
        }
    }

    fn lock(&self) -> MutexGuard<'_, Store> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Record that `pid` read `file` and what [`platform::contain_tree`] did
    /// about it. Joins the open incident of the same process if there is one.
    /// Returns the id.
    pub fn add(&self, pid: u32, exe: &str, file: &str, done: Containment, log: &EventLog) -> u64 {
        self.record(pid, exe, file, done, log).id
    }

    fn record(&self, pid: u32, exe: &str, file: &str, done: Containment, log: &EventLog) -> Recorded {
        let Containment { outcome, processes } = done;
        let mut store = self.lock();
        let reader = processes.iter().find(|(p, _)| *p == pid).map(|(_, s)| s);
        let same_reader = |i: &Incident| match (i.stamp(pid), reader) {
            (Some(known), Some(now)) => known.unchanged(now),
            _ => true,
        };
        let known = store.items.iter_mut().find(|i| i.open && i.pid == pid && i.exe == exe && same_reader(i));
        if let Some(known) = known {
            known.add_file(file);
            for (p, stamp) in processes {
                match known.processes.iter_mut().find(|(k, _)| *k == p) {
                    Some(entry) => entry.1 = stamp,
                    None => known.processes.push((p, stamp)),
                }
            }
            if !outcome.frozen_pids().is_empty() {
                known.frozen_at = Some(Instant::now());
            }
            let before = known.outcome.clone();
            merge_outcome(&mut known.outcome, outcome);
            return Recorded { id: known.id, news: known.outcome != before };
        }

        store.last_id += 1;
        let id = store.last_id;
        store.items.push_back(Incident {
            id,
            time: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            pid,
            exe: exe.to_string(),
            files: vec![file.to_string()],
            frozen_at: (!outcome.frozen_pids().is_empty()).then(Instant::now),
            outcome,
            open: true,
            ending: None,
            processes,
        });
        let mut dropped = None;
        if store.items.len() > MAX_INCIDENTS {
            // The new one is open and last, so it is never the one to go.
            let at = store.items.iter().position(|i| !i.open).unwrap_or(0);
            dropped = store.items.remove(at).filter(|i| i.open);
        }
        drop(store);
        if let Some(old) = dropped {
            let left = old.sort_frozen().resume;
            let pids = if left.is_empty() { "none".to_string() } else { format!("{left:?}") };
            log.warn(
                "response",
                format!("too many open incidents — dropped #{} ({}); pids that stay frozen: {pids}", old.id, old.exe),
            );
        }
        Recorded { id, news: true }
    }

    /// All incidents, newest first.
    pub fn list(&self) -> Vec<Incident> {
        self.lock().items.iter().rev().cloned().collect()
    }

    /// A frozen process turned out to have read another file: note it in its
    /// incident and return the id. `None` if no open incident holds this
    /// process frozen; then it has to be contained.
    pub fn add_file(&self, pid: u32, file: &str) -> Option<u64> {
        let mut store = self.lock();
        let incident = store.items.iter_mut().find(|i| i.open && i.holds_frozen(pid))?;
        incident.add_file(file);
        Some(incident.id)
    }

    /// Is this process already frozen by an open incident? Ask before
    /// [`platform::contain_tree`], and for its descendants in `protected`:
    /// freezing twice needs two resumes on Windows.
    pub fn is_frozen(&self, pid: u32) -> bool {
        self.lock().items.iter().any(|i| i.open && i.holds_frozen(pid))
    }

    /// Someone resumed this process without closing its incident. It no longer
    /// counts as frozen, but `terminate` still covers it.
    pub fn mark_resumed(&self, pid: u32) {
        for i in self.lock().items.iter_mut().filter(|i| i.open) {
            let others = |pids: &[u32]| pids.iter().copied().filter(|p| *p != pid).collect::<Vec<u32>>();
            let left = others(i.outcome.frozen_pids());
            i.outcome = match &i.outcome {
                // "Frozen" is about the reader.
                Contained::Frozen(_) if pid == i.pid => {
                    Contained::Failed { reason: RESUMED.into(), frozen: left }
                }
                Contained::Frozen(_) => Contained::Frozen(left),
                Contained::AlreadyGone { .. } => Contained::AlreadyGone { frozen: left },
                Contained::Failed { reason, .. } => Contained::Failed { reason: reason.clone(), frozen: left },
            };
        }
    }

    /// Kill the reader and the processes frozen with it, each only if its pid
    /// still belongs to the recorded process. Returns the killed pids (none if
    /// all had exited) and closes the incident. If a pid is in use but not
    /// confirmed as the recorded process, or cannot be killed, this is an error
    /// and the incident stays open; the error text is for the user.
    pub fn terminate(&self, id: u64, log: &EventLog) -> Result<Vec<u32>> {
        // Locked to the end, so that nobody resumes what is being killed.
        let mut store = self.lock();
        let incident = store.open(id)?;
        let mut killed = Vec::new();
        let mut failed = 0;
        // A reader that was never identified can only be reported.
        let mut unconfirmed = matches!(incident.outcome, Contained::Failed { .. })
            && incident.stamp(incident.pid).is_none()
            && platform::find_process(incident.pid).is_some();
        for (pid, stamp) in &incident.processes {
            match platform::kill_if_same(*pid, stamp, log) {
                Ok(Ended::Killed) => killed.push(*pid),
                Ok(Ended::Gone) => {}
                Ok(Ended::Different) => {
                    unconfirmed = true;
                    log.warn("response", format!("pid {pid} is not known to be the same process — left alone"));
                }
                Err(e) => {
                    failed += 1;
                    log.warn("response", format!("could not terminate pid {pid}: {e}"));
                }
            }
        }
        if failed > 0 {
            return Err(anyhow!("{failed} işlem sonlandırılamadı. Yönetici olarak yeniden dene."));
        }
        if unconfirmed {
            return Err(anyhow!(
                "İşlem numarası artık başka bir programa ait olabilir. Kimliği doğrulanamayan işlem sonlandırılmadı."
            ));
        }
        incident.close(Ending::Terminated);
        Ok(killed)
    }

    /// The user vouches for the program: close the incident and say which pids
    /// the caller must resume (the caller also lifts the network block of
    /// [`Incident::exe`]). Nothing is remembered for the next run.
    pub fn trust(&self, id: u64) -> Result<Trusted> {
        let mut store = self.lock();
        let incident = store.open(id)?;
        incident.close(Ending::Trusted);
        Ok(incident.sort_frozen())
    }
}

impl Store {
    fn open(&mut self, id: u64) -> Result<&mut Incident> {
        self.items
            .iter_mut()
            .find(|i| i.id == id && i.open)
            .ok_or_else(|| anyhow!("Açık olay bulunamadı: {id}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Child, Command, Stdio};

    const GAME: &str = r"C:\Games\CoolGame.exe";
    /// Above every real pid, so nothing on this machine matches it.
    const NO_PID: u32 = 0x7fff_fff0;

    fn failed(frozen: &[u32]) -> Contained {
        Contained::Failed { reason: "x".into(), frozen: frozen.to_vec() }
    }

    fn gone() -> Contained {
        Contained::AlreadyGone { frozen: Vec::new() }
    }

    /// Record an outcome with the processes as they are now, as `contain_tree`
    /// would have returned it.
    fn add(all: &Incidents, pid: u32, exe: &str, file: &str, outcome: Contained, log: &EventLog) -> u64 {
        let mut pids = outcome.frozen_pids().to_vec();
        if matches!(outcome, Contained::Failed { .. }) {
            pids.insert(0, pid);
        }
        let processes = pids.into_iter().filter_map(|p| Some((p, platform::find_process(p)?))).collect();
        all.add(pid, exe, file, Containment { outcome, processes }, log)
    }

    /// Make the recorded identity of `pid` one that no longer fits.
    fn forget(all: &Incidents, pid: u32, started: u64) {
        for i in all.lock().items.iter_mut().filter(|i| i.open) {
            for (_, stamp) in i.processes.iter_mut().filter(|(p, _)| *p == pid) {
                *stamp = ProcessStamp { exe: Some(GAME.into()), started };
            }
        }
    }

    /// A harmless child of this test, killed when dropped.
    struct Sleeper(Child);

    impl Sleeper {
        fn start() -> Self {
            #[cfg(unix)]
            let mut cmd = Command::new("sleep");
            #[cfg(unix)]
            cmd.arg("60");
            #[cfg(windows)]
            let mut cmd = Command::new("ping");
            #[cfg(windows)]
            cmd.args(["-n", "60", "127.0.0.1"]);
            let child = cmd.stdout(Stdio::null()).spawn().unwrap();
            // Until exec has happened the child still shows this test's exe.
            for _ in 0..100 {
                let exe = platform::find_process(child.id()).and_then(|s| s.exe).unwrap_or_default().to_lowercase();
                if exe.contains("sleep") || exe.contains("ping") || exe.contains("coreutils") {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Sleeper(child)
        }
        fn running(&mut self) -> bool {
            self.0.try_wait().unwrap().is_none()
        }
    }

    impl Drop for Sleeper {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn files_read_by_one_process_share_an_incident() {
        let log = EventLog::new(false);
        let all = Incidents::new();
        let a = add(&all, NO_PID, GAME, "Cookies", gone(), &log);
        let b = add(&all, NO_PID, GAME, "Login Data", gone(), &log);
        add(&all, NO_PID, GAME, "Cookies", gone(), &log);
        assert_eq!(a, b);
        let list = all.list();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].files, ["Cookies", "Login Data"]);
        assert!(list[0].open);

        // Another exe under the same pid, or a closed incident, starts anew.
        assert_ne!(add(&all, NO_PID, "other.exe", "Cookies", gone(), &log), a);
        all.trust(a).unwrap();
        assert_ne!(add(&all, NO_PID, GAME, "Cookies", gone(), &log), a);
    }

    #[test]
    fn a_later_outcome_never_hides_frozen_processes() {
        let log = EventLog::new(false);
        let all = Incidents::new();
        let id = add(&all, NO_PID, GAME, "a", failed(&[]), &log);
        for (outcome, expected) in [
            (Contained::Frozen(vec![NO_PID]), Contained::Frozen(vec![NO_PID])),
            (gone(), Contained::Frozen(vec![NO_PID])),
            (Contained::Frozen(vec![NO_PID, NO_PID + 1]), Contained::Frozen(vec![NO_PID, NO_PID + 1])),
        ] {
            assert_eq!(add(&all, NO_PID, GAME, "a", outcome, &log), id);
            assert_eq!(all.list()[0].outcome, expected);
        }
    }

    #[test]
    fn user_text_never_promises_the_cookies_are_safe() {
        for outcome in [Contained::Frozen(vec![1]), gone(), failed(&[])] {
            let text = outcome.user_text();
            assert!(text.contains("Çerezlerin okunmuş olabilir"), "{text}");
            assert!(text.contains("oturum") && text.contains("şifre"), "{text}");
        }
    }

    #[test]
    fn keeps_only_the_newest() {
        let log = EventLog::new(false);
        let all = Incidents::new();
        for i in 0..MAX_INCIDENTS as u32 + 5 {
            add(&all, NO_PID + i % 8, &format!("{i}.exe"), "Cookies", gone(), &log);
        }
        let list = all.list();
        assert_eq!(list.len(), MAX_INCIDENTS);
        assert_eq!(list[0].exe, format!("{}.exe", MAX_INCIDENTS + 4), "newest first");
        assert_eq!(list.last().unwrap().exe, "5.exe");
    }

    #[test]
    fn terminate_kills_the_recorded_process_and_closes() {
        let log = EventLog::new(false);
        let mut child = Sleeper::start();
        let pid = child.0.id();
        let exe = platform::find_process(pid).unwrap().exe.unwrap();
        let all = Incidents::new();
        let id = add(&all, pid, &exe, "Cookies", Contained::Frozen(vec![pid]), &log);
        assert!(all.is_frozen(pid));
        assert_eq!(all.terminate(id, &log).unwrap(), [pid]);
        child.0.wait().unwrap();
        assert!(!all.list()[0].open);
        assert!(!all.is_frozen(pid));
        assert!(all.terminate(id, &log).is_err(), "already closed");
        assert!(all.terminate(id + 1, &log).is_err(), "unknown id");
    }

    #[test]
    fn terminate_refuses_when_the_pid_belongs_to_another_program() {
        let log = EventLog::new(false);
        let mut child = Sleeper::start();
        let pid = child.0.id();
        let all = Incidents::new();
        let id = add(&all, pid, GAME, "Cookies", Contained::Frozen(vec![pid]), &log);
        // As if the pid had been handed to a new program since.
        forget(&all, pid, 1);
        assert!(all.terminate(id, &log).is_err());
        assert!(child.running());
        assert!(!all.is_frozen(pid));
        assert_eq!(all.trust(id).unwrap(), Trusted { resume: vec![], skipped: vec![pid] });
    }

    #[test]
    fn a_gone_reader_leaves_nothing_to_kill() {
        // The pid is alive, but the reader was not: it is somebody else now.
        let log = EventLog::new(false);
        let mut child = Sleeper::start();
        let all = Incidents::new();
        let id = add(&all, child.0.id(), GAME, "Cookies", gone(), &log);
        assert!(all.terminate(id, &log).unwrap().is_empty());
        assert!(child.running());
        assert!(!all.list()[0].open);
    }

    #[test]
    fn a_running_program_that_cannot_be_verified_is_not_called_ended() {
        // Could not be frozen, and its start time could not be read.
        let log = EventLog::new(false);
        let mut child = Sleeper::start();
        let all = Incidents::new();
        let id = add(&all, child.0.id(), GAME, "Cookies", failed(&[]), &log);
        forget(&all, child.0.id(), 0);
        assert!(all.terminate(id, &log).is_err());
        assert!(child.running());
        assert!(all.list()[0].open);
    }

    #[test]
    fn trust_closes_and_returns_what_to_resume() {
        let log = EventLog::new(false);
        let child = Sleeper::start();
        let pid = child.0.id();
        let all = Incidents::new();
        let id = add(&all, pid, GAME, "Cookies", Contained::Frozen(vec![pid]), &log);
        assert_eq!(all.trust(id).unwrap(), Trusted { resume: vec![pid], skipped: vec![] });
        assert!(!all.list()[0].open);
        assert!(all.trust(id).is_err());
    }

    #[test]
    fn frozen_children_of_a_failed_reader_can_be_resumed_or_ended() {
        let log = EventLog::new(false);
        let mut reader = Sleeper::start();
        let mut child = Sleeper::start();
        let (r, c) = (reader.0.id(), child.0.id());
        let exe = platform::find_process(r).unwrap().exe.unwrap();
        let all = Incidents::new();

        let id = add(&all, r, &exe, "Cookies", failed(&[c]), &log);
        assert!(all.is_frozen(c) && !all.is_frozen(r));
        assert_eq!(all.trust(id).unwrap().resume, [c], "the reader was never frozen");

        // Reader identity unknown: end the children, but do not call it done.
        let id = add(&all, r, GAME, "Cookies", failed(&[c]), &log);
        forget(&all, r, 0);
        assert!(all.terminate(id, &log).is_err());
        child.0.wait().unwrap();
        assert!(reader.running());
        assert!(all.list()[0].open);

        let mut child = Sleeper::start();
        let c = child.0.id();
        let id = add(&all, r, &exe, "Cookies", failed(&[c]), &log);
        assert_eq!(all.terminate(id, &log).unwrap(), [r, c]);
        reader.0.wait().unwrap();
        child.0.wait().unwrap();
    }

    #[test]
    fn outcomes_merge_without_losing_frozen_children() {
        let log = EventLog::new(false);
        let all = Incidents::new();
        let (r, c, d) = (NO_PID, NO_PID + 1, NO_PID + 2);
        for (outcome, expected) in [
            (failed(&[c]), failed(&[c])),
            (failed(&[d]), failed(&[c, d])),
            (gone(), Contained::AlreadyGone { frozen: vec![c, d] }),
            (Contained::Frozen(vec![r]), Contained::Frozen(vec![r, c, d])),
            (failed(&[]), Contained::Frozen(vec![r, c, d])),
        ] {
            add(&all, r, GAME, "a", outcome, &log);
            assert_eq!(all.list()[0].outcome, expected);
        }
    }

    #[test]
    fn a_full_store_drops_closed_incidents_first() {
        let log = EventLog::new(false);
        let child = Sleeper::start();
        let pid = child.0.id();
        let all = Incidents::new();
        let first = add(&all, pid, GAME, "Cookies", Contained::Frozen(vec![pid]), &log);
        let mut ids = Vec::new();
        for i in 1..MAX_INCIDENTS {
            ids.push(add(&all, NO_PID, &format!("{i}.exe"), "Cookies", gone(), &log));
        }
        all.trust(ids[50]).unwrap();
        all.trust(ids[20]).unwrap();
        let has = |id: u64| all.list().iter().any(|i| i.id == id);

        add(&all, NO_PID, "a.exe", "Cookies", gone(), &log);
        assert!(!has(ids[20]) && has(ids[50]) && has(first), "oldest closed one goes first");
        add(&all, NO_PID, "b.exe", "Cookies", gone(), &log);
        assert!(!has(ids[50]) && has(first));
        assert!(log.is_empty(), "dropping closed incidents is routine");

        add(&all, NO_PID, "c.exe", "Cookies", gone(), &log);
        assert!(!has(first), "all open: the oldest goes");
        assert_eq!(all.list().len(), MAX_INCIDENTS);
        let events = log.snapshot();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].severity, crate::Severity::Warn);
        assert!(events[0].message.contains(&pid.to_string()), "{}", events[0].message);
    }

    #[test]
    fn terminate_never_calls_an_unconfirmed_reader_ended() {
        // The child is ours and is killed; the reader's pid no longer fits.
        let log = EventLog::new(false);
        let mut reader = Sleeper::start();
        let mut child = Sleeper::start();
        let (r, c) = (reader.0.id(), child.0.id());
        let all = Incidents::new();
        let id = add(&all, r, GAME, "Cookies", Contained::Frozen(vec![r, c]), &log);
        forget(&all, r, 1);
        assert!(all.terminate(id, &log).is_err());
        child.0.wait().unwrap();
        assert!(reader.running());
        assert!(all.list()[0].open);
    }

    #[test]
    fn stamps_are_taken_over_as_given() {
        // The pid got a new owner between freezing and recording.
        let log = EventLog::new(false);
        let mut child = Sleeper::start();
        let pid = child.0.id();
        let old = ProcessStamp { exe: Some(GAME.into()), started: 1 };
        for outcome in [Contained::Frozen(vec![pid]), failed(&[])] {
            let all = Incidents::new();
            let id = all.add(pid, GAME, "Cookies", Containment { outcome, processes: vec![(pid, old.clone())] }, &log);
            assert!(!all.is_frozen(pid));
            assert!(all.terminate(id, &log).is_err());
            assert!(child.running());
        }
    }

    #[test]
    fn a_new_process_with_the_same_pid_and_exe_is_a_new_incident() {
        let log = EventLog::new(false);
        let all = Incidents::new();
        let read = |started| {
            let stamp = ProcessStamp { exe: Some(GAME.into()), started };
            let done = Containment { outcome: Contained::Frozen(vec![NO_PID]), processes: vec![(NO_PID, stamp)] };
            all.add(NO_PID, GAME, "Cookies", done, &log)
        };
        let first = read(1_000_000);
        assert_eq!(read(1_000_000), first);
        assert_ne!(read(2_000_000), first);
    }

    #[test]
    fn a_resumed_process_is_no_longer_frozen() {
        let log = EventLog::new(false);
        let mut reader = Sleeper::start();
        let child = Sleeper::start();
        let (r, c) = (reader.0.id(), child.0.id());
        let all = Incidents::new();
        let id = add(&all, r, GAME, "Cookies", Contained::Frozen(vec![r, c]), &log);
        all.mark_resumed(c);
        assert!(!all.is_frozen(c) && all.is_frozen(r));
        assert_eq!(all.list()[0].outcome, Contained::Frozen(vec![r]));
        all.mark_resumed(r);
        assert!(!all.is_frozen(r));
        assert!(matches!(&all.list()[0].outcome, Contained::Failed { frozen, .. } if frozen.is_empty()));
        // Still part of the incident.
        assert_eq!(all.terminate(id, &log).unwrap(), [r, c]);
        reader.0.wait().unwrap();
    }

    #[test]
    fn a_frozen_process_can_get_more_files() {
        let log = EventLog::new(false);
        let child = Sleeper::start();
        let pid = child.0.id();
        let all = Incidents::new();
        assert_eq!(all.add_file(pid, "Cookies"), None);
        let id = add(&all, pid, GAME, "Cookies", Contained::Frozen(vec![pid]), &log);
        assert_eq!(all.add_file(pid, "Login Data"), Some(id));
        assert_eq!(all.list()[0].files, ["Cookies", "Login Data"]);
        all.mark_resumed(pid);
        assert_eq!(all.add_file(pid, "Web Data"), None, "has to be contained again");
    }

    #[test]
    fn only_one_of_two_answers_counts() {
        let log = EventLog::new(false);
        let mut child = Sleeper::start();
        let pid = child.0.id();
        let all = Incidents::new();
        let id = add(&all, pid, GAME, "Cookies", Contained::Frozen(vec![pid]), &log);
        let (trusted, ended) = std::thread::scope(|s| {
            let a = s.spawn(|| all.trust(id).is_ok());
            let b = s.spawn(|| all.terminate(id, &log).is_ok());
            (a.join().unwrap(), b.join().unwrap())
        });
        assert!(trusted != ended);
        if ended {
            child.0.wait().unwrap();
        }
        assert_eq!(child.running(), trusted);
    }

    #[test]
    fn a_reader_is_contained_once_however_often_it_is_noticed() {
        let log = EventLog::new(false);
        let mut child = Sleeper::start();
        let pid = child.0.id();
        let now = platform::find_process(pid).unwrap();
        let exe = now.exe.clone().unwrap();
        let all = Incidents::new();
        let reader = Reader { pid, exe: Some(&exe), started: Some(now.started) };
        let mut nobody = |_: u32, _: &str, _: Option<&std::path::Path>| false;
        let first = all.contain(&reader, "Cookies", &mut nobody, &log);
        assert!(first.news);
        assert!(all.frozen_for(pid, Some(now.started)).is_some());
        let again = all.contain(&reader, "Login Data", &mut nobody, &log);
        assert_eq!((again.id, again.news), (first.id, false));
        assert_eq!(all.list()[0].files, ["Cookies", "Login Data"]);
        let froze = log.snapshot().iter().filter(|e| e.message.starts_with("suspended pid")).count();
        assert_eq!(froze, 1);

        // Another process had this pid when the file was read.
        let gone = Reader { started: Some(1), exe: Some(GAME), ..reader };
        assert!(all.frozen_for(pid, Some(1)).is_none());
        let other = all.contain(&gone, "Cookies", &mut nobody, &log);
        assert_ne!(other.id, first.id);
        assert!(matches!(all.list()[0].outcome, Contained::AlreadyGone { .. }));

        // Resumed by another program: frozen again on its next read.
        all.resumed_elsewhere(pid, &log);
        assert!(!all.is_frozen(pid));
        let back = all.contain(&reader, "Web Data", &mut nobody, &log);
        assert_eq!((back.id, back.news), (first.id, true));
        assert!(all.is_frozen(pid));
        all.terminate(first.id, &log).unwrap();
        child.0.wait().unwrap();
    }

    #[test]
    fn text_after_a_deliberate_choice_does_not_speak_of_failure() {
        let log = EventLog::new(false);
        let mut child = Sleeper::start();
        let pid = child.0.id();
        let all = Incidents::new();
        let id = add(&all, pid, GAME, "Cookies", Contained::Frozen(vec![pid]), &log);
        assert!(all.list()[0].user_text().contains("donduruldu"));
        all.mark_resumed(pid);
        let text = all.list()[0].user_text();
        assert!(!text.contains("durdurulamadı") && text.contains("devam ettir"), "{text}");
        assert!(text.contains("Çerezlerin okunmuş olabilir"), "{text}");
        all.trust(id).unwrap();
        let text = all.list()[0].user_text();
        assert!(!text.contains("durdurulamadı") && text.contains("güven"), "{text}");

        let id = add(&all, pid, GAME, "Cookies", Contained::Frozen(vec![pid]), &log);
        all.terminate(id, &log).unwrap();
        child.0.wait().unwrap();
        let text = all.list()[0].user_text();
        assert!(text.contains("sonlandırıldı") && text.contains("Çerezlerin okunmuş olabilir"), "{text}");
    }
}
