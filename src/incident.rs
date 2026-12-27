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
use std::sync::{Mutex, MutexGuard};

/// Older incidents are dropped beyond this many.
const MAX_INCIDENTS: usize = 200;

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
            Contained::Failed { .. } => {
                "Program durdurulamadı, hâlâ çalışıyor olabilir. İnternet bağlantını kes."
            }
        };
        format!(
            "{what} Çerezlerin okunmuş olabilir. Önemli hesaplarında tüm oturumları kapat ve \
             şifrelerini değiştir."
        )
    }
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
    /// The processes this incident is about, as they were when frozen.
    #[serde(skip)]
    processes: Vec<(u32, ProcessStamp)>,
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
}

impl Incidents {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, Store> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Record that `pid` read `file` and what [`platform::contain_tree`] did
    /// about it. Joins the open incident of the same process if there is one.
    /// Returns the id.
    pub fn add(&self, pid: u32, exe: &str, file: &str, done: Containment, log: &EventLog) -> u64 {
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
            merge_outcome(&mut known.outcome, outcome);
            return known.id;
        }

        store.last_id += 1;
        let id = store.last_id;
        store.items.push_back(Incident {
            id,
            time: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            pid,
            exe: exe.to_string(),
            files: vec![file.to_string()],
            outcome,
            open: true,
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
        id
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
                    Contained::Failed { reason: "resumed by the user".into(), frozen: left }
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
        incident.open = false;
        Ok(killed)
    }

    /// The user vouches for the program: close the incident and say which pids
    /// the caller must resume (the caller also lifts the network block of
    /// [`Incident::exe`]). Nothing is remembered for the next run.
    pub fn trust(&self, id: u64) -> Result<Trusted> {
        let mut store = self.lock();
        let incident = store.open(id)?;
        incident.open = false;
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
}
