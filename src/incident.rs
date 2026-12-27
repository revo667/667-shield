//! Incident records: which program read the user's browser secrets, what it
//! read and what was done about it.
//!
//! Kept in memory only, newest [`MAX_INCIDENTS`]. A record remembers exactly
//! which processes were contained, so that ending or resuming them later can
//! never hit an unrelated process that got the same pid since.

use crate::log::EventLog;
use crate::platform::{self, Contained, Ended, ProcessStamp};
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
            Contained::AlreadyGone => "Program dondurulamadan kapandı.",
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
    /// The processes this incident is about, as they were when recorded.
    #[serde(skip)]
    stamps: Vec<(u32, ProcessStamp)>,
}

impl Incident {
    /// The processes frozen for this incident that still exist.
    fn still_frozen(&self) -> Vec<u32> {
        let frozen = self.outcome.frozen_pids();
        self.stamps
            .iter()
            .filter(|(pid, stamp)| {
                frozen.contains(pid) && platform::find_process(*pid).is_some_and(|now| stamp.same_as(&now))
            })
            .map(|(pid, _)| *pid)
            .collect()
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
        (Contained::Failed { reason, .. }, Contained::AlreadyGone) if !all.is_empty() => {
            Contained::Failed { reason: reason.clone(), frozen: all }
        }
        (_, Contained::AlreadyGone) => Contained::AlreadyGone,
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

    /// Record that `pid` read `file`, right after containing it. Joins the open
    /// incident of the same pid and exe if there is one. Returns the id.
    pub fn add(&self, pid: u32, exe: &str, file: &str, outcome: Contained, log: &EventLog) -> u64 {
        // Looked up before taking the lock. Frozen processes cannot exit by
        // themselves, so their pids still mean what they did when frozen.
        let mut stamps: Vec<(u32, ProcessStamp)> = outcome
            .frozen_pids()
            .iter()
            .filter_map(|&p| Some((p, platform::find_process(p)?)))
            .collect();
        // A reader that is not frozen may have been replaced since.
        if matches!(outcome, Contained::Failed { .. }) {
            let reader = platform::find_process(pid)
                .filter(|now| now.exe.is_some() && platform::same_file_name(Some(exe), now.exe.as_deref()));
            if let Some(now) = reader {
                stamps.insert(0, (pid, now));
            }
        }

        let mut store = self.lock();
        if let Some(known) = store.items.iter_mut().find(|i| i.open && i.pid == pid && i.exe == exe) {
            if !known.files.iter().any(|f| f == file) {
                known.files.push(file.to_string());
            }
            for (p, stamp) in stamps {
                match known.stamps.iter_mut().find(|(k, _)| *k == p) {
                    Some(entry) => entry.1 = stamp,
                    None => known.stamps.push((p, stamp)),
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
            stamps,
        });
        let mut dropped = None;
        if store.items.len() > MAX_INCIDENTS {
            // The new one is open and last, so it is never the one to go.
            let at = store.items.iter().position(|i| !i.open).unwrap_or(0);
            dropped = store.items.remove(at).filter(|i| i.open);
        }
        drop(store);
        if let Some(old) = dropped {
            let left = old.still_frozen();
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

    /// Is this process already frozen by an open incident? Ask before
    /// [`platform::contain_tree`]: freezing twice needs two resumes on Windows.
    pub fn is_frozen(&self, pid: u32) -> bool {
        let known: Vec<ProcessStamp> = self
            .lock()
            .items
            .iter()
            .filter(|i| i.open && i.outcome.frozen_pids().contains(&pid))
            .flat_map(|i| i.stamps.iter().filter(|(p, _)| *p == pid).map(|(_, s)| s.clone()))
            .collect();
        !known.is_empty()
            && platform::find_process(pid).is_some_and(|now| known.iter().any(|s| s.same_as(&now)))
    }

    /// Kill the reader and the processes frozen with it, each only if its pid
    /// still belongs to the recorded process. Returns the killed pids (none if
    /// all had exited) and closes the incident. On an error the incident stays
    /// open; the error text is for the user.
    pub fn terminate(&self, id: u64, log: &EventLog) -> Result<Vec<u32>> {
        let Incident { pid: reader, outcome, stamps, .. } = self.open_incident(id)?;
        // Alive but never identified: what else was frozen can be ended, but
        // the incident is not over.
        let unverified = matches!(outcome, Contained::Failed { .. })
            && !stamps.iter().any(|(p, _)| *p == reader)
            && platform::find_process(reader).is_some();
        let (mut killed, mut different, mut failed) = (Vec::new(), 0, 0);
        for (pid, stamp) in &stamps {
            match platform::kill_if_same(*pid, stamp, log) {
                Ok(Ended::Killed) => killed.push(*pid),
                Ok(Ended::Gone) => {}
                Ok(Ended::Different) => {
                    different += 1;
                    log.warn("response", format!("pid {pid} now belongs to another process — left alone"));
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
        if unverified {
            return Err(anyhow!("Programın kimliği doğrulanamadı, sonlandırılmadı."));
        }
        if killed.is_empty() && different > 0 {
            return Err(anyhow!("Bu işlem numarası artık başka bir programa ait, sonlandırılmadı."));
        }
        self.close(id);
        Ok(killed)
    }

    /// The user vouches for the program: close the incident and return the
    /// pids the caller must resume (the caller also lifts the network block of
    /// [`Incident::exe`]). Nothing is remembered for the next run.
    pub fn trust(&self, id: u64) -> Result<Vec<u32>> {
        let incident = self.open_incident(id)?;
        self.close(id);
        Ok(incident.still_frozen())
    }

    fn open_incident(&self, id: u64) -> Result<Incident> {
        self.lock()
            .items
            .iter()
            .find(|i| i.id == id && i.open)
            .cloned()
            .ok_or_else(|| anyhow!("Açık olay bulunamadı: {id}"))
    }

    fn close(&self, id: u64) {
        if let Some(i) = self.lock().items.iter_mut().find(|i| i.id == id) {
            i.open = false;
        }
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
        let a = all.add(NO_PID, GAME, "Cookies", Contained::AlreadyGone, &log);
        let b = all.add(NO_PID, GAME, "Login Data", Contained::AlreadyGone, &log);
        all.add(NO_PID, GAME, "Cookies", Contained::AlreadyGone, &log);
        assert_eq!(a, b);
        let list = all.list();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].files, ["Cookies", "Login Data"]);
        assert!(list[0].open);

        // Another exe under the same pid, or a closed incident, starts anew.
        assert_ne!(all.add(NO_PID, "other.exe", "Cookies", Contained::AlreadyGone, &log), a);
        all.trust(a).unwrap();
        assert_ne!(all.add(NO_PID, GAME, "Cookies", Contained::AlreadyGone, &log), a);
    }

    #[test]
    fn a_later_outcome_never_hides_frozen_processes() {
        let log = EventLog::new(false);
        let all = Incidents::new();
        let id = all.add(NO_PID, GAME, "a", failed(&[]), &log);
        for (outcome, expected) in [
            (Contained::Frozen(vec![NO_PID]), Contained::Frozen(vec![NO_PID])),
            (Contained::AlreadyGone, Contained::Frozen(vec![NO_PID])),
            (Contained::Frozen(vec![NO_PID, NO_PID + 1]), Contained::Frozen(vec![NO_PID, NO_PID + 1])),
        ] {
            assert_eq!(all.add(NO_PID, GAME, "a", outcome, &log), id);
            assert_eq!(all.list()[0].outcome, expected);
        }
    }

    #[test]
    fn user_text_never_promises_the_cookies_are_safe() {
        for outcome in [Contained::Frozen(vec![1]), Contained::AlreadyGone, failed(&[])] {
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
            all.add(NO_PID + i % 8, &format!("{i}.exe"), "Cookies", Contained::AlreadyGone, &log);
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
        let id = all.add(pid, &exe, "Cookies", Contained::Frozen(vec![pid]), &log);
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
        let id = all.add(pid, GAME, "Cookies", Contained::Frozen(vec![pid]), &log);
        // As if the pid had been handed to a new program since.
        all.lock().items[0].stamps[0].1.exe = Some(GAME.into());
        assert!(all.terminate(id, &log).is_err());
        assert!(child.running());
        assert!(!all.is_frozen(pid));
        assert!(all.trust(id).unwrap().is_empty(), "nothing of ours to resume");
    }

    #[test]
    fn a_gone_reader_leaves_nothing_to_kill() {
        // The pid is alive, but the reader was not: it is somebody else now.
        let log = EventLog::new(false);
        let mut child = Sleeper::start();
        let all = Incidents::new();
        let id = all.add(child.0.id(), GAME, "Cookies", Contained::AlreadyGone, &log);
        assert!(all.terminate(id, &log).unwrap().is_empty());
        assert!(child.running());
        assert!(!all.list()[0].open);
    }

    #[test]
    fn a_running_program_that_cannot_be_verified_is_not_called_ended() {
        // Could not be frozen, and the pid shows a different program.
        let log = EventLog::new(false);
        let mut child = Sleeper::start();
        let all = Incidents::new();
        let id = all.add(child.0.id(), GAME, "Cookies", failed(&[]), &log);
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
        let id = all.add(pid, GAME, "Cookies", Contained::Frozen(vec![pid]), &log);
        assert_eq!(all.trust(id).unwrap(), [pid]);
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

        let id = all.add(r, &exe, "Cookies", failed(&[c]), &log);
        assert!(all.is_frozen(c) && !all.is_frozen(r));
        assert_eq!(all.trust(id).unwrap(), [c], "the reader was never frozen");

        // Reader identity unknown: end the children, but do not call it done.
        let id = all.add(r, GAME, "Cookies", failed(&[c]), &log);
        assert!(all.terminate(id, &log).is_err());
        child.0.wait().unwrap();
        assert!(reader.running());
        assert!(all.list()[0].open);

        let mut child = Sleeper::start();
        let c = child.0.id();
        let id = all.add(r, &exe, "Cookies", failed(&[c]), &log);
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
            (Contained::AlreadyGone, failed(&[c, d])),
            (Contained::Frozen(vec![r]), Contained::Frozen(vec![r, c, d])),
            (failed(&[]), Contained::Frozen(vec![r, c, d])),
        ] {
            all.add(r, GAME, "a", outcome, &log);
            assert_eq!(all.list()[0].outcome, expected);
        }
    }

    #[test]
    fn a_full_store_drops_closed_incidents_first() {
        let log = EventLog::new(false);
        let child = Sleeper::start();
        let pid = child.0.id();
        let all = Incidents::new();
        let first = all.add(pid, GAME, "Cookies", Contained::Frozen(vec![pid]), &log);
        let mut ids = Vec::new();
        for i in 1..MAX_INCIDENTS {
            ids.push(all.add(NO_PID, &format!("{i}.exe"), "Cookies", Contained::AlreadyGone, &log));
        }
        all.trust(ids[50]).unwrap();
        all.trust(ids[20]).unwrap();
        let has = |id: u64| all.list().iter().any(|i| i.id == id);

        all.add(NO_PID, "a.exe", "Cookies", Contained::AlreadyGone, &log);
        assert!(!has(ids[20]) && has(ids[50]) && has(first), "oldest closed one goes first");
        all.add(NO_PID, "b.exe", "Cookies", Contained::AlreadyGone, &log);
        assert!(!has(ids[50]) && has(first));
        assert!(log.is_empty(), "dropping closed incidents is routine");

        all.add(NO_PID, "c.exe", "Cookies", Contained::AlreadyGone, &log);
        assert!(!has(first), "all open: the oldest goes");
        assert_eq!(all.list().len(), MAX_INCIDENTS);
        let events = log.snapshot();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].severity, crate::Severity::Warn);
        assert!(events[0].message.contains(&pid.to_string()), "{}", events[0].message);
    }
}
