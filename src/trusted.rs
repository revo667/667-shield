//! Programs the user vouched for with `shield667 trust`.
//!
//! The list lives in `%ProgramData%\667Shield\trusted.json`. A program is known
//! by its path and SHA-256, so a changed file is not trusted any more. A shared
//! runtime (`java`, `powershell`...) is only ever trusted as one running
//! process: vouching for the program would vouch for every script.
//!
//! The folder belongs to administrators. The list itself can be read by
//! everyone, because the guard usually runs without administrator rights, and it
//! is used only if nobody but administrators could have written it.
//!
//! The guard is another process than the command. It notices that the list
//! changed, closes the matching incidents and resumes what they had frozen. In
//! the other direction, the command learns what an incident number means from
//! `incidents.json` in the same folder, written by a guard with administrator
//! rights, or else from the running panel.

use crate::platform::is_shared_runtime;
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[cfg(windows)]
pub use native::{export, list_path, run, trust_open};

/// File name of the list.
pub const FILE: &str = "trusted.json";
/// Larger than any real list.
const MAX_BYTES: u64 = 1 << 20;

/// What the user vouched for.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct List {
    programs: Vec<Program>,
    processes: Vec<Process>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Program {
    path: String,
    sha256: String,
}

/// One running process, by pid and start time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Process {
    pid: u32,
    started: u64,
}

fn same_path(a: &str, b: &str) -> bool {
    let plain = |p: &str| p.replace('/', "\\").to_lowercase();
    plain(a) == plain(b)
}

impl List {
    /// Vouch for this content at this path. Shared runtimes are left out.
    pub fn trust_program(&mut self, path: &str, sha256: &str) {
        self.programs.retain(|p| !same_path(&p.path, path));
        if !is_shared_runtime(path) {
            self.programs.push(Program { path: path.into(), sha256: sha256.into() });
        }
    }

    /// Vouch for one running process.
    pub fn trust_process(&mut self, pid: u32, started: u64) {
        if started != 0 && !self.has_process(pid, started) {
            self.processes.push(Process { pid, started });
        }
    }

    pub fn has_process(&self, pid: u32, started: u64) -> bool {
        started != 0 && self.processes.iter().any(|p| p.pid == pid && p.started == started)
    }

    /// The SHA-256 the program at `path` must have to be trusted.
    pub fn hash_of(&self, path: &str) -> Option<&str> {
        let known = self.programs.iter().find(|p| same_path(&p.path, path));
        known.filter(|_| !is_shared_runtime(path)).map(|p| p.sha256.as_str())
    }
}

/// The list as the guard sees it, read again whenever the file changes.
pub struct Watched {
    path: Option<PathBuf>,
    /// Refuses a file that somebody else could have written.
    check: fn(&File) -> Result<()>,
    seen: Option<(SystemTime, u64)>,
    pub list: List,
    /// Why the current file is not used; for the log.
    pub problem: Option<String>,
}

impl Watched {
    pub fn new(path: Option<PathBuf>, check: fn(&File) -> Result<()>) -> Self {
        Self { path, check, seen: None, list: List::default(), problem: None }
    }

    /// Read the list if it has changed, and say whether it has. One that cannot
    /// be used trusts nobody.
    pub fn refresh(&mut self) -> bool {
        let Some(path) = &self.path else { return false };
        let now = std::fs::metadata(path).ok().and_then(|m| Some((m.modified().ok()?, m.len())));
        if now == self.seen {
            return false;
        }
        self.seen = now;
        self.problem = None;
        self.list = List::default();
        if now.is_some() {
            match read(path, self.check) {
                Ok(list) => self.list = list,
                Err(e) => self.problem = Some(format!("güvenilenler listesi kullanılmıyor: {e:#}")),
            }
        }
        true
    }
}

fn read(path: &Path, check: fn(&File) -> Result<()>) -> Result<List> {
    // Checked on the open handle, so what is read is what was checked.
    let file = File::open(path).with_context(|| path.display().to_string())?;
    check(&file)?;
    let mut text = Vec::new();
    file.take(MAX_BYTES).read_to_end(&mut text)?;
    serde_json::from_slice(&text).context("liste bozuk")
}

/// SHA-256 of a file, as lower-case hex.
pub fn sha256_of(path: &Path) -> std::io::Result<String> {
    use sha2::{Digest, Sha256};
    let mut file = File::open(path)?;
    let mut hash = Sha256::new();
    std::io::copy(&mut file, &mut hash)?;
    Ok(hash.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Does this security descriptor (in SDDL, owner and DACL) belong to
/// administrators or SYSTEM, and let nobody else do more than read? Anything
/// not understood counts as no.
#[cfg_attr(not(windows), allow(dead_code))]
fn admins_write_only(sddl: &str) -> bool {
    const READ: [&str; 4] = ["FR", "FRFX", "0x120089", "0x1200a9"];
    let Some((owner, dacl)) = sddl.split_once("D:") else { return false };
    if !matches!(owner, "O:BA" | "O:SY") {
        return false;
    }
    let Some((_flags, aces)) = dacl.split_once('(') else { return false };
    let Some(aces) = aces.strip_suffix(')') else { return false };
    aces.split(")(").all(|ace| match ace.split(';').collect::<Vec<_>>()[..] {
        ["D", ..] => true,
        ["A", _, rights, "", "", who] => matches!(who, "BA" | "SY") || READ.contains(&rights),
        _ => false,
    })
}

/// An open incident, as told to the `trust` command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Open {
    pub id: u64,
    pub pid: u32,
    /// Start time of the reader, if it was identified.
    pub started: Option<u64>,
    pub exe: String,
    /// Frozen processes with their start times.
    pub frozen: Vec<(u32, u64)>,
}

impl Open {
    pub fn all(incidents: &crate::incident::Incidents) -> Vec<Open> {
        let open = incidents.list().into_iter().filter(|i| i.open);
        open.map(|i| Open {
            id: i.id,
            pid: i.pid,
            started: i.reader_started(),
            frozen: i.frozen(),
            exe: i.exe,
        })
        .collect()
    }
}

/// Find incident `id`. `file` comes from a place only administrators can write;
/// `panel` from a local web server that any program could imitate. The second
/// value tells whether the answer can be relied on.
#[cfg_attr(not(windows), allow(dead_code))]
fn pick(id: u64, file: Option<&[Open]>, panel: Option<&[Open]>) -> Result<(Open, bool)> {
    let find = |all: Option<&[Open]>| all.and_then(|a| a.iter().find(|o| o.id == id).cloned());
    match (find(file), find(panel)) {
        (Some(a), Some(b)) if (a.pid, &a.exe) != (b.pid, &b.exe) => bail!(
            "{id} numaralı iki farklı olay var: {} ve {}. Numara yerine programın yolunu yaz.",
            a.exe,
            b.exe
        ),
        (Some(a), _) => Ok((a, true)),
        (None, Some(b)) => Ok((b, false)),
        (None, None) => Err(anyhow!("Açık olay bulunamadı: {id}. Koruma çalışıyor mu?")),
    }
}

#[cfg(windows)]
mod native {
    use super::*;
    use crate::log::EventLog;
    use crate::platform;
    use std::io::Write;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::ptr::null_mut;
    use windows_sys::core::w;
    use windows_sys::Win32::Foundation::{LocalFree, GENERIC_WRITE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, SECURITY_ATTRIBUTES,
    };
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL};

    const INCIDENTS: &str = "incidents.json";

    /// What a guard with administrator rights writes for the `trust` command.
    #[derive(Serialize, Deserialize)]
    struct Export {
        /// The guard, so that a leftover of an earlier one is not believed.
        pid: u32,
        started: u64,
        incidents: Vec<Open>,
    }

    /// Where the list is. Not checked and not created: see [`Watched`].
    pub fn list_path() -> Option<PathBuf> {
        let base = crate::browser_shield::WinDirs::current().program_data;
        (!base.is_empty()).then(|| Path::new(&base).join("667Shield").join(FILE))
    }

    impl Watched {
        /// The real list.
        pub fn system() -> Self {
            Self::new(list_path(), written_by_admins)
        }
    }

    /// Could only administrators have written this open file?
    fn written_by_admins(file: &File) -> Result<()> {
        let (mut sd, mut text) = (null_mut(), null_mut());
        let what = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        // SAFETY: the handle is open; what Windows allocates is NUL-terminated,
        // copied while valid and freed once.
        let sddl = unsafe {
            let handle = file.as_raw_handle();
            let code =
                GetSecurityInfo(handle, SE_FILE_OBJECT, what, null_mut(), null_mut(), null_mut(), null_mut(), &mut sd);
            if code != 0 {
                return Err(std::io::Error::from_raw_os_error(code as i32)).context("dosyanın izinleri okunamadı");
            }
            let ok =
                ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1, what, &mut text, null_mut());
            let mut sddl = String::new();
            if ok != 0 {
                let len = (0..).take_while(|&i| *text.add(i) != 0).count();
                sddl = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
                LocalFree(text.cast());
            }
            LocalFree(sd);
            sddl
        };
        if !admins_write_only(&sddl) {
            bail!("dosyayı yönetici olmayanlar da değiştirebilir ({sddl})");
        }
        Ok(())
    }

    /// Create a file that administrators own and everybody may read.
    fn create_readable(path: &Path) -> std::io::Result<File> {
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let sddl = w!("O:BAG:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;BU)");
        let mut sd = null_mut();
        // SAFETY: the strings are NUL-terminated; `sd` is used while valid and
        // freed once; the handle is checked before it is wrapped.
        unsafe {
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &mut sd, null_mut()) == 0 {
                return Err(std::io::Error::last_os_error());
            }
            let attributes = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            };
            let handle =
                CreateFileW(wide.as_ptr(), GENERIC_WRITE, 0, &attributes, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, null_mut());
            let error = std::io::Error::last_os_error();
            LocalFree(sd);
            if handle == INVALID_HANDLE_VALUE {
                return Err(error);
            }
            Ok(File::from_raw_handle(handle))
        }
    }

    /// Put `text` at `path` in one step.
    fn replace(path: &Path, text: &[u8], create: fn(&Path) -> std::io::Result<File>) -> std::io::Result<()> {
        let temp = path.with_extension("tmp");
        let _ = std::fs::remove_file(&temp);
        let mut file = create(&temp)?;
        file.write_all(text)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, path)
    }

    /// Tell the `trust` command which incidents are open. `state` comes from
    /// `winaudit::protected_state_dir`; the file inherits its permissions.
    pub fn export(state: &Path, open: &[Open]) -> Result<()> {
        let pid = std::process::id();
        let started = platform::find_process(pid).map_or(0, |p| p.started);
        let text = serde_json::to_vec(&Export { pid, started, incidents: open.to_vec() })?;
        replace(&state.join(INCIDENTS), &text, |p| File::create_new(p)).context("olay listesi yazılamadı")
    }

    fn exported(state: &Path) -> Option<Vec<Open>> {
        let text = std::fs::read(state.join(INCIDENTS)).ok()?;
        let export: Export = serde_json::from_slice(&text).ok()?;
        let writer = platform::find_process(export.pid)?;
        (export.started != 0 && writer.started == export.started).then_some(export.incidents)
    }

    /// The full, real path of a program, as Windows reports it for a process.
    fn program_path(target: &str) -> Result<String> {
        let real = std::fs::canonicalize(target).with_context(|| format!("program bulunamadı: {target}"))?;
        if !real.is_file() {
            bail!("bu bir program dosyası değil: {}", real.display());
        }
        let real = real.to_str().context("program yolu geçersiz")?;
        Ok(match (real.strip_prefix(r"\\?\UNC\"), real.strip_prefix(r"\\?\")) {
            (Some(share), _) => format!(r"\\{share}"),
            (None, Some(local)) => local.into(),
            (None, None) => real.into(),
        })
    }

    /// `shield667 trust <id|exe>`: remember the program, then resume what was
    /// frozen because of it and give it its network back.
    pub fn run(target: &str, confirmed: bool, log: &EventLog) -> Result<()> {
        if !platform::is_elevated() {
            bail!("Bir programa güvenmek yönetici izni ister: komut satırını yönetici olarak aç.");
        }
        let state = crate::winaudit::protected_state_dir()?;
        let file = exported(&state);
        let mut incidents = Vec::new();
        let exe = match target.parse::<u64>() {
            Ok(id) => {
                let panel = crate::webui::running_incidents();
                let (incident, proven) = pick(id, file.as_deref(), panel.as_deref())?;
                println!("Olay {id}: {} (pid {})", incident.exe, incident.pid);
                if !proven && !confirmed {
                    bail!(
                        "Bu bilgi panelden geldi ve doğrulanamıyor. Programı tanıyorsan onayla:\n  \
                         shield667 trust {id} --confirm"
                    );
                }
                let exe = incident.exe.clone();
                incidents.push(incident);
                exe
            }
            Err(_) => {
                let exe = program_path(target)?;
                incidents.extend(file.into_iter().flatten().filter(|o| same_path(&o.exe, &exe)));
                exe
            }
        };

        remember(&state, &exe, &incidents, target.parse::<u64>().is_ok(), log)
    }

    /// The dashboard already owns the incident. Never ask it over HTTP
    /// from its own request handler or accept a path supplied by a caller.
    pub fn trust_open(item: Open, log: &EventLog) -> Result<()> {
        if !platform::is_elevated() {
            bail!("Yönetici izni gerekli.");
        }
        let state = crate::winaudit::protected_state_dir()?;
        remember(&state, &item.exe, std::slice::from_ref(&item), true, log)
    }

    fn remember(state: &Path, exe: &str, incidents: &[Open], by_id: bool, log: &EventLog) -> Result<()> {
        let path = state.join(FILE);
        let mut list = if path.exists() { read(&path, written_by_admins)? } else { List::default() };
        // Processes that have ended need no entry.
        list.processes.retain(|p| platform::find_process(p.pid).is_some_and(|now| now.started == p.started));
        if is_shared_runtime(exe) {
            let running = |o: &&Open| {
                o.started.is_some_and(|s| platform::find_process(o.pid).is_some_and(|now| now.started == s))
            };
            let Some((pid, started)) = incidents
                .iter()
                .find(running)
                .filter(|_| by_id)
                .and_then(|o| Some((o.pid, o.started?)))
            else {
                bail!(
                    "{exe} başka programları da çalıştırır, bu yüzden ona kalıcı olarak güvenilemez. \
                     Yalnızca açık bir olayın hâlâ çalışan işlemine, olay numarasıyla güvenebilirsin."
                );
            };
            list.trust_process(pid, started);
            println!("Yalnızca bu işleme güvenildi: {exe} (pid {pid}). Yeniden açılırsa tekrar denetlenir.");
        } else {
            let sha256 = sha256_of(Path::new(exe)).with_context(|| format!("program okunamadı: {exe}"))?;
            list.trust_program(exe, &sha256);
            println!("Güvenildi: {exe}\n  sha256 {sha256}\nDosya değişirse güven kalkar.");
        }
        replace(&path, &serde_json::to_vec_pretty(&list)?, create_readable)
            .context("güvenilenler listesi yazılamadı")?;

        // The guard reads the list before it judges the next access, so the
        // program is not frozen again. It resumes these as well, which is
        // harmless: a process that runs is not affected by another resume.
        for (pid, started) in incidents.iter().flat_map(|o| &o.frozen) {
            if platform::find_process(*pid).is_some_and(|now| now.started == *started) {
                if let Err(e) = platform::resume_process(*pid, log) {
                    log.warn("trust", format!("pid {pid} devam ettirilemedi: {e}"));
                }
            }
        }
        // Fails when there is no rule, which is just as well.
        if platform::unblock_process_network(exe, log).is_err() {
            log.info("trust", "bu program için internet engeli yok");
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn a_file_of_the_users_own_is_refused() {
            let d = tempfile::tempdir().unwrap();
            let path = d.path().join(FILE);
            std::fs::write(&path, r#"{"programs":[],"processes":[]}"#).unwrap();
            assert!(read(&path, written_by_admins).is_err());
        }

        #[test]
        fn only_a_running_guards_export_is_believed() {
            let d = tempfile::tempdir().unwrap();
            assert!(exported(d.path()).is_none());
            let open = Open { id: 1, pid: 7, started: Some(5), exe: "a.exe".into(), frozen: vec![(7, 5)] };
            export(d.path(), std::slice::from_ref(&open)).unwrap();
            export(d.path(), std::slice::from_ref(&open)).unwrap();
            assert_eq!(exported(d.path()), Some(vec![open]));
            let stale = Export { pid: std::process::id(), started: 1, incidents: vec![] };
            std::fs::write(d.path().join(INCIDENTS), serde_json::to_vec(&stale).unwrap()).unwrap();
            assert!(exported(d.path()).is_none());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GAME: &str = r"C:\Games\CoolGame.exe";

    #[test]
    fn a_program_is_trusted_by_path_and_content() {
        let mut list = List::default();
        list.trust_program(GAME, "aa");
        assert_eq!(list.hash_of(r"c:/games/COOLGAME.exe"), Some("aa"));
        assert_eq!(list.hash_of(r"C:\Games\Other.exe"), None);
        // Trusting a new version replaces the old one.
        list.trust_program(&GAME.to_uppercase(), "bb");
        assert_eq!(list.hash_of(GAME), Some("bb"));
        assert_eq!(list.programs.len(), 1);
    }

    #[test]
    fn a_shared_runtime_is_trusted_for_one_process_only() {
        let mut list = List::default();
        list.trust_process(7, 500);
        assert!(list.has_process(7, 500));
        assert!(!list.has_process(7, 501), "a later process with the same pid");
        assert!(!list.has_process(8, 500));
        assert!(!list.has_process(7, 0));
        // Even if somebody writes one into the file.
        let mut list = List::default();
        list.trust_program(r"C:\Java\bin\javaw.exe", "aa");
        assert!(list.programs.is_empty());
        list.programs.push(Program { path: r"C:\Java\bin\javaw.exe".into(), sha256: "aa".into() });
        assert_eq!(list.hash_of(r"C:\Java\bin\javaw.exe"), None);
    }

    #[test]
    fn the_guard_notices_a_changed_list() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join(FILE);
        let mut watched = Watched::new(Some(path.clone()), |_| Ok(()));
        assert!(!watched.refresh());
        let mut list = List::default();
        list.trust_program(GAME, "aa");
        std::fs::write(&path, serde_json::to_vec(&list).unwrap()).unwrap();
        assert!(watched.refresh());
        assert_eq!(watched.list.hash_of(GAME), Some("aa"));
        assert!(!watched.refresh(), "unchanged");
        // Unreadable means nothing is trusted, and it is said.
        std::fs::write(&path, "{").unwrap();
        assert!(watched.refresh());
        assert!(watched.list.hash_of(GAME).is_none());
        assert!(watched.problem.take().is_some());
        std::fs::write(&path, serde_json::to_vec(&list).unwrap()).unwrap();
        assert!(watched.refresh());
        std::fs::remove_file(&path).unwrap();
        assert!(watched.refresh());
        assert!(watched.list.hash_of(GAME).is_none() && watched.problem.is_none());
    }

    #[test]
    fn a_list_others_could_have_written_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join(FILE);
        let mut list = List::default();
        list.trust_program(GAME, "aa");
        std::fs::write(&path, serde_json::to_vec(&list).unwrap()).unwrap();
        let mut watched = Watched::new(Some(path), |_| anyhow::bail!("izin"));
        watched.refresh();
        assert!(watched.list.programs.is_empty());
        assert!(watched.problem.unwrap().contains("izin"));
    }

    #[test]
    fn only_administrators_may_write_the_list() {
        for good in [
            "O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;BU)",
            "O:SYD:PAI(A;;FA;;;SY)(A;;0x120089;;;BU)",
            "O:BAD:(A;ID;FA;;;BA)(A;ID;0x1200a9;;;BU)",
        ] {
            assert!(admins_write_only(good), "{good}");
        }
        for bad in [
            "",
            "O:BA",
            "D:P(A;;FA;;;BA)",
            "O:BAD:NO_ACCESS_CONTROL",
            "O:S-1-5-21-1-2-3-1001D:P(A;;FA;;;BA)",
            "O:BAD:P(A;;FA;;;BA)(A;;FA;;;BU)",
            "O:BAD:P(A;;FA;;;BA)(A;;0x1301bf;;;AU)",
            "O:BAD:P(A;;FRFW;;;BU)",
            "O:BAD:P(A;;FR;;;BU",
            "O:BAD:P(XA;;FR;;;BU;(x))",
        ] {
            assert!(!admins_write_only(bad), "{bad}");
        }
    }

    #[test]
    fn an_incident_is_found_by_its_number() {
        let open = |id, exe: &str| Open { id, pid: 7, started: Some(5), exe: exe.into(), frozen: vec![(7, 5)] };
        let (ours, theirs) = (vec![open(1, GAME), open(2, "b.exe")], vec![open(1, GAME), open(3, "c.exe")]);
        // From the file only administrators can write.
        assert_eq!(pick(2, Some(&ours), None).unwrap(), (open(2, "b.exe"), true));
        assert_eq!(pick(1, Some(&ours), Some(&theirs)).unwrap(), (open(1, GAME), true));
        // From the panel, which any program could imitate: not proven.
        assert_eq!(pick(3, Some(&ours), Some(&theirs)).unwrap(), (open(3, "c.exe"), false));
        assert!(pick(9, Some(&ours), Some(&theirs)).is_err());
        // Two guards with different incidents of that number.
        let other = vec![open(1, "evil.exe")];
        assert!(pick(1, Some(&ours), Some(&other)).is_err());
    }

    #[test]
    fn hashes_a_file() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("f");
        std::fs::write(&f, "abc").unwrap();
        assert_eq!(sha256_of(&f).unwrap(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }
}
