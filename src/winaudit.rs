//! Windows file-read auditing: which process read which secret file.
//!
//! Windows writes Security event 4663 ("an attempt was made to access an
//! object") when a file with an audit entry is read. `AuditSetup` switches that
//! on for the guarded folders and puts everything back, `Subscription` receives
//! the events, and [`parse_4663`] reads one rendered as XML.
//!
//! File and process names are chosen by untrusted programs. Windows escapes
//! markup inside them, so the XML is split into fields first and each value is
//! decoded once afterwards: a name can never pose as another field. Every
//! step is a single linear pass.

/// One "a process read a file's data" event.
pub struct ReadEvent {
    pub pid: u32,
    pub exe: String,
    pub file: String,
}

/// `FILE_READ_DATA` in an event's `AccessMask`.
const READ_DATA: u32 = 0x1;

/// Read a 4663 event. `None` for any other event, an access that did not ask
/// for the file's data, or a missing or unusable field.
pub fn parse_4663(xml: &str) -> Option<ReadEvent> {
    let (_, id) = xml.split_once("<EventID>")?;
    if !id.starts_with("4663</EventID>") {
        return None;
    }

    let (mut file, mut mask, mut pid, mut exe) = (None, None, None, None);
    for (name, value) in xml.split("<Data ").skip(1).filter_map(data_field) {
        let slot = match name {
            "ObjectName" => &mut file,
            "AccessMask" => &mut mask,
            "ProcessId" => &mut pid,
            "ProcessName" => &mut exe,
            _ => continue,
        };
        slot.get_or_insert(value);
    }

    if number(mask?)? & READ_DATA == 0 {
        return None;
    }
    let pid = number(pid?).filter(|&p| p != 0)?;
    Some(ReadEvent {
        pid,
        exe: decode(exe?),
        file: decode(file?),
    })
}

/// Name and still-escaped value of one element, given the text after `<Data `.
/// `None` when it is malformed or has no value.
fn data_field(element: &str) -> Option<(&str, &str)> {
    let attr = element.trim_start().strip_prefix("Name=")?;
    let quote = attr.chars().next().filter(|&c| c == '\'' || c == '"')?;
    let (name, rest) = attr[1..].split_once(quote)?;
    let (value, _) = rest.strip_prefix('>')?.split_once("</Data>")?;
    (!value.is_empty()).then_some((name, value))
}

/// A decimal or `0x` hexadecimal number.
fn number(text: &str) -> Option<u32> {
    match text.strip_prefix("0x") {
        Some(hex) => u32::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

/// Replace the five XML entities, left to right, each `&` looked at once.
fn decode(text: &str) -> String {
    const ENTITIES: [(&str, char); 5] = [
        ("amp;", '&'),
        ("lt;", '<'),
        ("gt;", '>'),
        ("quot;", '"'),
        ("apos;", '\''),
    ];
    let mut parts = text.split('&');
    let mut out = String::with_capacity(text.len());
    out.push_str(parts.next().unwrap_or_default());
    for part in parts {
        match ENTITIES.iter().find(|(e, _)| part.starts_with(e)) {
            Some((entity, c)) => {
                out.push(*c);
                out.push_str(&part[entity.len()..]);
            }
            None => {
                out.push('&');
                out.push_str(part);
            }
        }
    }
    out
}

#[cfg(windows)]
pub use native::{AuditSetup, Subscription};

/// Everything that can be decided without calling Windows, so it is tested on
/// every platform: what to write into an audit list (SACL), what to keep in the
/// backup, and what to do when events arrive faster than they are read.
#[cfg(any(windows, test))]
mod plan {
    use super::ReadEvent;
    use anyhow::{bail, ensure, Context, Result};
    use serde::{Deserialize, Serialize};
    use std::path::Path;
    use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
    use std::sync::mpsc::{sync_channel, Receiver, SyncSender};

    // Security descriptor control bits that concern the SACL.
    pub const PRESENT: u16 = 0x0010;
    const DEFAULTED: u16 = 0x0020;
    const AUTO_INHERIT_REQ: u16 = 0x0200;
    pub const AUTO_INHERITED: u16 = 0x0800;
    pub const PROTECTED: u16 = 0x2000;
    const SELF_RELATIVE: u16 = 0x8000;

    /// Size of a self-relative security descriptor's header, and of an ACL's.
    const SD_HEADER: usize = 20;
    const ACL_HEADER: usize = 8;

    /// `INHERITED_ACE`: the entry came from the parent folder.
    const INHERITED: u8 = 0x10;

    /// What an audit entry is written on.
    #[derive(Clone, Copy)]
    pub enum Target {
        Folder,
        File,
    }

    impl Target {
        /// Our entry: Everyone, success, `FILE_READ_DATA`. On a folder it only
        /// serves to be inherited by the files directly inside; on a file it is
        /// what that inheritance produces.
        fn entry(self) -> [u8; 20] {
            let flags = match self {
                // SUCCESSFUL_ACCESS | INHERIT_ONLY | NO_PROPAGATE_INHERIT | OBJECT_INHERIT
                Target::Folder => 0x40 | 0x08 | 0x04 | 0x01,
                Target::File => 0x40 | INHERITED,
            };
            // SYSTEM_AUDIT_ACE, flags, size, mask, then the SID S-1-1-0.
            [2, flags, 20, 0, 1, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]
        }

        /// Is `ace` our entry, whether or not it is marked as inherited?
        fn is_entry(self, ace: &[u8]) -> bool {
            let ours = self.entry();
            ace.len() == ours.len()
                && ace[1] | INHERITED == ours[1] | INHERITED
                && ace[0] == ours[0]
                && ace[2..] == ours[2..]
        }
    }

    /// The audit part of a security descriptor: its control bits and raw ACL.
    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Sacl {
        pub control: u16,
        pub acl: Option<Vec<u8>>,
    }

    impl Sacl {
        /// Read a self-relative security descriptor. `None` if it is malformed.
        pub fn parse(sd: &[u8]) -> Option<Sacl> {
            let header = sd.get(..SD_HEADER)?;
            let control = u16_at(header, 2) & (PRESENT | DEFAULTED | AUTO_INHERITED | PROTECTED);
            let offset = u32::from_le_bytes(header[12..16].try_into().ok()?) as usize;
            if control & PRESENT == 0 || offset == 0 {
                return Some(Sacl { control, acl: None });
            }
            let acl = sd.get(offset..).filter(|_| offset >= SD_HEADER)?;
            let size = u16_at(acl.get(..ACL_HEADER)?, 2) as usize;
            let acl = acl.get(..size)?;
            split_aces(acl)?;
            Some(Sacl { control, acl: Some(acl.to_vec()) })
        }

        /// A self-relative security descriptor holding this SACL and nothing
        /// else: no owner, group or DACL.
        pub fn descriptor(&self) -> Vec<u8> {
            let mut control = self.control | SELF_RELATIVE;
            if control & AUTO_INHERITED != 0 {
                // Windows keeps the flag only when it is asked for as well.
                control |= AUTO_INHERIT_REQ;
            }
            let mut sd = vec![0; SD_HEADER];
            sd[0] = 1; // SECURITY_DESCRIPTOR_REVISION
            sd[2..4].copy_from_slice(&control.to_le_bytes());
            if let Some(acl) = &self.acl {
                sd[12] = SD_HEADER as u8;
                sd.extend(acl);
            }
            sd
        }

        fn is_valid(&self) -> bool {
            self.acl.as_ref().is_none_or(|acl| split_aces(acl).is_some())
        }

        fn aces(&self) -> Vec<&[u8]> {
            self.acl.as_deref().and_then(split_aces).unwrap_or_default()
        }

        pub fn has_entry(&self, target: Target) -> bool {
            self.aces().iter().any(|ace| target.is_entry(ace))
        }

        /// This SACL with our entry added, or `None` if it is already there.
        pub fn with_entry(&self, target: Target) -> Result<Option<Sacl>> {
            if self.has_entry(target) {
                return Ok(None);
            }
            let mut entry = target.entry();
            if self.control & PROTECTED != 0 {
                entry[1] &= !INHERITED; // nothing is inherited here
            }
            let mut aces = self.aces();
            // Explicit entries go before inherited ones.
            let first_inherited = aces.iter().position(|ace| ace[1] & INHERITED != 0);
            let at = first_inherited.filter(|_| entry[1] & INHERITED == 0).unwrap_or(aces.len());
            aces.insert(at, &entry);
            self.with_aces(&aces).map(Some)
        }

        /// This SACL without our entry, or `None` if there is nothing to write.
        /// If nothing else changed since `original`, that comes back exactly.
        pub fn undo(&self, original: &Sacl, target: Target) -> Option<Sacl> {
            let mut aces = self.aces();
            let before = aces.len();
            aces.retain(|ace| !target.is_entry(ace));
            if aces.len() == before {
                return None;
            }
            if aces == original.aces() {
                let control = self.control & !PRESENT | original.control & PRESENT;
                return Some(Sacl { control, acl: original.acl.clone() });
            }
            self.with_aces(&aces).ok()
        }

        fn with_aces(&self, aces: &[&[u8]]) -> Result<Sacl> {
            let size = ACL_HEADER + aces.iter().map(|ace| ace.len()).sum::<usize>();
            let size = u16::try_from(size).context("denetim listesi dolu")?;
            // Keep the revision: newer entry types need a higher one.
            let revision = self.acl.as_ref().map_or(2, |acl| acl[0]);
            let mut acl = vec![revision, 0];
            acl.extend(size.to_le_bytes());
            acl.extend((aces.len() as u16).to_le_bytes());
            acl.extend([0, 0]);
            acl.extend(aces.concat());
            Ok(Sacl { control: self.control | PRESENT, acl: Some(acl) })
        }
    }

    fn u16_at(bytes: &[u8], at: usize) -> u16 {
        u16::from_le_bytes([bytes[at], bytes[at + 1]])
    }

    /// The entries of a raw ACL. `None` if any length does not add up.
    fn split_aces(acl: &[u8]) -> Option<Vec<&[u8]>> {
        let header = acl.get(..ACL_HEADER)?;
        let mut rest = acl.get(ACL_HEADER..u16_at(header, 2) as usize)?;
        let mut aces = Vec::new();
        for _ in 0..u16_at(header, 4) {
            let size = u16_at(rest.get(..4)?, 2) as usize;
            if size < 4 {
                return None;
            }
            aces.push(rest.get(..size)?);
            rest = &rest[size..];
        }
        Some(aces)
    }

    // `POLICY_AUDIT_EVENT_*`: "none" is a value of its own when setting.
    const POLICY_SUCCESS: u32 = 1;
    const POLICY_NONE: u32 = 4;
    /// The success and failure bits.
    pub const POLICY_MASK: u32 = 3;

    /// The setting that adds success auditing, or `None` if it is on.
    pub fn policy_on(current: u32) -> Option<u32> {
        (current & POLICY_SUCCESS == 0).then_some(current | POLICY_SUCCESS)
    }

    /// The setting that takes our success auditing away again, or `None` if it
    /// was on before us or is off already.
    pub fn policy_off(recorded: u32, current: u32) -> Option<u32> {
        let ours = recorded & POLICY_SUCCESS == 0 && current & POLICY_SUCCESS != 0;
        ours.then_some(match current & !POLICY_SUCCESS {
            0 => POLICY_NONE,
            rest => rest,
        })
    }

    /// What to record as the setting before us. An earlier record stays, unless
    /// success auditing was on then and has been switched off since.
    pub fn policy_record(recorded: Option<u32>, current: u32) -> u32 {
        match recorded {
            Some(r) if r & POLICY_SUCCESS == 0 || current & POLICY_SUCCESS != 0 => r,
            _ => current,
        }
    }

    pub const BACKUP_FILE: &str = "winaudit-backup.json";
    const BACKUP_VERSION: u32 = 1;

    /// The settings found before the first change.
    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Backup {
        pub version: u32,
        pub policy: Option<u32>,
        pub folders: Vec<FolderBackup>,
    }

    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct FolderBackup {
        pub path: String,
        pub original: Sacl,
        /// Files that already had an entry like ours; it stays on them.
        pub audited_files: Vec<String>,
    }

    impl Default for Backup {
        fn default() -> Self {
            Backup { version: BACKUP_VERSION, policy: None, folders: Vec::new() }
        }
    }

    impl Backup {
        /// `Ok(None)` if there is no backup. One that cannot be understood is an
        /// error: guessing could destroy the user's own audit settings.
        pub fn load(state: &Path) -> Result<Option<Backup>> {
            let path = state.join(BACKUP_FILE);
            let text = match std::fs::read(&path) {
                Ok(text) => text,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e).with_context(|| format!("denetim yedeği okunamadı: {}", path.display())),
            };
            let corrupt = || format!("denetim yedeği bozuk: {}", path.display());
            let backup: Backup = serde_json::from_slice(&text).with_context(corrupt)?;
            let valid = backup.version == BACKUP_VERSION
                && backup.policy.is_none_or(|p| p <= POLICY_MASK)
                && backup.folders.iter().all(|f| f.original.is_valid());
            let mut paths: Vec<_> = backup.folders.iter().map(|f| f.path.to_lowercase()).collect();
            paths.sort();
            paths.dedup();
            if !valid || paths.len() != backup.folders.len() {
                bail!(corrupt());
            }
            Ok(Some(backup))
        }

        pub fn has_folder(&self, path: &str) -> bool {
            self.folders.iter().any(|f| f.path.to_lowercase() == path.to_lowercase())
        }

        /// Replace the backup in one step: a crash leaves the old or the new
        /// one, never half of it.
        pub fn save(&self, state: &Path) -> Result<()> {
            ensure!(state.is_dir(), "durum klasörü yok: {}", state.display());
            let path = state.join(BACKUP_FILE);
            let temp = state.join(format!("{BACKUP_FILE}.tmp"));
            let write = || -> std::io::Result<()> {
                let mut file = std::fs::File::create(&temp)?;
                std::io::Write::write_all(&mut file, &serde_json::to_vec(self)?)?;
                file.sync_all()?;
                drop(file);
                std::fs::rename(&temp, &path)
            };
            write().with_context(|| format!("denetim yedeği yazılamadı: {}", path.display()))
        }

        pub fn remove(state: &Path) -> Result<()> {
            let path = state.join(BACKUP_FILE);
            std::fs::remove_file(&path).with_context(|| format!("denetim yedeği silinemedi: {}", path.display()))
        }
    }

    /// `ERROR_EVT_QUERY_RESULT_STALE`: the log was overwritten before we were
    /// given everything in it.
    pub const EVENTS_MISSING: u32 = 15011;

    /// The end of the queue that Windows' event callback writes to.
    pub struct Inbox {
        events: SyncSender<ReadEvent>,
        pub dropped: AtomicU64,
        /// First error Windows reported, 0 while there is none.
        pub error: AtomicU32,
    }

    impl Inbox {
        pub fn new(capacity: usize) -> (Inbox, Receiver<ReadEvent>) {
            let (events, receiver) = sync_channel(capacity);
            (Inbox { events, dropped: AtomicU64::new(0), error: AtomicU32::new(0) }, receiver)
        }

        /// Queue an event, or count it as lost. Never waits.
        pub fn push(&self, event: ReadEvent) {
            if self.events.try_send(event).is_err() {
                self.lost();
            }
        }

        pub fn lost(&self) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }

        /// Windows reported `code` instead of an event.
        pub fn fail(&self, code: u32) {
            if code == EVENTS_MISSING {
                return self.lost();
            }
            let _ = self.error.compare_exchange(0, code.max(1), Ordering::Relaxed, Ordering::Relaxed);
        }
    }
}

#[cfg(windows)]
mod native {
    use super::{parse_4663, plan::*, ReadEvent};
    use anyhow::{bail, Context, Result};
    use std::collections::BTreeMap;
    use std::ffi::{c_void, OsString};
    use std::fs::File;
    use std::io;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::{Path, PathBuf};
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc::Receiver;
    use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
    use std::time::Duration;
    use windows_sys::core::{BOOL, w};
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NOT_ALL_ASSIGNED};
    use windows_sys::Win32::Security::Authentication::Identity::{
        AuditFree, AuditQuerySystemPolicy, AuditSetSystemPolicy, Audit_ObjectAccess_FileSystem, AUDIT_POLICY_INFORMATION,
    };
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, GetKernelObjectSecurity, LookupPrivilegeValueW, SetKernelObjectSecurity,
        SACL_SECURITY_INFORMATION, SE_PRIVILEGE_ENABLED, SE_SECURITY_NAME, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES,
        TOKEN_QUERY,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        GetFinalPathNameByHandleW, GetLongPathNameW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
    };
    use windows_sys::Win32::System::EventLog::{
        EvtClose, EvtRender, EvtRenderEventXml, EvtSubscribe, EvtSubscribeActionDeliver, EvtSubscribeActionError,
        EvtSubscribeStrict, EvtSubscribeToFutureEvents, EVT_HANDLE, EVT_SUBSCRIBE_NOTIFY_ACTION,
    };
    use windows_sys::Win32::System::SystemServices::ACCESS_SYSTEM_SECURITY;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    /// Which folders Windows now reports reads in.
    #[derive(Debug)]
    pub struct AuditSetup {
        /// The requested folders where every file directly inside is audited,
        /// files created later included.
        pub covered: Vec<PathBuf>,
        /// The requested folders where that could not be ensured, and why. Some
        /// of their files may be audited all the same.
        pub failed: Vec<(PathBuf, String)>,
    }

    /// One change at a time: the backup and the privilege are process-wide.
    static TURN: Mutex<()> = Mutex::new(());

    impl AuditSetup {
        /// Make Windows report reads of the files directly in `dirs`. Calling it
        /// again is cheap, adds nothing twice, and may name new folders.
        ///
        /// `state` is an existing directory for the backup. **Only
        /// administrators may be able to write there**: `restore` writes what
        /// the backup says with full rights. Needs administrator rights itself.
        ///
        /// `Err` means nothing is covered. A single folder that could not be
        /// set up is listed in `failed` instead.
        pub fn apply(dirs: &[PathBuf], state: &Path) -> Result<AuditSetup> {
            let _turn = lock(&TURN);
            let saved = Backup::load(state)?;
            let mut backup = saved.clone().unwrap_or_default();
            let _privilege = Privilege::enable()?;

            let mut setup = AuditSetup { covered: Vec::new(), failed: Vec::new() };
            let mut ready = Vec::new();
            for dir in dirs {
                match Folder::open(dir).and_then(|f| f.record(&mut backup).map(|()| f)) {
                    Ok(folder) => ready.push((dir, folder)),
                    Err(e) => setup.failed.push((dir.clone(), e.to_string())),
                }
            }
            if ready.is_empty() {
                return Ok(setup);
            }

            let policy = query_policy()?;
            let current = policy.AuditingInformation & POLICY_MASK;
            backup.policy = Some(policy_record(backup.policy, current));
            if saved.as_ref() != Some(&backup) {
                backup.save(state)?;
            }
            if let Some(setting) = policy_on(current) {
                set_policy(policy, setting)?;
                if policy_on(query_policy()?.AuditingInformation).is_some() {
                    bail!("Windows dosya denetimini açmadı");
                }
            }

            for (dir, folder) in ready {
                match folder.audit() {
                    Ok(()) => setup.covered.push(dir.clone()),
                    Err(e) => setup.failed.push((dir.clone(), e.to_string())),
                }
            }
            Ok(setup)
        }

        /// Undo every `apply` recorded in `state`; without a backup there is
        /// nothing to do. Nothing may call `apply` any more, in this process or
        /// another. What could not be undone stays in the backup, is named in
        /// the error, and can be tried again.
        pub fn restore(state: &Path) -> Result<()> {
            let _turn = lock(&TURN);
            let Some(mut backup) = Backup::load(state)? else {
                return Ok(());
            };
            let _privilege = Privilege::enable()?;

            let mut errors = Vec::new();
            if let Some(recorded) = backup.policy {
                match restore_policy(recorded) {
                    Ok(()) => backup.policy = None,
                    Err(e) => errors.push(format!("{e:#}")),
                }
            }
            backup.folders.retain(|folder| match restore_folder(folder) {
                Ok(()) => false,
                Err(e) => {
                    errors.push(format!("{}: {e}", folder.path));
                    true
                }
            });
            if errors.is_empty() {
                return Backup::remove(state);
            }
            backup.save(state)?;
            bail!("denetim ayarları tam geri alınamadı: {}", errors.join("; "))
        }
    }

    fn restore_policy(recorded: u32) -> Result<()> {
        let policy = query_policy()?;
        match policy_off(recorded, policy.AuditingInformation & POLICY_MASK) {
            Some(setting) => set_policy(policy, setting),
            None => Ok(()),
        }
    }

    fn restore_folder(saved: &FolderBackup) -> io::Result<()> {
        if saved.original.has_entry(Target::Folder) {
            // The user audits these files the same way: nothing here is ours.
            return Ok(());
        }
        let folder = match Folder::open(Path::new(&saved.path)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            other => other?,
        };
        // The folder first, so that new files stop inheriting the entry.
        if let Some(sacl) = read_sacl(&folder.handle)?.undo(&saved.original, Target::Folder) {
            write_sacl(&folder.handle, &sacl)?;
        }
        let none = Sacl { control: 0, acl: None };
        folder.each_file(|name, file| {
            if saved.audited_files.iter().any(|f| f == name) {
                return Ok(());
            }
            let file = match file {
                // A link: `apply` never writes to one.
                Err(e) if e.kind() == io::ErrorKind::Unsupported => return Ok(()),
                other => other?,
            };
            match read_sacl(&file)?.undo(&none, Target::File) {
                Some(sacl) => write_sacl(&file, &sacl),
                None => Ok(()),
            }
        })
    }

    /// An open folder that is really where its path says.
    struct Folder {
        handle: File,
        /// Its true path, in the `\\?\` form.
        path: PathBuf,
    }

    impl Folder {
        fn open(dir: &Path) -> io::Result<Folder> {
            let expected = long_path(&std::path::absolute(dir)?)?;
            let (handle, path) = open_exact(&expected, true)?;
            Ok(Folder { handle, path })
        }

        /// Note the folder's settings in `backup` unless they are there already.
        fn record(&self, backup: &mut Backup) -> io::Result<()> {
            let path = plain(&self.path);
            let path = path.to_str().ok_or_else(|| io::Error::other("klasör adı geçersiz"))?;
            if backup.has_folder(path) {
                return Ok(());
            }
            let original = read_sacl(&self.handle)?;
            let mut audited_files = Vec::new();
            self.each_file(|name, file| {
                // One that cannot be read is left alone by `restore` as well.
                if file.and_then(|f| read_sacl(&f)).map_or(true, |sacl| sacl.has_entry(Target::File)) {
                    audited_files.push(name.to_string());
                }
                Ok(())
            })?;
            backup.folders.push(FolderBackup { path: path.to_string(), original, audited_files });
            Ok(())
        }

        /// The folder first: a file created meanwhile inherits the entry, one
        /// that was there before is found by the walk. Windows' own propagation
        /// is not used, as it would descend into every subfolder.
        fn audit(&self) -> io::Result<()> {
            add_entry(&self.handle, Target::Folder)?;
            self.each_file(|_, file| add_entry(&file?, Target::File))
        }

        /// Call `f` for every file directly in the folder, opened or with the
        /// reason why not; a link is never followed. All are visited and the
        /// first failure is returned. A file deleted meanwhile is no failure.
        fn each_file(&self, mut f: impl FnMut(&str, io::Result<File>) -> io::Result<()>) -> io::Result<()> {
            let mut result = Ok(());
            for entry in std::fs::read_dir(&self.path)? {
                let entry = entry?;
                if entry.metadata().is_ok_and(|m| m.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0) {
                    continue;
                }
                let (path, name) = (entry.path(), entry.file_name());
                let name = name.to_string_lossy();
                let file = open_exact(&path, false).map(|(file, _)| file);
                let gone = || std::fs::symlink_metadata(&path).is_err_and(|e| e.kind() == io::ErrorKind::NotFound);
                if file.is_err() && gone() {
                    continue;
                }
                if let Err(e) = f(&name, file) {
                    if result.is_ok() && !gone() {
                        result = Err(io::Error::new(e.kind(), format!("{name}: {e}")));
                    }
                }
            }
            result
        }
    }

    fn add_entry(file: &File, target: Target) -> io::Result<()> {
        let Some(sacl) = read_sacl(file)?.with_entry(target).map_err(io::Error::other)? else {
            return Ok(());
        };
        write_sacl(file, &sacl)?;
        if !read_sacl(file)?.has_entry(target) {
            return Err(io::Error::other("dosya sistemi denetim kaydını tutmuyor"));
        }
        Ok(())
    }

    /// Open `path` to read and write its SACL, only if nothing on the way there
    /// is a link: the folders belong to the user, whose programs could otherwise
    /// point our administrator rights at any other file.
    ///
    /// The check is made on the open handle, so a later swap changes nothing.
    /// `path` must be absolute, without short (8.3) names. The access asked for
    /// does not conflict with a browser holding the file open exclusively.
    fn open_exact(path: &Path, folder: bool) -> io::Result<(File, PathBuf)> {
        let file = File::options()
            .access_mode(ACCESS_SYSTEM_SECURITY | FILE_READ_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        let attributes = file.metadata()?.file_attributes();
        let real = wide_call(|buf, len| {
            // SAFETY: the handle is open and `buf` has room for `len` units.
            unsafe { GetFinalPathNameByHandleW(file.as_raw_handle(), buf, len, 0) }
        })?;
        let same = |p: &Path| plain(p).to_string_lossy().to_lowercase();
        if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "bağlantı, izlenmedi"));
        }
        if same(&real) != same(path) {
            return Err(io::Error::other("bağlantı üzerinden erişiliyor, izlenmedi"));
        }
        if folder != (attributes & FILE_ATTRIBUTE_DIRECTORY != 0) {
            return Err(io::Error::other("beklenen türde değil"));
        }
        Ok((file, real))
    }

    /// `path` with every short (8.3) name written out. Links stay as they are.
    fn long_path(path: &Path) -> io::Result<PathBuf> {
        let path: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        wide_call(|buf, len| {
            // SAFETY: `path` is NUL-terminated and `buf` has room for `len` units.
            unsafe { GetLongPathNameW(path.as_ptr(), buf, len) }
        })
    }

    /// `path` without the `\\?\` prefix.
    fn plain(path: &Path) -> PathBuf {
        match path.to_str() {
            Some(p) => match (p.strip_prefix(r"\\?\UNC\"), p.strip_prefix(r"\\?\")) {
                (Some(share), _) => format!(r"\\{share}").into(),
                (None, Some(local)) => local.into(),
                (None, None) => path.into(),
            },
            None => path.into(),
        }
    }

    /// Run a call that fills a path buffer and returns the length written, or
    /// the length needed if the buffer is too small.
    fn wide_call(call: impl Fn(*mut u16, u32) -> u32) -> io::Result<PathBuf> {
        let mut buf = vec![0u16; 512];
        loop {
            match call(buf.as_mut_ptr(), buf.len() as u32) as usize {
                0 => return Err(io::Error::last_os_error()),
                len if len < buf.len() => return Ok(OsString::from_wide(&buf[..len]).into()),
                // Longer than any Windows path.
                len if len > 0x1_0000 => return Err(io::Error::other("yol çok uzun")),
                len => buf.resize(len + 1, 0),
            }
        }
    }

    fn check(ok: BOOL) -> io::Result<()> {
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn malformed() -> io::Error {
        io::Error::other("denetim listesi okunamadı")
    }

    fn read_sacl(file: &File) -> io::Result<Sacl> {
        // `u32`, as Windows wants descriptors aligned. An ACL is at most 64 KB.
        let mut buf = vec![0u32; 256];
        loop {
            let size = (buf.len() * 4) as u32;
            let mut needed = 0;
            // SAFETY: the handle is open and `buf` has `size` writable bytes.
            let ok = unsafe {
                GetKernelObjectSecurity(
                    file.as_raw_handle(),
                    SACL_SECURITY_INFORMATION,
                    buf.as_mut_ptr().cast(),
                    size,
                    &mut needed,
                )
            };
            match check(ok) {
                Ok(()) => break,
                Err(e) if e.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) => return Err(e),
                Err(_) if needed <= size || needed > 0x2_0000 => return Err(malformed()),
                Err(_) => buf.resize(needed.div_ceil(4) as usize, 0),
            }
        }
        // Every offset and length inside is checked against the buffer.
        let bytes: Vec<u8> = buf.iter().flat_map(|unit| unit.to_ne_bytes()).collect();
        Sacl::parse(&bytes).ok_or_else(malformed)
    }

    /// Write the SACL of one open file or folder: not its owner, group or DACL,
    /// and nothing on what is inside it.
    fn write_sacl(file: &File, sacl: &Sacl) -> io::Result<()> {
        let mut bytes = sacl.descriptor();
        bytes.resize(bytes.len().next_multiple_of(4), 0);
        let aligned: Vec<u32> = bytes.as_chunks().0.iter().map(|unit| u32::from_ne_bytes(*unit)).collect();
        // SAFETY: the handle is open; `aligned` is a complete self-relative
        // descriptor whose lengths `Sacl` keeps consistent, and is only read.
        check(unsafe {
            SetKernelObjectSecurity(file.as_raw_handle(), SACL_SECURITY_INFORMATION, aligned.as_ptr().cast_mut().cast())
        })
    }

    /// The "File System" audit subcategory, by GUID: its name is localised.
    fn query_policy() -> Result<AUDIT_POLICY_INFORMATION> {
        let mut found: *mut AUDIT_POLICY_INFORMATION = null_mut();
        // SAFETY: one GUID is passed and one result returned, copied before the
        // buffer Windows allocated for it is freed.
        let policy = unsafe {
            if !AuditQuerySystemPolicy(&Audit_ObjectAccess_FileSystem, 1, &mut found) {
                Err(io::Error::last_os_error())
            } else if found.is_null() {
                Err(malformed())
            } else {
                let policy = *found;
                AuditFree(found.cast());
                Ok(policy)
            }
        };
        policy.context("Windows denetim ilkesi okunamadı")
    }

    fn set_policy(mut policy: AUDIT_POLICY_INFORMATION, setting: u32) -> Result<()> {
        policy.AuditingInformation = setting;
        // SAFETY: exactly one initialised entry is passed.
        if !unsafe { AuditSetSystemPolicy(&policy, 1) } {
            return Err(io::Error::last_os_error()).context("Windows denetim ilkesi değiştirilemedi");
        }
        Ok(())
    }

    /// `SeSecurityPrivilege`, enabled until this is dropped.
    struct Privilege {
        token: OwnedHandle,
        /// Empty if it was enabled already.
        previous: TOKEN_PRIVILEGES,
    }

    impl Privilege {
        fn enable() -> Result<Privilege> {
            Self::try_enable().context("denetim ayarları için yönetici izni gerekir")
        }

        fn try_enable() -> io::Result<Privilege> {
            let mut wanted = TOKEN_PRIVILEGES { PrivilegeCount: 1, ..Default::default() };
            wanted.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            let mut previous = TOKEN_PRIVILEGES::default();
            let (mut token, mut size) = (null_mut(), 0);
            // SAFETY: every pointer is to a live local. The token is ours to
            // close once opened. `previous` holds one privilege, all we change.
            unsafe {
                check(LookupPrivilegeValueW(null(), SE_SECURITY_NAME, &mut wanted.Privileges[0].Luid))?;
                check(OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token))?;
                let token = OwnedHandle::from_raw_handle(token);
                let room = size_of::<TOKEN_PRIVILEGES>() as u32;
                check(AdjustTokenPrivileges(token.as_raw_handle(), 0, &wanted, room, &mut previous, &mut size))?;
                // It also "succeeds" when the account does not have it.
                let e = io::Error::last_os_error();
                if e.raw_os_error() == Some(ERROR_NOT_ALL_ASSIGNED as i32) {
                    return Err(e);
                }
                Ok(Privilege { token, previous })
            }
        }
    }

    impl Drop for Privilege {
        fn drop(&mut self) {
            if self.previous.PrivilegeCount == 0 {
                return;
            }
            // SAFETY: the token is open and `previous` was filled in by Windows.
            unsafe { AdjustTokenPrivileges(self.token.as_raw_handle(), 0, &self.previous, 0, null_mut(), null_mut()) };
        }
    }

    /// Events waiting to be read; more are counted as dropped.
    const QUEUE: usize = 4096;
    /// Largest event rendered, in bytes.
    const MAX_XML: usize = 1 << 20;

    /// The open subscriptions. Windows is given a key into this map and not a
    /// pointer, so a callback that is late finds nothing instead of freed memory.
    static INBOXES: Mutex<BTreeMap<usize, Arc<Inbox>>> = Mutex::new(BTreeMap::new());
    static NEXT_KEY: AtomicUsize = AtomicUsize::new(1);

    /// File reads reported by Windows from now on. Needs administrator rights.
    pub struct Subscription {
        handle: EVT_HANDLE,
        key: usize,
        inbox: Arc<Inbox>,
        events: Receiver<ReadEvent>,
    }

    impl Subscription {
        pub fn open() -> Result<Subscription> {
            let (inbox, events) = Inbox::new(QUEUE);
            let inbox = Arc::new(inbox);
            let key = NEXT_KEY.fetch_add(1, Ordering::Relaxed);
            lock(&INBOXES).insert(key, inbox.clone());
            // SAFETY: the strings are static, and `on_event` treats the context
            // as a number. "Strict" makes Windows report events it lost.
            let handle = unsafe {
                EvtSubscribe(
                    0,
                    null_mut(),
                    w!("Security"),
                    w!("*[System[(EventID=4663)]]"),
                    0,
                    key as *const c_void,
                    Some(on_event),
                    EvtSubscribeToFutureEvents | EvtSubscribeStrict,
                )
            };
            if handle == 0 {
                let e = io::Error::last_os_error();
                lock(&INBOXES).remove(&key);
                return Err(e).context("Windows güvenlik günlüğü dinlenemiyor");
            }
            Ok(Subscription { handle, key, inbox, events })
        }

        /// The next read, waiting at most `timeout`. `None` says nothing about
        /// the subscription's health: see [`error`](Self::error).
        pub fn next(&self, timeout: Duration) -> Option<ReadEvent> {
            let mut event = self.events.recv_timeout(timeout).ok()?;
            // Windows reports the name the reader used; a short one (8.3) would
            // not match the guarded path.
            if event.file.contains('~') {
                if let Some(long) = long_path(Path::new(&event.file)).ok().and_then(|p| p.to_str().map(String::from)) {
                    event.file = long;
                }
            }
            Some(event)
        }

        /// How often events were lost so far, because they came faster than they
        /// were read or Windows overwrote them. One loss may be several events.
        pub fn dropped(&self) -> u64 {
            self.inbox.dropped.load(Ordering::Relaxed)
        }

        /// The first error Windows reported. Reads may be missed from then on,
        /// so the caller should watch some other way.
        pub fn error(&self) -> Option<String> {
            match self.inbox.error.load(Ordering::Relaxed) {
                0 => None,
                code => Some(io::Error::from_raw_os_error(code as i32).to_string()),
            }
        }
    }

    impl Drop for Subscription {
        fn drop(&mut self) {
            // SAFETY: the handle came from `EvtSubscribe` and is closed once.
            unsafe { EvtClose(self.handle) };
            lock(&INBOXES).remove(&self.key);
        }
    }

    /// Called by Windows on its own thread for every event.
    unsafe extern "system" fn on_event(
        action: EVT_SUBSCRIBE_NOTIFY_ACTION,
        context: *const c_void,
        event: EVT_HANDLE,
    ) -> u32 {
        // No panic may leave this function: the caller is not Rust.
        let _ = std::panic::catch_unwind(|| {
            let Some(inbox) = lock(&INBOXES).get(&(context as usize)).cloned() else {
                return;
            };
            if action == EvtSubscribeActionError {
                inbox.fail(event as u32); // the handle carries an error code here
            } else if action == EvtSubscribeActionDeliver {
                match render(event) {
                    Some(xml) => {
                        if let Some(read) = parse_4663(&xml) {
                            inbox.push(read);
                        }
                    }
                    None => inbox.lost(),
                }
            }
        });
        0
    }

    /// The event as XML. `None` if Windows cannot render it or it is too large.
    fn render(event: EVT_HANDLE) -> Option<String> {
        let mut buf = vec![0u16; 4096];
        loop {
            let size = buf.len() * 2;
            let (mut used, mut properties) = (0, 0);
            // SAFETY: Windows keeps `event` open during the callback, and `buf`
            // has `size` writable bytes.
            let ok = check(unsafe {
                let out = buf.as_mut_ptr().cast();
                EvtRender(0, event, EvtRenderEventXml, size as u32, out, &mut used, &mut properties)
            });
            let used = used as usize;
            match ok {
                Ok(()) => {
                    let text = buf.get(..used / 2)?;
                    return Some(String::from_utf16_lossy(text.strip_suffix(&[0]).unwrap_or(text)));
                }
                Err(e) if e.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) => return None,
                Err(_) if used <= size || used > MAX_XML => return None,
                Err(_) => buf.resize(used.div_ceil(2), 0),
            }
        }
    }

    /// Nothing guarded here is left half-changed by a panic.
    fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
        mutex.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn the_verbatim_prefix_is_removed() {
            assert_eq!(plain(Path::new(r"\\?\C:\a")), Path::new(r"C:\a"));
            assert_eq!(plain(Path::new(r"\\?\UNC\s\a")), Path::new(r"\\s\a"));
            assert_eq!(plain(Path::new(r"C:\a")), Path::new(r"C:\a"));
        }

        #[test]
        fn a_missing_folder_is_reported_as_missing() {
            let dir = tempfile::tempdir().unwrap();
            let e = Folder::open(&dir.path().join("yok")).err().unwrap();
            assert_eq!(e.kind(), io::ErrorKind::NotFound);
        }

        #[test]
        fn restore_without_a_backup_does_nothing() {
            let dir = tempfile::tempdir().unwrap();
            AuditSetup::restore(dir.path()).unwrap();
            std::fs::write(dir.path().join(BACKUP_FILE), "x").unwrap();
            assert!(AuditSetup::restore(dir.path()).is_err());
            assert!(AuditSetup::apply(&[], dir.path()).is_err());
        }

        #[test]
        fn a_callback_after_close_or_with_an_error_is_harmless() {
            let (inbox, _events) = Inbox::new(1);
            let inbox = Arc::new(inbox);
            let key = NEXT_KEY.fetch_add(1, Ordering::Relaxed);
            lock(&INBOXES).insert(key, inbox.clone());
            // SAFETY: the context is a key, and no event handle is passed.
            unsafe {
                on_event(EvtSubscribeActionError, key as *const c_void, 5);
                lock(&INBOXES).remove(&key);
                on_event(EvtSubscribeActionError, key as *const c_void, 6);
                on_event(EvtSubscribeActionDeliver, null(), 0);
            }
            assert_eq!(inbox.error.load(Ordering::Relaxed), 5);
        }

        #[test]
        fn an_event_that_cannot_be_rendered_gives_nothing() {
            assert!(render(0).is_none());
        }

        #[test]
        fn opens_only_the_wanted_type_at_the_true_path() {
            let Ok(_privilege) = Privilege::enable() else {
                eprintln!("ATLANDI: yönetici izni yok");
                return;
            };
            let dir = tempfile::tempdir().unwrap();
            let file = dir.path().join("Login Data");
            std::fs::write(&file, "x").unwrap();
            let folder = Folder::open(dir.path()).unwrap();
            assert!(folder.path.to_str().unwrap().starts_with(r"\\?\"));
            let mut names = Vec::new();
            folder.each_file(|name, file| file.map(|_| names.push(name.to_string()))).unwrap();
            assert_eq!(names, ["Login Data"]);
            assert!(Folder::open(&file).is_err());
            assert!(open_exact(&folder.path, false).is_err());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::plan::*;
    use super::*;
    use std::sync::atomic::Ordering;

    const XML: &str = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4663</EventID></System><EventData><Data Name='ObjectType'>File</Data><Data Name='ObjectName'>C:\Users\A &amp; B\AppData\Local\Google\Chrome\User Data\Default\Login Data</Data><Data Name='AccessMask'>0x1</Data><Data Name='ProcessId'>0x1a2c</Data><Data Name='ProcessName'>C:\Users\u\Downloads\CoolGame.exe</Data></EventData></Event>"#;

    #[test]
    fn parses_a_read() {
        let e = parse_4663(XML).unwrap();
        assert_eq!(e.pid, 0x1a2c);
        assert_eq!(e.exe, r"C:\Users\u\Downloads\CoolGame.exe");
        assert!(e.file.starts_with(r"C:\Users\A & B\"));
        assert!(parse_4663(&XML.replace("4663", "4656")).is_none());
        assert!(parse_4663(&XML.replace("'AccessMask'>0x1<", "'AccessMask'>0x80<")).is_none());
        assert!(parse_4663("<Event").is_none());
    }

    #[test]
    fn a_hostile_name_cannot_forge_a_field() {
        let xml = XML.replace(
            "Login Data",
            "x&lt;/Data&gt;&lt;Data Name='ProcessId'&gt;4&lt;/Data&gt; &amp;lt; &quot;&apos;",
        );
        let e = parse_4663(&xml).unwrap();
        assert_eq!(e.pid, 0x1a2c);
        // Decoded exactly once: `&amp;lt;` stays the text `&lt;`.
        assert!(e
            .file
            .ends_with(r#"x</Data><Data Name='ProcessId'>4</Data> &lt; "'"#));
    }

    #[test]
    fn accepts_double_quotes_and_a_decimal_pid() {
        let xml = XML.replace('\'', "\"").replace("0x1a2c", "6700");
        assert_eq!(parse_4663(&xml).unwrap().pid, 6700);
    }

    #[test]
    fn rejects_a_zero_or_missing_field() {
        for pid in ["0", "0x0", "", "nope", "0x100000000"] {
            assert!(parse_4663(&XML.replace("0x1a2c", pid)).is_none(), "{pid}");
        }
        for name in ["ObjectName", "AccessMask", "ProcessId", "ProcessName"] {
            let xml = XML.replace(&format!("'{name}'"), "'Other'");
            assert!(parse_4663(&xml).is_none(), "{name}");
        }
        let empty = XML.replace(r">C:\Users\u\Downloads\CoolGame.exe</Data>", "/>");
        assert!(parse_4663(&empty).is_none());
    }

    #[test]
    fn survives_truncated_and_unusual_input() {
        for (end, _) in XML.char_indices() {
            let _ = parse_4663(&XML[..end]);
        }
        let xml = XML.replace("Login Data", "&& &bogus; ş&");
        assert!(parse_4663(&xml).unwrap().file.ends_with("&& &bogus; ş&"));
    }

    /// Everyone, success, read data: on the folder itself, on a file that
    /// inherited it, and on a file that inherits nothing.
    const FOLDER_ACE: [u8; 20] = [2, 0x4D, 20, 0, 1, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    const FILE_ACE: [u8; 20] = [2, 0x50, 20, 0, 1, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];

    /// Somebody else's audit entry: SYSTEM, failure, full control.
    fn other_ace(inherited: bool) -> Vec<u8> {
        let flags = if inherited { 0x90 } else { 0x80 };
        vec![2, flags, 20, 0, 0xFF, 1, 0x1F, 0, 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]
    }

    fn acl(aces: &[&[u8]]) -> Vec<u8> {
        let size = 8 + aces.iter().map(|a| a.len()).sum::<usize>();
        let mut out = vec![2, 0, size as u8, 0, aces.len() as u8, 0, 0, 0];
        out.extend(aces.concat());
        out
    }

    fn sacl(control: u16, aces: &[&[u8]]) -> Sacl {
        Sacl { control: control | PRESENT, acl: Some(acl(aces)) }
    }

    const NO_SACL: Sacl = Sacl { control: 0, acl: None };

    #[test]
    fn adds_one_entry_and_keeps_the_others() {
        let added = NO_SACL.with_entry(Target::Folder).unwrap().unwrap();
        assert_eq!(added, sacl(0, &[&FOLDER_ACE]));
        assert_eq!(added.with_entry(Target::Folder).unwrap(), None);

        // Explicit entries come before inherited ones; the flags survive.
        let (own, inherited) = (other_ace(false), other_ace(true));
        let before = sacl(PROTECTED | AUTO_INHERITED, &[&own, &inherited]);
        let after = before.with_entry(Target::Folder).unwrap().unwrap();
        assert_eq!(after, sacl(PROTECTED | AUTO_INHERITED, &[&own, &FOLDER_ACE, &inherited]));
    }

    #[test]
    fn a_file_gets_the_entry_it_would_have_inherited() {
        let own = other_ace(false);
        let after = sacl(0, &[&own]).with_entry(Target::File).unwrap().unwrap();
        assert_eq!(after, sacl(0, &[&own, &FILE_ACE]));

        // A protected file inherits nothing, so there it is an entry of its own.
        let mut explicit = FILE_ACE;
        explicit[1] = 0x40;
        let after = sacl(PROTECTED, &[]).with_entry(Target::File).unwrap().unwrap();
        assert_eq!(after, sacl(PROTECTED, &[&explicit]));
        // Either form counts as already there.
        assert_eq!(sacl(0, &[&explicit]).with_entry(Target::File).unwrap(), None);
        assert_eq!(sacl(0, &[&FILE_ACE]).with_entry(Target::File).unwrap(), None);
    }

    #[test]
    fn a_full_audit_list_is_an_error() {
        let ace = other_ace(false);
        let mut full = vec![2, 0];
        full.extend((8 + 3276u16 * 20).to_le_bytes());
        full.extend(3276u16.to_le_bytes());
        full.extend([0, 0]);
        full.extend(ace.repeat(3276));
        assert!(Sacl { control: PRESENT, acl: Some(full) }.with_entry(Target::Folder).is_err());
    }

    #[test]
    fn undo_restores_the_original_or_removes_only_our_entry() {
        let own = other_ace(false);
        let empty = sacl(0, &[]);
        for original in [NO_SACL, empty, sacl(AUTO_INHERITED, &[&own])] {
            let ours = original.with_entry(Target::Folder).unwrap().unwrap();
            assert_eq!(ours.undo(&original, Target::Folder), Some(original));
        }
        // Someone added an entry meanwhile: theirs stays.
        let changed = sacl(0, &[&own, &FOLDER_ACE]);
        assert_eq!(changed.undo(&NO_SACL, Target::Folder), Some(sacl(0, &[&own])));
        // Ours is gone already: nothing to write.
        assert_eq!(sacl(0, &[&own]).undo(&NO_SACL, Target::Folder), None);
    }

    #[test]
    fn descriptors_round_trip_and_bad_ones_are_refused() {
        for s in [NO_SACL, sacl(0, &[]), sacl(PROTECTED, &[&FOLDER_ACE])] {
            assert_eq!(Sacl::parse(&s.descriptor()), Some(s));
        }
        // Windows drops "auto-inherited" unless it is requested along with it.
        let bytes = sacl(AUTO_INHERITED, &[]).descriptor();
        assert_eq!(u16::from_le_bytes([bytes[2], bytes[3]]), 0x8000 | 0x0800 | 0x0200 | PRESENT);
        // Only the audit list is ever described: no owner, group or DACL.
        assert_eq!((&bytes[4..12], &bytes[16..20]), (&[0u8; 8][..], &[0u8; 4][..]));

        let good = sacl(0, &[&FOLDER_ACE, &other_ace(true)]).descriptor();
        for end in 0..good.len() {
            assert_eq!(Sacl::parse(&good[..end]), None, "{end}");
        }
        for (at, value) in [(12, 0xF0), (12, 4), (22, 200), (24, 3), (30, 2), (30, 200)] {
            let mut bad = good.clone();
            bad[at] = value;
            assert_eq!(Sacl::parse(&bad), None, "byte {at} = {value}");
        }
    }

    #[test]
    fn policy_changes_only_success_auditing() {
        assert_eq!(policy_on(0), Some(1));
        assert_eq!(policy_on(2), Some(3)); // failure auditing stays on
        assert_eq!(policy_on(3), None);

        assert_eq!(policy_off(0, 1), Some(4)); // 4 = audit nothing
        assert_eq!(policy_off(2, 3), Some(2));
        assert_eq!(policy_off(0, 3), Some(2)); // failure was switched on meanwhile
        assert_eq!(policy_off(1, 1), None); // it was on before us
        assert_eq!(policy_off(0, 2), None); // already off again

        assert_eq!(policy_record(None, 2), 2);
        assert_eq!(policy_record(Some(0), 1), 0); // our own change is no original
        assert_eq!(policy_record(Some(1), 0), 0); // switched off since: we turn it on now
    }

    #[test]
    fn backup_is_saved_whole_and_a_corrupt_one_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(Backup::load(dir.path()).unwrap(), None);
        let mut backup = Backup { policy: Some(2), ..Default::default() };
        for (path, original) in [(r"C:\a", NO_SACL), (r"C:\ş", sacl(0, &[&other_ace(false)]))] {
            backup.folders.push(FolderBackup { path: path.into(), original, audited_files: vec!["x".into()] });
        }
        assert!(backup.has_folder(r"c:\A") && !backup.has_folder(r"C:\b"));
        backup.save(dir.path()).unwrap();
        backup.save(dir.path()).unwrap();
        assert_eq!(Backup::load(dir.path()).unwrap().as_ref(), Some(&backup));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1, "no temporary file left");

        let file = dir.path().join(BACKUP_FILE);
        let good = std::fs::read_to_string(&file).unwrap();
        let twice = good.replace(r"C:\\ş", r"C:\\A");
        let bad_acl = good.replace("[2,0,28,", "[2,0,99,");
        let version = good.replace("\"version\":1", "\"version\":2");
        let policy = good.replace("\"policy\":2", "\"policy\":9");
        for bad in ["", "{}", &good[..good.len() - 2], &twice, &bad_acl, &version, &policy] {
            assert_ne!(bad, good);
            std::fs::write(&file, bad).unwrap();
            assert!(Backup::load(dir.path()).is_err(), "{bad}");
        }
        assert!(backup.save(&dir.path().join("missing")).is_err());
        Backup::remove(dir.path()).unwrap();
        assert_eq!(Backup::load(dir.path()).unwrap(), None);
    }

    #[test]
    fn a_full_queue_counts_drops_and_never_blocks() {
        let (inbox, events) = Inbox::new(2);
        for _ in 0..5 {
            inbox.push(parse_4663(XML).unwrap());
        }
        assert_eq!(inbox.dropped.load(Ordering::Relaxed), 3);
        assert_eq!(events.try_iter().count(), 2);
        // Windows lost some itself: a gap, not the end of the subscription.
        inbox.fail(EVENTS_MISSING);
        assert_eq!((inbox.dropped.load(Ordering::Relaxed), inbox.error.load(Ordering::Relaxed)), (4, 0));
        // The first real error is kept.
        inbox.fail(5);
        inbox.fail(6);
        assert_eq!(inbox.error.load(Ordering::Relaxed), 5);
    }
}
