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
    /// `file` may contain a short (8.3) name that could not be written out, so
    /// it cannot be compared with a guarded path: do not attribute it to a profile.
    pub unresolved: bool,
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
        unresolved: false,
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
pub use native::{protect_state_dir, protected_state_dir, AuditSetup, Subscription};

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

    // Entry flags: what an entry on a folder passes on, where an entry came
    // from, and which accesses it reports.
    const OBJECT_INHERIT: u8 = 0x01;
    const NO_PROPAGATE: u8 = 0x04;
    const INHERIT_ONLY: u8 = 0x08;
    const INHERITED: u8 = 0x10;
    const SUCCESS: u8 = 0x40;
    const FAILURE: u8 = 0x80;

    /// Our entry on a folder only serves to be inherited by the files directly
    /// inside; on a file it is what that inheritance produces.
    const ON_FOLDER: u8 = SUCCESS | INHERIT_ONLY | NO_PROPAGATE | OBJECT_INHERIT;
    const ON_FILE: u8 = SUCCESS | INHERITED;
    /// The same, on a file that inherits nothing.
    const ON_PROTECTED_FILE: u8 = SUCCESS;

    /// Our entry: Everyone, success, `FILE_READ_DATA`.
    fn entry(flags: u8) -> [u8; 20] {
        // SYSTEM_AUDIT_ACE, flags, size, mask, then the SID S-1-1-0.
        [2, flags, 20, 0, 1, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]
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

        /// How many of these entries every new file in this folder is given,
        /// whoever wrote them.
        fn passes_on(&self) -> usize {
            let reads = |ace: &[u8]| {
                let flags = ace[1];
                flags & OBJECT_INHERIT != 0 && flags & (SUCCESS | FAILURE) == SUCCESS && *ace == entry(flags)
            };
            self.aces().into_iter().filter(|ace| reads(ace)).count()
        }

        /// Are new files in this folder audited?
        pub fn covers_files(&self) -> bool {
            self.passes_on() > 0
        }

        /// Is this file audited, by an entry of its own or an inherited one?
        pub fn covers_itself(&self) -> bool {
            self.aces().iter().any(|ace| *ace == entry(ON_FILE) || *ace == entry(ON_PROTECTED_FILE))
        }

        /// Does Windows mark what new files inherit from this folder?
        pub fn marks_inherited(&self) -> bool {
            self.control & AUTO_INHERITED != 0
        }

        /// This folder's SACL with our entry, or `None` if its files are
        /// audited already.
        pub fn add_to_folder(&self) -> Result<Option<Sacl>> {
            if self.covers_files() {
                return Ok(None);
            }
            let mut sacl = self.with(ON_FOLDER)?;
            // Tells an inherited entry from one the user writes on a file.
            sacl.control |= AUTO_INHERITED;
            Ok(Some(sacl))
        }

        /// This file's SACL with our entry, or `None` if it is audited already.
        pub fn add_to_file(&self) -> Result<Option<Sacl>> {
            if self.covers_itself() {
                return Ok(None);
            }
            self.with(self.file_flags()).map(Some)
        }

        fn file_flags(&self) -> u8 {
            if self.control & PROTECTED != 0 {
                ON_PROTECTED_FILE
            } else {
                ON_FILE
            }
        }

        fn with(&self, flags: u8) -> Result<Sacl> {
            let entry = entry(flags);
            let mut aces = self.aces();
            // Explicit entries go before inherited ones.
            let first_inherited = aces.iter().position(|ace| ace[1] & INHERITED != 0);
            let at = first_inherited.filter(|_| flags & INHERITED == 0).unwrap_or(aces.len());
            aces.insert(at, &entry);
            self.with_aces(&aces)
        }

        /// This SACL without our entry in the given forms, except for the first
        /// `keep`. `None` if there is nothing to remove. If nothing else changed
        /// since `original`, that comes back exactly.
        fn without(&self, forms: &[u8], keep: usize, original: &Sacl) -> Option<Sacl> {
            let mut aces = self.aces();
            let (before, mut seen) = (aces.len(), 0);
            aces.retain(|ace| {
                let ours = forms.iter().any(|&flags| *ace == entry(flags));
                seen += usize::from(ours);
                !ours || seen <= keep
            });
            if aces.len() == before {
                return None;
            }
            if aces != original.aces() {
                return self.with_aces(&aces).ok();
            }
            let same_flags = (self.control ^ original.control) & !(PRESENT | AUTO_INHERITED) == 0;
            let control = if same_flags { original.control } else { self.control & !PRESENT | original.control & PRESENT };
            Some(Sacl { control, acl: original.acl.clone() })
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
        /// Files that were audited before us.
        pub kept: Vec<u64>,
        /// Names of files that could not be looked at then.
        pub unreadable: Vec<String>,
        /// Files `apply` wrote our entry on. Written down before it does.
        pub changed: Vec<ChangedFile>,
    }

    /// A file by its NTFS id, which survives a rename and is not reused.
    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct ChangedFile {
        pub id: u64,
        pub original: Sacl,
    }

    /// What identifies an open file.
    #[derive(Clone, Copy)]
    pub struct FileFacts<'a> {
        pub name: &'a str,
        pub id: u64,
        pub links: u32,
    }

    impl FolderBackup {
        /// What to write on the folder to take our entry away, if anything.
        pub fn undo_folder(&self, now: &Sacl) -> Option<Sacl> {
            if self.original.aces().iter().any(|ace| *ace == entry(ON_FOLDER)) {
                return None; // the user wrote the same one
            }
            now.without(&[ON_FOLDER], 0, &self.original)
        }

        /// What to write on a file in the folder to take our entry away, if
        /// anything. `left` is the folder's SACL without our entry; `marked`
        /// says whether the folder marked what its files inherited.
        pub fn undo_file(&self, left: &Sacl, marked: bool, file: FileFacts, now: &Sacl) -> Option<Sacl> {
            if let Some(changed) = self.changed.iter().find(|c| c.id == file.id) {
                // Whatever the user's own folder entry added since stays.
                let keep = left.passes_on().saturating_sub(self.original.passes_on());
                return now.without(&[changed.original.file_flags()], keep, &changed.original);
            }
            // Ours can only be here by inheritance. With a second name the file
            // may belong somewhere else.
            if file.links != 1 || self.kept.contains(&file.id) || self.unreadable.iter().any(|n| n == file.name) {
                return None;
            }
            let forms: &[u8] = if marked { &[ON_FILE] } else { &[ON_FILE, ON_PROTECTED_FILE] };
            now.without(forms, left.passes_on(), &Sacl { control: 0, acl: None })
        }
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
                && backup.folders.iter().all(|f| f.original.is_valid() && f.changed.iter().all(|c| c.original.is_valid()));
            let mut paths: Vec<_> = backup.folders.iter().map(|f| f.path.to_lowercase()).collect();
            paths.sort();
            paths.dedup();
            if !valid || paths.len() != backup.folders.len() {
                bail!(corrupt());
            }
            Ok(Some(backup))
        }

        pub fn folder_mut(&mut self, path: &str) -> Option<&mut FolderBackup> {
            self.folders.iter_mut().find(|f| f.path.to_lowercase() == path.to_lowercase())
        }

        /// Replace the backup in one step: a crash leaves the old or the new
        /// one, never half of it.
        pub fn save(&self, state: &Path) -> Result<()> {
            ensure!(state.is_dir(), "durum klasörü yok: {}", state.display());
            let path = state.join(BACKUP_FILE);
            let temp = state.join(format!("{BACKUP_FILE}.tmp"));
            let write = || -> std::io::Result<()> {
                // One left by a crash goes; whatever is there is never opened.
                match std::fs::remove_file(&temp) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
                    _ => {}
                }
                let mut file = std::fs::File::create_new(&temp)?;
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

    /// May nobody but Administrators and SYSTEM change the folder with this
    /// self-relative security descriptor? If not, why.
    pub fn admins_only(sd: &[u8]) -> Result<(), &'static str> {
        const MALFORMED: &str = "klasörün izinleri okunamadı";
        const DACL_PRESENT: u16 = 0x0004;
        // Add files or folders, write attributes, delete, change the
        // permissions or the owner, and the generic rights including these.
        const WRITE: u32 = 0x0002 | 0x0004 | 0x0010 | 0x0040 | 0x0100 | 0x000D_0000 | 0x5000_0000;
        // S-1-5-32-544 and S-1-5-18. A SID holds its own length.
        const TRUSTED: [&[u8]; 2] =
            [&[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0], &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]];
        let trusted = |sid: &[u8]| TRUSTED.iter().any(|t| sid.starts_with(t));

        let header = sd.get(..SD_HEADER).ok_or(MALFORMED)?;
        let part = |at: usize| match u16_at(header, at) as usize | (u16_at(header, at + 2) as usize) << 16 {
            offset if offset < SD_HEADER => None,
            offset => sd.get(offset..),
        };
        if !trusted(part(4).ok_or(MALFORMED)?) {
            return Err("klasörün sahibi yönetici değil");
        }
        let dacl = part(16).filter(|_| u16_at(header, 2) & DACL_PRESENT != 0);
        let dacl = dacl.ok_or("klasöre herkes yazabilir")?;
        for ace in split_aces(dacl).ok_or(MALFORMED)? {
            let rights = ace.get(4..8).ok_or(MALFORMED)?;
            let rights = u32::from_le_bytes([rights[0], rights[1], rights[2], rights[3]]);
            match ace[0] {
                0 if rights & WRITE == 0 || trusted(&ace[8..]) => {} // allowed
                1 => {}                                              // denied
                _ => return Err("klasöre yönetici olmayanlar da yazabilir"),
            }
        }
        Ok(())
    }

    /// Could a component of `path` be a short (8.3) name, such as `RUNNER~1`?
    pub fn may_be_short(path: &str) -> bool {
        path.split(['\\', '/']).any(|name| {
            let digit_follows = |(_, rest): (&str, &str)| rest.starts_with(|c: char| c.is_ascii_digit());
            name.chars().count() <= 12 && !name.contains(' ') && name.split_once('~').is_some_and(digit_follows)
        })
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
    use anyhow::{anyhow, bail, Context, Result};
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
    use windows_sys::Win32::Foundation::{LocalFree, ERROR_INSUFFICIENT_BUFFER, ERROR_NOT_ALL_ASSIGNED, LUID};
    use windows_sys::Win32::Security::Authentication::Identity::{
        AuditFree, AuditQuerySystemPolicy, AuditSetSystemPolicy, Audit_ObjectAccess_FileSystem, AUDIT_POLICY_INFORMATION,
    };
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, GetKernelObjectSecurity, LookupPrivilegeValueW, SetKernelObjectSecurity,
        DACL_SECURITY_INFORMATION, LUID_AND_ATTRIBUTES, OWNER_SECURITY_INFORMATION, SACL_SECURITY_INFORMATION,
        SECURITY_ATTRIBUTES, SE_PRIVILEGE_ENABLED, SE_SECURITY_NAME, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES,
        TOKEN_QUERY,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateDirectoryW, GetFileInformationByHandle, GetFinalPathNameByHandleW, GetLongPathNameW,
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL,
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
        /// and files created there later are too. A file moved in from another
        /// folder brings its own settings and is audited from the next `apply`.
        pub covered: Vec<PathBuf>,
        /// The requested folders where that could not be ensured, and why. Some
        /// of their files may be audited all the same.
        pub failed: Vec<(PathBuf, String)>,
    }

    /// One change at a time: the backup and the privilege are process-wide.
    static TURN: Mutex<()> = Mutex::new(());

    impl AuditSetup {
        /// Make Windows report reads of the files directly in `dirs`. Calling it
        /// again adds nothing twice and may name new folders, but it opens every
        /// file in each folder, so keep it off a thread that must not wait.
        ///
        /// `state` holds the backup: use [`protected_state_dir`]. A folder that
        /// others than administrators can write is refused, as `restore` writes
        /// what the backup says with full rights. Needs administrator rights.
        ///
        /// `Err` means this call covered nothing; what an earlier call set up
        /// may still be in place. A single folder that could not be set up is
        /// listed in `failed` instead.
        pub fn apply(dirs: &[PathBuf], state: &Path) -> Result<AuditSetup> {
            let _turn = lock(&TURN);
            let _state = open_state(state)?;
            let saved = Backup::load(state)?;
            let mut backup = saved.clone().unwrap_or_default();
            let rights = Rights::new()?;

            let mut setup = AuditSetup { covered: Vec::new(), failed: Vec::new() };
            let mut ready = Vec::new();
            for dir in dirs {
                match Folder::open(dir, &rights).and_then(|f| f.record(&mut backup).map(|()| f)) {
                    Ok(folder) => ready.push((dir, folder)),
                    Err(e) => setup.failed.push((dir.clone(), e.to_string())),
                }
            }
            if ready.is_empty() {
                return Ok(setup);
            }

            let policy = query_policy(&rights)?;
            let current = policy.AuditingInformation & POLICY_MASK;
            backup.policy = Some(policy_record(backup.policy, current));
            if saved.as_ref() != Some(&backup) {
                backup.save(state)?;
            }
            if let Some(setting) = policy_on(current) {
                set_policy(&rights, policy, setting)?;
                if policy_on(query_policy(&rights)?.AuditingInformation).is_some() {
                    bail!("Windows dosya denetimini açmadı");
                }
            }

            for (dir, folder) in ready {
                match folder.audit(&mut backup, state) {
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
            let _state = match open_state(state) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                other => other?,
            };
            let Some(mut backup) = Backup::load(state)? else {
                return Ok(());
            };
            let rights = Rights::new()?;

            let mut errors = Vec::new();
            if let Some(recorded) = backup.policy {
                match restore_policy(&rights, recorded) {
                    Ok(()) => backup.policy = None,
                    Err(e) => errors.push(format!("{e:#}")),
                }
            }
            backup.folders.retain(|folder| match restore_folder(&rights, folder) {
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

    fn restore_policy(rights: &Rights, recorded: u32) -> Result<()> {
        let policy = query_policy(rights)?;
        let Some(expected) = policy_off(recorded, policy.AuditingInformation & POLICY_MASK) else {
            return Ok(());
        };
        // Setting FAILURE alone can leave SUCCESS enabled. Clear only the
        // success bit without temporarily disabling existing failure auditing.
        use windows_sys::Win32::UI::Shell::FOLDERID_System;
        let system = crate::browser_shield::known_folder(&FOLDERID_System);
        if !Path::new(&system).is_absolute() {
            bail!("Windows sistem klasörü bulunamadı");
        }
        let status = std::process::Command::new(Path::new(&system).join("auditpol.exe"))
            .args(["/set", "/subcategory:{0CCE921D-69AE-11D9-BED3-505054503030}", "/success:disable"])
            .output()
            .context("auditpol çalıştırılamadı")?.status;
        if !status.success() || query_policy(rights)?.AuditingInformation & POLICY_MASK != expected & POLICY_MASK {
            bail!("Windows dosya denetimi geri yüklenemedi");
        }
        Ok(())
    }

    fn restore_folder(rights: &Rights, saved: &FolderBackup) -> io::Result<()> {
        let folder = match Folder::open(Path::new(&saved.path), rights) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            other => other?,
        };
        // The folder first, so that new files stop inheriting the entry.
        let mut left = read_sacl(&folder.handle)?;
        let marked = left.marks_inherited();
        if let Some(sacl) = saved.undo_folder(&left) {
            write_sacl(&folder.handle, &sacl)?;
            left = sacl;
        }
        folder.each_file(|name, file| {
            let file = match file {
                // A link: `apply` never writes to one.
                Err(e) if e.kind() == io::ErrorKind::Unsupported => return Ok(()),
                // Not ours to change either, or it would have been read since.
                Err(_) if saved.unreadable.iter().any(|n| n == name) => return Ok(()),
                other => other?,
            };
            let facts = FileFacts { name, id: file.id, links: file.links };
            match saved.undo_file(&left, marked, facts, &read_sacl(&file.handle)?) {
                Some(sacl) => write_sacl(&file.handle, &sacl),
                None => Ok(()),
            }
        })
    }

    /// `%ProgramData%\667Shield`, where the backup belongs: created if needed,
    /// and refused if anyone but administrators could have prepared it.
    pub fn protected_state_dir() -> Result<PathBuf> {
        // From Windows itself: the environment is the user's to change.
        let base = crate::browser_shield::WinDirs::current().program_data;
        if base.is_empty() {
            bail!("ProgramData klasörü bulunamadı");
        }
        let dir = Path::new(&base).join("667Shield");
        protect_state_dir(&dir)?;
        Ok(dir)
    }

    /// Create `dir` so that only Administrators and SYSTEM have access. One that
    /// exists is never changed or adopted: it must already be a real folder
    /// that they own and nobody else can write. Any user may create folders in
    /// `ProgramData`, and whoever did could swap the backup later.
    pub fn protect_state_dir(dir: &Path) -> Result<()> {
        let path = wide(dir);
        let mut sd = null_mut();
        // Owner and full control: Administrators, SYSTEM; nothing inherited.
        let sddl = w!("O:BAG:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)");
        // SAFETY: the strings are NUL-terminated; `sd` is allocated by Windows,
        // used while valid and freed once.
        let created = unsafe {
            check(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &mut sd, null_mut()))
                .and_then(|()| {
                    let attributes = SECURITY_ATTRIBUTES {
                        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                        lpSecurityDescriptor: sd,
                        bInheritHandle: 0,
                    };
                    let created = check(CreateDirectoryW(path.as_ptr(), &attributes));
                    LocalFree(sd);
                    created
                })
        };
        match created {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => Err(e),
            _ => open_state(dir).map(drop),
        }
        .with_context(|| format!("durum klasörü kullanılamıyor: {}", dir.display()))
    }

    /// Open the state folder if only administrators can write there. While the
    /// handle is open the folder cannot be renamed or deleted, and so cannot be
    /// swapped for another.
    fn open_state(dir: &Path) -> io::Result<File> {
        let refused = |why: &str| io::Error::other(format!("{}: {why}", dir.display()));
        let access = FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL;
        let path = long_path(&std::path::absolute(dir)?)?;
        let folder = open_exact(&path, access, FILE_SHARE_READ | FILE_SHARE_WRITE, true)?;
        let sd = read_security(&folder.handle, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION)?;
        admins_only(&sd).map_err(refused)?;
        Ok(folder.handle)
    }

    /// An open folder that is really where its path says.
    struct Folder<'a> {
        handle: File,
        /// Its true path, in the `\\?\` form.
        path: PathBuf,
        rights: &'a Rights,
    }

    impl Folder<'_> {
        fn open<'a>(dir: &Path, rights: &'a Rights) -> io::Result<Folder<'a>> {
            let expected = long_path(&std::path::absolute(dir)?)?;
            let folder = open_audited(rights, &expected, true)?;
            Ok(Folder { handle: folder.handle, path: folder.path, rights })
        }

        /// The path as it is written in the backup.
        fn key(&self) -> io::Result<String> {
            let path = plain(&self.path);
            path.to_str().map(String::from).ok_or_else(|| io::Error::other("klasör adı geçersiz"))
        }

        /// Note the folder's settings in `backup` unless they are there already.
        fn record(&self, backup: &mut Backup) -> io::Result<()> {
            let path = self.key()?;
            if backup.folder_mut(&path).is_some() {
                return Ok(());
            }
            let original = read_sacl(&self.handle)?;
            let (mut kept, mut unreadable) = (Vec::new(), Vec::new());
            self.each_file(|name, file| {
                match file.and_then(|f| Ok((f.id, read_sacl(&f.handle)?))) {
                    Ok((id, sacl)) if sacl.covers_itself() => kept.push(id),
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::Unsupported => {} // a link
                    Err(_) => unreadable.push(name.to_string()),
                }
                Ok(())
            })?;
            backup.folders.push(FolderBackup { path, original, kept, unreadable, changed: Vec::new() });
            Ok(())
        }

        /// The folder first: a file created meanwhile inherits the entry, one
        /// that was there before is found by the walk. Windows' own propagation
        /// is not used, as it would descend into every subfolder.
        fn audit(&self, backup: &mut Backup, state: &Path) -> Result<()> {
            if let Some(sacl) = read_sacl(&self.handle)?.add_to_folder()? {
                write_sacl(&self.handle, &sacl)?;
                if !read_sacl(&self.handle)?.covers_files() {
                    bail!(NOT_KEPT);
                }
            }

            let mut todo = Vec::new();
            let walked = self.each_file(|name, file| {
                let file = file?;
                if file.links != 1 {
                    // Its other name may be a file that is not the user's.
                    return Err(io::Error::other("dosyanın başka bir adı (sabit bağlantı) var, izlenmedi"));
                }
                let original = read_sacl(&file.handle)?;
                if let Some(sacl) = original.add_to_file().map_err(io::Error::other)? {
                    todo.push((name.to_string(), file.handle, sacl, ChangedFile { id: file.id, original }));
                }
                Ok(())
            });

            // On record before anything is written.
            if !todo.is_empty() {
                let saved = backup.folder_mut(&self.key()?).context("klasör yedekte yok")?;
                for (.., file) in &todo {
                    saved.changed.retain(|c| c.id != file.id);
                    saved.changed.push(file.clone());
                }
                backup.save(state)?;
            }
            let mut result = walked.map_err(Into::into);
            for (name, handle, sacl, _) in todo {
                let written = write_sacl(&handle, &sacl).and_then(|()| match read_sacl(&handle)?.covers_itself() {
                    true => Ok(()),
                    false => Err(io::Error::other(NOT_KEPT)),
                });
                if let Err(e) = written {
                    if result.is_ok() && !is_gone(&self.path.join(&name)) {
                        result = Err(anyhow!("{name}: {e}"));
                    }
                }
            }
            result
        }

        /// Call `f` for every file directly in the folder, opened or with the
        /// reason why not; a link is never followed. All are visited and the
        /// first failure is returned. A file deleted meanwhile is no failure.
        fn each_file(&self, mut f: impl FnMut(&str, io::Result<Opened>) -> io::Result<()>) -> io::Result<()> {
            let mut result = Ok(());
            for entry in std::fs::read_dir(&self.path)? {
                let entry = entry?;
                if entry.metadata().is_ok_and(|m| m.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0) {
                    continue;
                }
                let (path, name) = (entry.path(), entry.file_name());
                let name = name.to_string_lossy();
                let file = open_audited(self.rights, &path, false);
                if file.is_err() && is_gone(&path) {
                    continue;
                }
                if let Err(e) = f(&name, file) {
                    if result.is_ok() && !is_gone(&path) {
                        result = Err(io::Error::new(e.kind(), format!("{name}: {e}")));
                    }
                }
            }
            result
        }
    }

    const NOT_KEPT: &str = "dosya sistemi denetim kaydını tutmuyor";

    fn is_gone(path: &Path) -> bool {
        std::fs::symlink_metadata(path).is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
    }

    struct Opened {
        handle: File,
        /// Its true path, in the `\\?\` form.
        path: PathBuf,
        id: u64,
        links: u32,
    }

    /// Open `path` to read and write its SACL. This does not conflict with a
    /// browser holding the file open exclusively.
    fn open_audited(rights: &Rights, path: &Path, folder: bool) -> io::Result<Opened> {
        // Only opening needs the privilege; the handle then carries the right.
        let _enabled = rights.enable()?;
        let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        open_exact(path, ACCESS_SYSTEM_SECURITY | FILE_READ_ATTRIBUTES, share, folder)
    }

    /// Open `path` only if nothing on the way there is a link: the folders
    /// belong to the user, whose programs could otherwise point our
    /// administrator rights at any other file. A hard link cannot be told this
    /// way, so the caller has to look at `links`.
    ///
    /// The checks are made on the open handle: whatever is put at `path` later,
    /// the handle stays on the file that was checked. `path` must be absolute,
    /// without short (8.3) names. A link itself is `ErrorKind::Unsupported`.
    fn open_exact(path: &Path, access: u32, share: u32, folder: bool) -> io::Result<Opened> {
        let handle = File::options()
            .access_mode(access)
            .share_mode(share)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: the handle is open and `info` is a live local.
        check(unsafe { GetFileInformationByHandle(handle.as_raw_handle(), &mut info) })?;
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "bağlantı, izlenmedi"));
        }
        let real = wide_call(|buf, len| {
            // SAFETY: the handle is open and `buf` has room for `len` units.
            unsafe { GetFinalPathNameByHandleW(handle.as_raw_handle(), buf, len, 0) }
        })?;
        let same = |p: &Path| plain(p).to_string_lossy().to_lowercase();
        if same(&real) != same(path) {
            return Err(io::Error::other("bağlantı üzerinden erişiliyor, izlenmedi"));
        }
        if folder != (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) {
            return Err(io::Error::other("beklenen türde değil"));
        }
        let id = u64::from(info.nFileIndexHigh) << 32 | u64::from(info.nFileIndexLow);
        Ok(Opened { handle, path: real, id, links: info.nNumberOfLinks })
    }

    fn wide(path: &Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain(Some(0)).collect()
    }

    /// `path` with every short (8.3) name written out. Links stay as they are.
    fn long_path(path: &Path) -> io::Result<PathBuf> {
        let path = wide(path);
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
        Sacl::parse(&read_security(file, SACL_SECURITY_INFORMATION)?).ok_or_else(malformed)
    }

    /// The parts of the security descriptor named by `what`, self-relative.
    /// Offsets and lengths inside are for the caller to check.
    fn read_security(file: &File, what: u32) -> io::Result<Vec<u8>> {
        // `u32`, as Windows wants descriptors aligned. An ACL is at most 64 KB.
        let mut buf = vec![0u32; 256];
        loop {
            let size = (buf.len() * 4) as u32;
            let mut needed = 0;
            // SAFETY: the handle is open and `buf` has `size` writable bytes.
            let ok = unsafe {
                GetKernelObjectSecurity(
                    file.as_raw_handle(),
                    what,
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
        Ok(buf.iter().flat_map(|unit| unit.to_ne_bytes()).collect())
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
    fn query_policy(rights: &Rights) -> Result<AUDIT_POLICY_INFORMATION> {
        let _enabled = rights.enable()?;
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

    fn set_policy(rights: &Rights, mut policy: AUDIT_POLICY_INFORMATION, setting: u32) -> Result<()> {
        let _enabled = rights.enable()?;
        policy.AuditingInformation = setting;
        // SAFETY: exactly one initialised entry is passed.
        if !unsafe { AuditSetSystemPolicy(&policy, 1) } {
            return Err(io::Error::last_os_error()).context("Windows denetim ilkesi değiştirilemedi");
        }
        Ok(())
    }

    /// The right to use `SeSecurityPrivilege`. It stays off except around the
    /// calls that need it.
    struct Rights {
        token: OwnedHandle,
        privilege: LUID,
    }

    impl Rights {
        /// Fails if this process does not have the privilege at all.
        fn new() -> Result<Rights> {
            let open = || -> io::Result<Rights> {
                let (mut token, mut privilege) = (null_mut(), LUID::default());
                // SAFETY: every pointer is to a live local. The token is ours to
                // close once opened.
                let rights = unsafe {
                    check(LookupPrivilegeValueW(null(), SE_SECURITY_NAME, &mut privilege))?;
                    check(OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token))?;
                    Rights { token: OwnedHandle::from_raw_handle(token), privilege }
                };
                rights.enable()?;
                Ok(rights)
            };
            open().context("denetim ayarları için yönetici izni gerekir")
        }

        /// Switch the privilege on until the result is dropped.
        fn enable(&self) -> io::Result<Enabled<'_>> {
            let wanted = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES { Luid: self.privilege, Attributes: SE_PRIVILEGE_ENABLED }],
            };
            let (mut previous, mut size) = (TOKEN_PRIVILEGES::default(), 0);
            let room = size_of::<TOKEN_PRIVILEGES>() as u32;
            // SAFETY: the token is open and every pointer is to a live local.
            // `previous` holds one privilege, which is all we change.
            check(unsafe {
                AdjustTokenPrivileges(self.token.as_raw_handle(), 0, &wanted, room, &mut previous, &mut size)
            })?;
            // It also "succeeds" when the account does not have it.
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(ERROR_NOT_ALL_ASSIGNED as i32) {
                return Err(e);
            }
            Ok(Enabled { token: &self.token, previous })
        }
    }

    struct Enabled<'a> {
        token: &'a OwnedHandle,
        /// Empty if it was on already.
        previous: TOKEN_PRIVILEGES,
    }

    impl Drop for Enabled<'_> {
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
            if may_be_short(&event.file) {
                match long_path(Path::new(&event.file)).ok().and_then(|p| p.to_str().map(String::from)) {
                    Some(long) => event.file = long,
                    None => event.unresolved = true,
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

    /// Lock even if another thread panicked: what is behind these locks is
    /// changed in single steps, so it is still sound.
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

        /// The rights the tests need, or `None` with a note on the real stderr.
        /// On a build server that is a failure: it would go unnoticed there.
        /// The guard keeps other tests from switching the privilege off.
        fn rights(test: &str) -> Option<(MutexGuard<'static, ()>, Rights)> {
            let turn = lock(&TURN);
            match Rights::new() {
                Ok(rights) => Some((turn, rights)),
                Err(e) => {
                    assert!(std::env::var_os("CI").is_none(), "{test}: {e:#}");
                    let _ = io::Write::write_all(&mut io::stderr(), format!("ATLANDI {test}: {e:#}\n").as_bytes());
                    None
                }
            }
        }

        #[test]
        fn a_missing_folder_is_reported_as_missing() {
            let Some((_turn, rights)) = rights("a_missing_folder_is_reported_as_missing") else { return };
            let dir = tempfile::tempdir().unwrap();
            let e = Folder::open(&dir.path().join("yok"), &rights).err().unwrap();
            assert_eq!(e.kind(), io::ErrorKind::NotFound);
        }

        #[test]
        fn a_new_state_folder_is_accepted_and_a_corrupt_backup_is_not() {
            // The lock is released first: `apply` and `restore` take it.
            if rights("a_new_state_folder_is_accepted_and_a_corrupt_backup_is_not").is_none() {
                return;
            }
            let dir = tempfile::tempdir().unwrap();
            let state = dir.path().join("667Shield");
            for _ in 0..2 {
                protect_state_dir(&state).unwrap_or_else(|e| panic!("{e:#}"));
            }
            AuditSetup::restore(&state).unwrap();
            assert!(AuditSetup::apply(&[], &state).unwrap().covered.is_empty());
            std::fs::write(state.join(BACKUP_FILE), "x").unwrap();
            assert!(AuditSetup::restore(&state).is_err());
            assert!(AuditSetup::apply(&[], &state).is_err());
        }

        #[test]
        fn a_state_folder_others_can_write_is_refused() {
            let dir = tempfile::tempdir().unwrap();
            // As a user would plant one: inherits the user's own access.
            let planted = dir.path().join("667Shield");
            std::fs::create_dir(&planted).unwrap();
            assert!(protect_state_dir(&planted).is_err());
            for state in [planted.as_path(), &dir.path().join("yok")] {
                assert!(AuditSetup::apply(&[], state).is_err());
            }
            assert!(AuditSetup::restore(&planted).is_err());
            // Nothing was ever set up.
            AuditSetup::restore(&dir.path().join("yok")).unwrap();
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
            let Some((_turn, rights)) = rights("opens_only_the_wanted_type_at_the_true_path") else { return };
            let dir = tempfile::tempdir().unwrap();
            let file = dir.path().join("Login Data");
            std::fs::write(&file, "x").unwrap();
            let folder = Folder::open(dir.path(), &rights).unwrap();
            assert!(folder.path.to_str().unwrap().starts_with(r"\\?\"));
            let mut names = Vec::new();
            folder.each_file(|name, file| file.map(|_| names.push(name.to_string()))).unwrap();
            assert_eq!(names, ["Login Data"]);
            assert!(Folder::open(&file, &rights).is_err());
            assert!(open_audited(&rights, &folder.path, false).is_err());

            // A second name for the file is noticed.
            std::fs::hard_link(&file, dir.path().join("b")).unwrap();
            let mut links = Vec::new();
            folder.each_file(|_, file| file.map(|f| links.push((f.id, f.links)))).unwrap();
            assert!(links.len() == 2 && links[0] == links[1] && links[0].1 == 2, "{links:?}");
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

    /// Everyone, success, read data, with the given flags.
    const fn ace(flags: u8) -> [u8; 20] {
        [2, flags, 20, 0, 1, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]
    }
    /// Ours on the folder, inherited by a file, and written on a file directly.
    const FOLDER_ACE: [u8; 20] = ace(0x4D);
    const FILE_ACE: [u8; 20] = ace(0x50);
    const OWN_ACE: [u8; 20] = ace(0x40);
    /// A user's entry for the same reads, in subfolders too.
    const USER_ACE: [u8; 20] = ace(0x43);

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
    fn adds_one_entry_to_a_folder_and_keeps_the_others() {
        // "Auto-inherited" makes Windows mark what new files inherit.
        let added = NO_SACL.add_to_folder().unwrap().unwrap();
        assert_eq!(added, sacl(AUTO_INHERITED, &[&FOLDER_ACE]));
        assert!(added.marks_inherited() && !NO_SACL.marks_inherited());
        assert_eq!(added.add_to_folder().unwrap(), None);
        // The user's own entry already does it.
        assert_eq!(sacl(0, &[&USER_ACE]).add_to_folder().unwrap(), None);
        // This one does not reach files.
        assert!(sacl(0, &[&ace(0x42)]).add_to_folder().unwrap().is_some());

        // Explicit entries come before inherited ones; the flags survive.
        let (own, inherited) = (other_ace(false), other_ace(true));
        let before = sacl(PROTECTED, &[&own, &inherited]);
        let after = before.add_to_folder().unwrap().unwrap();
        assert_eq!(after, sacl(PROTECTED | AUTO_INHERITED, &[&own, &FOLDER_ACE, &inherited]));
    }

    #[test]
    fn a_file_gets_the_entry_it_would_have_inherited() {
        let own = other_ace(false);
        let after = sacl(0, &[&own]).add_to_file().unwrap().unwrap();
        assert_eq!(after, sacl(0, &[&own, &FILE_ACE]));

        // A protected file inherits nothing, so there it is an entry of its own.
        let after = sacl(PROTECTED, &[]).add_to_file().unwrap().unwrap();
        assert_eq!(after, sacl(PROTECTED, &[&OWN_ACE]));
        // Either form counts as already there.
        assert_eq!(sacl(0, &[&OWN_ACE]).add_to_file().unwrap(), None);
        assert_eq!(sacl(0, &[&FILE_ACE]).add_to_file().unwrap(), None);
    }

    #[test]
    fn a_full_audit_list_is_an_error() {
        let ace = other_ace(false);
        let mut full = vec![2, 0];
        full.extend((8 + 3276u16 * 20).to_le_bytes());
        full.extend(3276u16.to_le_bytes());
        full.extend([0, 0]);
        full.extend(ace.repeat(3276));
        assert!(Sacl { control: PRESENT, acl: Some(full) }.add_to_folder().is_err());
    }

    fn folder(original: Sacl) -> FolderBackup {
        FolderBackup { path: r"C:\a".into(), original, kept: vec![], unreadable: vec![], changed: vec![] }
    }

    #[test]
    fn a_folder_gets_its_original_back_or_loses_only_our_entry() {
        let own = other_ace(false);
        for original in [NO_SACL, sacl(0, &[]), sacl(AUTO_INHERITED, &[&own]), sacl(PROTECTED, &[&own])] {
            let ours = original.add_to_folder().unwrap().unwrap();
            assert_eq!(folder(original.clone()).undo_folder(&ours), Some(original));
        }
        // Someone added an entry meanwhile: theirs stays.
        let changed = sacl(0, &[&own, &FOLDER_ACE]);
        assert_eq!(folder(NO_SACL).undo_folder(&changed), Some(sacl(0, &[&own])));
        // Ours is gone already, or the same one was there before us.
        assert_eq!(folder(NO_SACL).undo_folder(&sacl(0, &[&own])), None);
        assert_eq!(folder(sacl(0, &[&FOLDER_ACE])).undo_folder(&sacl(0, &[&FOLDER_ACE])), None);
    }

    fn file(id: u64, links: u32) -> FileFacts<'static> {
        FileFacts { name: "f", id, links }
    }

    #[test]
    fn a_file_we_changed_is_put_back_wherever_it_is_linked() {
        // The user's folder entry was never applied to these files, so ours was
        // added to them and has to go although the folder would produce it.
        for original_folder in [NO_SACL, sacl(0, &[&USER_ACE]), sacl(0, &[&FOLDER_ACE])] {
            let mut saved = folder(original_folder.clone());
            for (id, original) in [(1, NO_SACL), (2, sacl(0, &[])), (3, sacl(PROTECTED, &[&other_ace(false)]))] {
                let ours = original.add_to_file().unwrap().unwrap();
                saved.changed.push(ChangedFile { id, original: original.clone() });
                for links in [1, 2] {
                    assert_eq!(saved.undo_file(&original_folder, true, file(id, links), &ours), Some(original.clone()));
                }
            }
        }
        // Only the form we wrote is removed.
        let mut saved = folder(NO_SACL);
        saved.changed.push(ChangedFile { id: 1, original: NO_SACL });
        let both = sacl(0, &[&OWN_ACE, &FILE_ACE]);
        assert_eq!(saved.undo_file(&NO_SACL, true, file(1, 1), &both), Some(sacl(0, &[&OWN_ACE])));
        // The user has since asked for the same on the whole folder.
        assert_eq!(saved.undo_file(&sacl(0, &[&USER_ACE]), true, file(1, 1), &sacl(0, &[&FILE_ACE])), None);
    }

    #[test]
    fn a_files_own_entry_is_never_taken_away() {
        let entry = sacl(0, &[&FILE_ACE]);
        let mut saved = folder(NO_SACL);
        // It appeared later, so it inherited ours.
        assert_eq!(saved.undo_file(&NO_SACL, true, file(1, 1), &entry), Some(NO_SACL));
        // The user's folder entry produces it as well: one of two stays.
        let user = sacl(0, &[&USER_ACE]);
        assert_eq!(saved.undo_file(&user, true, file(1, 1), &entry), None);
        assert_eq!(saved.undo_file(&user, true, file(1, 1), &sacl(0, &[&FILE_ACE, &FILE_ACE])), Some(entry.clone()));
        // Not marked as inherited: written by someone, unless nothing is marked.
        let own = sacl(0, &[&OWN_ACE]);
        assert_eq!(saved.undo_file(&NO_SACL, true, file(1, 1), &own), None);
        assert_eq!(saved.undo_file(&NO_SACL, false, file(1, 1), &own), Some(NO_SACL));
        // Another name of a file we never recorded.
        assert_eq!(saved.undo_file(&NO_SACL, true, file(1, 2), &entry), None);
        // It had the entry before us, or could not be looked at then.
        saved.kept.push(1);
        assert_eq!(saved.undo_file(&NO_SACL, true, file(1, 1), &entry), None);
        saved.unreadable.push("f".into());
        assert_eq!(saved.undo_file(&NO_SACL, true, file(2, 1), &entry), None);
    }

    #[test]
    fn only_a_folder_that_others_cannot_write_holds_the_backup() {
        const ADMINS: &[u8] = &[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0];
        const SYSTEM: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
        const USERS: &[u8] = &[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 33, 2, 0, 0];
        let entry = |kind: u8, mask: u32, sid: &[u8]| {
            [&[kind, 3, 8 + sid.len() as u8, 0][..], &mask.to_le_bytes(), sid].concat()
        };
        let descriptor = |owner: &[u8], dacl: Option<&[&[u8]]>| {
            let mut sd = vec![0u8; 20];
            sd[0] = 1;
            sd[2..4].copy_from_slice(&0x8004u16.to_le_bytes());
            sd[4] = 20;
            sd.extend(owner);
            if let Some(aces) = dacl {
                sd[16] = sd.len() as u8;
                sd.extend(acl(aces));
            }
            sd
        };
        let (admins, system) = (entry(0, 0x1F01FF, ADMINS), entry(0, 0x1F01FF, SYSTEM));
        let read = entry(0, 0x1200A9, USERS);
        for owner in [ADMINS, SYSTEM] {
            assert_eq!(admins_only(&descriptor(owner, Some(&[&admins, &system, &read]))), Ok(()));
        }
        assert!(admins_only(&descriptor(USERS, Some(&[&admins, &system]))).is_err());
        assert!(admins_only(&descriptor(ADMINS, None)).is_err(), "no DACL lets everyone in");
        // Add a file, add a folder, delete, change the permissions or the owner.
        for mask in [2, 4, 0x40, 0x1_0000, 0x4_0000, 0x8_0000, 0x1000_0000, 0x4000_0000] {
            let write = entry(0, mask, USERS);
            assert!(admins_only(&descriptor(ADMINS, Some(&[&admins, &write]))).is_err(), "{mask:x}");
        }
        assert!(admins_only(&descriptor(ADMINS, Some(&[&entry(9, 2, ADMINS)]))).is_err(), "unknown kind");
        assert_eq!(admins_only(&descriptor(ADMINS, Some(&[&entry(1, 2, USERS), &admins]))), Ok(()));
        let good = descriptor(ADMINS, Some(&[&admins]));
        for end in 0..good.len() {
            assert!(admins_only(&good[..end]).is_err(), "{end}");
        }
    }

    #[test]
    fn short_names_are_recognised() {
        for short in [r"C:\Users\RUNNER~1\x", r"C:\a\LOGIND~1", r"C:\a\COOKI~12.TXT"] {
            assert!(may_be_short(short), "{short}");
        }
        for long in [r"C:\Users\u\Login Data", r"C:\a\notes~", r"C:\a\a long name~1.txt", r"C:\a\~$x.doc"] {
            assert!(!may_be_short(long), "{long}");
        }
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
            let mut saved = folder(original);
            saved.path = path.into();
            saved.kept.push(u64::MAX);
            saved.unreadable.push("x".into());
            saved.changed.push(ChangedFile { id: 7, original: NO_SACL });
            backup.folders.push(saved);
        }
        // Left by a crash while saving.
        std::fs::write(dir.path().join(format!("{BACKUP_FILE}.tmp")), "half").unwrap();
        assert!(backup.folder_mut(r"c:\A").is_some() && backup.folder_mut(r"C:\b").is_none());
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
