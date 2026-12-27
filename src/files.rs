//! Static disk checks. A web request can refer only to a recorded finding,
//! never to an arbitrary path. Trust here just silences this hash this run.
use crate::{inspector, scanner::ScanConfig, EventLog, ThreatDb};
use anyhow::{bail, ensure, Context, Result};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, Metadata, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::{thread, time::Duration};

const VAULT: &str = ".667-quarantine";
const SUFFIX: &str = ".blocked";

#[derive(Clone, Serialize)]
struct Item {
    id: u64,
    path: PathBuf,
    sha256: String,
    reason: String,
    quarantined: bool,
    trusted: bool,
    can_quarantine: bool,
    suspicious: bool,
}

#[derive(Default, Serialize)]
struct State {
    watching: bool,
    scanning: bool,
    scanned: u64,
    skipped: u64,
    items: Vec<Item>,
    #[serde(skip)]
    stop: bool,
    #[serde(skip)]
    next: u64,
    #[serde(skip)]
    trusted: HashSet<String>,
}

struct Inner {
    log: EventLog,
    downloads: Option<PathBuf>,
    db: ThreatDb,
    state: Mutex<State>,
}

pub struct Center(Arc<Inner>);

impl Center {
    pub fn new(log: EventLog) -> Self {
        let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" });
        let downloads = home
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .map(|p| p.join("Downloads"));
        let inner = Arc::new(Inner {
            downloads,
            log,
            db: ThreatDb::embedded().expect("bundled signatures"),
            state: Mutex::default(),
        });
        let weak = Arc::downgrade(&inner);
        thread::spawn(move || {
            let mut seen = Watch::default();
            while let Some(inner) = weak.upgrade() {
                inner.watch(&mut seen);
                drop(inner);
                thread::sleep(Duration::from_secs(3));
            }
        });
        Self(inner)
    }

    pub fn state(&self) -> Value {
        json!(*self.0.lock())
    }

    pub fn action(&self, body: &Value) -> Value {
        match self.0.handle(body) {
            Ok(()) => json!({"ok":true}),
            Err(err) => json!({"ok":false,"error":err.to_string()}),
        }
    }
}

type Stamp = (u64, std::time::SystemTime);

#[derive(Default)]
struct Watch {
    initialized: bool,
    seen: HashMap<PathBuf, (Stamp, bool)>,
}

fn notable_download(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default();
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "exe"
            | "msi"
            | "msix"
            | "jar"
            | "bat"
            | "cmd"
            | "scr"
            | "ps1"
            | "vbs"
            | "js"
            | "hta"
            | "com"
            | "lnk"
            | "dll"
            | "zip"
            | "rar"
            | "7z"
            | "tar"
            | "gz"
            | "iso"
            | "dmg"
            | "pkg"
            | "sh"
            | "appimage"
            | "deb"
            | "rpm"
            | "apk"
    )
}

impl Inner {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn handle(self: &Arc<Self>, body: &Value) -> Result<()> {
        let action = body["action"].as_str().unwrap_or("");
        let mut state = self.lock();
        match action {
            "scan" => {
                ensure!(!state.scanning, "Tarama zaten sürüyor.");
                state.scanning = true;
                state.stop = false;
                state.scanned = 0;
                state.skipped = 0;
                let inner = self.clone();
                thread::spawn(move || inner.scan());
                return Ok(());
            }
            "stop" => {
                state.stop = true;
                return Ok(());
            }
            _ => {}
        }
        let id = body["id"].as_u64().context("Dosya numarası eksik.")?;
        let i = state
            .items
            .iter()
            .position(|x| x.id == id)
            .context("Kayıt bulunamadı.")?;
        let item = state.items[i].clone();
        match action {
            "trust" | "untrust" => {
                ensure!(
                    !item.sha256.is_empty(),
                    "Taranmamış dosyaya güven verilemez."
                );
                let trust = action == "trust";
                if trust {
                    state.trusted.insert(item.sha256.clone());
                } else {
                    state.trusted.remove(&item.sha256);
                }
                for x in &mut state.items {
                    if x.sha256 == item.sha256 {
                        x.trusted = trust;
                    }
                }
            }
            "quarantine" | "restore" => {
                let restore = action == "restore";
                ensure!(item.can_quarantine, "Bu dosya taşınamaz.");
                ensure!(item.quarantined == restore, "Dosya durumu değişti.");
                let root = self
                    .downloads
                    .as_deref()
                    .context("İndirilenler bulunamadı.")?;
                relocate(root, &item)?;
                state.items[i].quarantined = !restore;
                self.log.action(
                    "files",
                    if restore {
                        "Dosya geri yüklendi."
                    } else {
                        "Dosya karantinaya taşındı."
                    },
                );
            }
            _ => bail!("Geçersiz işlem."),
        }
        Ok(())
    }

    fn watch(&self, watch: &mut Watch) {
        let Some(dir) = &self.downloads else { return };
        let mut now = HashMap::new();
        let baseline = !watch.initialized;
        for folder in [dir.clone(), dir.join(VAULT)] {
            if !real_dir(&folder) || !real_dir(dir) {
                if folder == *dir {
                    self.lock().watching = false;
                }
                continue;
            }
            let entries = fs::read_dir(&folder);
            if folder == *dir {
                self.lock().watching = entries.is_ok();
            }
            let Ok(entries) = entries else { continue };
            for entry in entries.flatten() {
                let path = entry.path();
                let Ok(meta) = path.symlink_metadata() else {
                    continue;
                };
                if !regular(&meta) {
                    continue;
                }
                let Ok(time) = meta.modified() else { continue };
                let stamp = (meta.len(), time);
                // Do not open pre-existing personal files. Vault records are
                // reconstructed even on the first launch after quarantine.
                let mut done = baseline && folder == *dir;
                if let Some((old, checked)) = watch.seen.get(&path) {
                    if *old == stamp {
                        done = *checked || self.inspect(&path, true).is_ok();
                    }
                }
                now.insert(path, (stamp, done));
            }
        }
        watch.seen = now;
        watch.initialized = true;
    }

    fn scan(&self) {
        use walkdir::WalkDir;
        'roots: for root in roots() {
            let entries = WalkDir::new(root)
                .follow_links(false)
                .follow_root_links(false)
                .into_iter()
                .filter_entry(|e| {
                    let p = e.path();
                    !matches!(
                        p.to_str(),
                        Some(
                            "/dev"
                                | "/proc"
                                | "/sys"
                                | "/run"
                                | "/Volumes"
                                | "/System/Volumes/Data"
                        )
                    ) && !self.downloads.as_ref().is_some_and(|d| p == d.join(VAULT))
                        && !e.file_type().is_symlink()
                        && (!e.file_type().is_dir() || real_dir(p))
                });
            for entry in entries {
                if self.lock().stop {
                    break 'roots;
                }
                let Ok(entry) = entry else {
                    self.lock().skipped += 1;
                    continue;
                };
                if !entry.file_type().is_file() {
                    continue;
                }
                if self.inspect(entry.path(), false).is_ok() {
                    self.lock().scanned += 1;
                } else {
                    self.lock().skipped += 1;
                }
            }
        }
        let mut state = self.lock();
        state.scanning = false;
        let result = if state.stop {
            "durduruldu"
        } else {
            "tamamlandı"
        };
        self.log.action(
            "files",
            format!(
                "Tarama {result}. {} dosya tarandı, {} kayıt atlandı.",
                state.scanned, state.skipped
            ),
        );
    }

    fn inspect(&self, path: &Path, watch: bool) -> Result<()> {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .context("Dosya adı okunamadı.")?;
        ensure!(path.to_str().is_some(), "Geçersiz yol.");
        let vault = watch
            && self
                .downloads
                .as_ref()
                .is_some_and(|d| path.parent() == Some(&d.join(VAULT)));
        let original = if vault {
            let Some(name) = name.strip_suffix(SUFFIX) else {
                return Ok(());
            };
            ensure!(safe_name(name), "Geçersiz ad.");
            path.parent().unwrap().parent().unwrap().join(name)
        } else {
            if watch
                && matches!(
                    path.extension().and_then(|e| e.to_str()),
                    Some("part" | "crdownload" | "tmp" | "download")
                )
            {
                return Ok(());
            }
            path.to_owned()
        };
        let oversized =
            watch && path.symlink_metadata()?.len() > ScanConfig::default().max_file_size;
        if oversized && (vault || !notable_download(path)) {
            return Ok(());
        }
        let data = if oversized {
            Vec::new()
        } else {
            read_checked(path)?
        };
        let (webhooks, urls) = inspector::extract_iocs(&data);
        let (reason, suspicious) = if oversized {
            ("32 MiB sınırını aştığı için taranmadı.", false)
        } else if !webhooks.is_empty() {
            ("Gömülü Discord webhook adresi", true)
        } else if urls.iter().any(|url| {
            let authority = url
                .split_once("://")
                .map_or("", |(_, s)| s)
                .split(['/', '?', '#'])
                .next()
                .unwrap_or("");
            let host = authority
                .rsplit('@')
                .next()
                .unwrap_or("")
                .split(':')
                .next()
                .unwrap_or("");
            self.db.is_c2_domain(host)
        }) {
            ("Bilinen komuta sunucusu adresi", true)
        } else if watch
            && data.starts_with(b"MZ")
            && inspector::shannon_entropy(&data) >= inspector::Report::HIGH_ENTROPY
        {
            (
                "Paketlenmiş olabilir. Tek başına zararlı olduğu anlamına gelmez.",
                false,
            )
        } else if vault {
            ("Karantinada", false)
        } else if watch && notable_download(path) {
            ("İndirildi. İlk kontrolde bilinen komuta adresi veya Discord webhook bağlantısı bulunmadı.",false)
        } else {
            return Ok(());
        };
        let hash = if oversized {
            String::new()
        } else {
            format!("{:x}", Sha256::digest(&data))
        };
        let mut state = self.lock();
        if state
            .items
            .iter()
            .any(|i| i.path == original && i.sha256 == hash && i.quarantined == vault)
        {
            return Ok(());
        }
        let trusted = state.trusted.contains(&hash);
        if trusted && !vault {
            return Ok(());
        }
        if state.items.len() >= 250 && !vault {
            if let Some(index) = state
                .items
                .iter()
                .position(|i| !i.quarantined && !i.trusted)
            {
                state.items.remove(index);
            } else {
                return Ok(());
            }
        }
        state.next += 1;
        let id = state.next;
        let can_quarantine = !oversized
            && self
                .downloads
                .as_ref()
                .is_some_and(|root| original.parent() == Some(root))
            && original
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(safe_name)
            && moves_allowed();
        state.items.push(Item {
            id,
            path: original,
            sha256: hash,
            reason: reason.into(),
            quarantined: vault,
            trusted,
            can_quarantine,
            suspicious,
        });
        drop(state);
        if !vault {
            if suspicious {
                self.log.alert("files", format!("{reason} — {name}"));
            } else {
                self.log
                    .action("İndirilenler", format!("{name} — {reason}"));
            }
        }
        Ok(())
    }
}

fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && !name.ends_with(['.', ' '])
        && !name.contains([':', '/', '\\', '\0'])
        && !name.eq_ignore_ascii_case(VAULT)
}

#[cfg(windows)]
fn roots() -> Vec<PathBuf> {
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
    ('A'..='Z')
        .map(|c| format!("{c}:\\"))
        .filter(|drive| {
            let wide: Vec<_> = drive.encode_utf16().chain([0]).collect();
            unsafe { GetDriveTypeW(wide.as_ptr()) == 3 } // DRIVE_FIXED
        })
        .map(PathBuf::from)
        .collect()
}

#[cfg(unix)]
fn roots() -> Vec<PathBuf> {
    vec![PathBuf::from("/")]
}

fn moves_allowed() -> bool {
    #[cfg(unix)]
    {
        unsafe extern "C" {
            fn geteuid() -> u32;
        }
        unsafe { geteuid() != 0 }
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::{
            Foundation::CloseHandle,
            Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY},
            System::Threading::{GetCurrentProcess, OpenProcessToken},
        };
        let mut token = std::ptr::null_mut();
        let mut info = TOKEN_ELEVATION::default();
        let mut count = 0;
        unsafe {
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                (&raw mut info).cast(),
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut count,
            );
            CloseHandle(token);
            ok != 0 && info.TokenIsElevated == 0
        }
    }
}

fn no_link(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 == 0
    }
    #[cfg(unix)]
    {
        !meta.is_symlink()
    }
}

fn real_dir(path: &Path) -> bool {
    path.symlink_metadata()
        .is_ok_and(|m| m.is_dir() && no_link(&m))
}
fn regular(meta: &Metadata) -> bool {
    meta.is_file() && no_link(meta)
}

fn read_checked(path: &Path) -> Result<Vec<u8>> {
    ensure!(regular(&path.symlink_metadata()?), "Bağlantı reddedildi.");
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x00200000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW | O_NONBLOCK prevents waiting on a substituted FIFO.
        #[cfg(target_os = "macos")]
        options.custom_flags(0x100 | 4);
        #[cfg(target_os = "linux")]
        options.custom_flags(0x20000 | 0x800);
    }
    let file = options.open(path)?;
    let meta = file.metadata()?;
    let limit = ScanConfig::default().max_file_size;
    ensure!(regular(&meta) && meta.len() <= limit, "Dosya uygun değil.");
    let mut data = Vec::new();
    file.take(limit + 1).read_to_end(&mut data)?;
    ensure!(data.len() as u64 == meta.len(), "Dosya değişti.");
    Ok(data)
}

fn relocate(root: &Path, item: &Item) -> Result<()> {
    ensure!(
        moves_allowed(),
        "Taşıma için paneli yönetici yetkisi olmadan başlat."
    );
    ensure!(
        item.path.parent() == Some(root) && real_dir(root),
        "Yalnızca İndirilenler klasöründeki dosyalar taşınabilir."
    );
    let name = item
        .path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| safe_name(n))
        .context("Geçersiz dosya adı.")?;
    let vault = root.join(VAULT);
    if !item.quarantined && !vault.try_exists()? {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&vault)?;
        }
        #[cfg(windows)]
        fs::create_dir(&vault)?;
    }
    ensure!(real_dir(&vault), "Karantina klasörü güvenli değil.");
    let stored = vault.join(format!("{name}{SUFFIX}"));
    let (from, to) = if item.quarantined {
        (&stored, &item.path)
    } else {
        (&item.path, &stored)
    };
    let data = read_checked(from)?;
    ensure!(
        format!("{:x}", Sha256::digest(&data)) == item.sha256,
        "Dosya değişti. Yeniden tara."
    );
    rename_exclusive(from, to)
        .context("Dosya taşınamadı. Hedef zaten var veya dosya kullanımda olabilir.")
}

// An existence check followed by std::fs::rename could overwrite another
// download during restore. Use the OS's atomic no-replace operation instead.
#[cfg(windows)]
fn rename_exclusive(from: &Path, to: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::MoveFileExW;
    let wide = |p: &Path| p.as_os_str().encode_wide().chain([0]).collect::<Vec<_>>();
    let (from, to) = (wide(from), wide(to));
    if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), 0) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn rename_exclusive(from: &Path, to: &Path) -> std::io::Result<()> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let from = CString::new(from.as_os_str().as_bytes())?;
    let to = CString::new(to.as_os_str().as_bytes())?;
    #[cfg(target_os = "macos")]
    let status = unsafe {
        unsafe extern "C" {
            fn renamex_np(old: *const i8, new: *const i8, flags: u32) -> i32;
        }
        renamex_np(from.as_ptr(), to.as_ptr(), 4) // RENAME_EXCL
    };
    #[cfg(target_os = "linux")]
    let status = unsafe {
        use std::ffi::c_char;
        unsafe extern "C" {
            fn renameat2(
                oldfd: i32,
                old: *const c_char,
                newfd: i32,
                new: *const c_char,
                flags: u32,
            ) -> i32;
        }
        renameat2(-100, from.as_ptr(), -100, to.as_ptr(), 1) // AT_FDCWD, RENAME_NOREPLACE
    };
    if status != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn rename_exclusive(_: &Path, _: &Path) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn inner(path: &Path) -> Arc<Inner> {
        Arc::new(Inner {
            downloads: Some(path.to_owned()),
            log: EventLog::new(false),
            db: ThreatDb::embedded().unwrap(),
            state: Mutex::default(),
        })
    }

    #[test]
    fn checks_completed_downloads_and_trusts_content_only() {
        let dir = tempfile::tempdir().unwrap();
        let engine = inner(dir.path());
        let p = dir.path().join("foo.exe");
        let body = "https://exo-api.tf/gate";
        let mut seen = Watch::default();
        engine.watch(&mut seen);
        fs::write(&p, body).unwrap();
        engine.watch(&mut seen);
        assert!(engine.lock().items.is_empty());
        engine.watch(&mut seen);
        assert_eq!(engine.lock().items.len(), 1);
        assert_eq!(
            engine.log.snapshot()[0].severity,
            crate::log::Severity::Alert
        );
        engine.handle(&json!({"action":"trust","id":1})).unwrap();
        let copy = dir.path().join("copy.exe");
        fs::write(&copy, body).unwrap();
        engine.inspect(&copy, true).unwrap();
        assert_eq!(engine.lock().items.len(), 1);
        fs::write(&p, format!("{body}2")).unwrap();
        engine.inspect(&p, true).unwrap();
        assert_eq!(engine.lock().items.len(), 2);
        assert!(!engine.lock().items[1].trusted);
        assert!(engine
            .handle(&json!({"action":"quarantine","id":1,"path":copy}))
            .is_err());
        assert_eq!(fs::read_to_string(&copy).unwrap(), body);
    }

    #[test]
    fn baseline_is_silent_and_changes_are_checked() {
        let dir = tempfile::tempdir().unwrap();
        let engine = inner(dir.path());
        let p = dir.path().join("existing.exe");
        fs::write(&p, "https://exo-api.tf/gate").unwrap();
        let mut seen = Watch::default();
        engine.watch(&mut seen);
        engine.watch(&mut seen);
        assert!(engine.log.is_empty());
        assert!(engine.lock().items.is_empty());
        fs::write(&p, "https://exo-api.tf/gate2").unwrap();
        engine.watch(&mut seen);
        engine.watch(&mut seen);
        assert!(engine.lock().items[0].suspicious);
    }

    #[test]
    fn ordinary_and_oversized_downloads_are_not_threat_alerts() {
        let dir = tempfile::tempdir().unwrap();
        let engine = inner(dir.path());
        let mut seen = Watch::default();
        engine.watch(&mut seen);
        fs::write(dir.path().join("new.JAR"), "plain").unwrap();
        fs::File::create(dir.path().join("big.zip"))
            .unwrap()
            .set_len(ScanConfig::default().max_file_size + 1)
            .unwrap();
        fs::write(dir.path().join("new.zip.part"), "downloading").unwrap();
        for _ in 0..3 {
            engine.watch(&mut seen);
        }
        let log = engine.log.snapshot();
        assert_eq!(log.len(), 2);
        assert!(log
            .iter()
            .all(|e| e.severity == crate::log::Severity::Action));
        let items = engine.lock().items.clone();
        assert!(items.iter().all(|i| !i.suspicious));
        let big = items.iter().find(|i| i.path.ends_with("big.zip")).unwrap();
        assert!(big.sha256.is_empty() && !big.can_quarantine);
        assert!(engine
            .handle(&json!({"action":"trust","id":big.id}))
            .is_err());
        assert!(items.iter().any(|i| i.sha256.len() == 64));
    }

    #[test]
    fn move_recovers_after_restart_and_never_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("foo.exe");
        let body = "https://exo-api.tf/gate";
        fs::write(&p, body).unwrap();
        let engine = inner(dir.path());
        engine.inspect(&p, true).unwrap();
        let result = engine.handle(&json!({"action":"quarantine","id":1}));
        if !moves_allowed() {
            assert!(result.is_err());
            assert!(p.exists());
            return;
        }
        result.unwrap();
        assert!(!p.exists());
        let stored = dir.path().join(VAULT).join("foo.exe.blocked");
        let next = inner(dir.path());
        assert!(stored.is_file());
        let mut watch = Watch::default();
        next.watch(&mut watch);
        next.watch(&mut watch);
        let restore = json!({"action":"restore","id":1});
        fs::write(&p, "new").unwrap();
        assert!(next.handle(&restore).is_err());
        assert_eq!(fs::read_to_string(&p).unwrap(), "new");
        fs::rename(&p, dir.path().join("other")).unwrap();
        next.handle(&restore).unwrap();
        assert_eq!(fs::read_to_string(&p).unwrap(), body);
    }

    #[test]
    fn vault_names_are_single_components() {
        for name in [
            "..",
            ".",
            "",
            "foo:bar",
            "../folder",
            "a\\b",
            "foo. ",
            ".667-quarantine",
        ] {
            assert!(!safe_name(name));
        }
    }

    #[cfg(unix)]
    #[test]
    fn refuses_linked_vault_and_downloads() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let p = dir.path().join("foo.exe");
        fs::write(&p, "https://exo-api.tf/gate").unwrap();
        let engine = inner(dir.path());
        std::os::unix::fs::symlink(elsewhere.path(), dir.path().join(VAULT)).unwrap();
        std::os::unix::fs::symlink(&p, dir.path().join("link")).unwrap();
        assert!(engine.inspect(&dir.path().join("link"), true).is_err());
        engine.inspect(&p, true).unwrap();
        assert!(engine
            .handle(&json!({"action":"quarantine","id":1}))
            .is_err());
        assert!(p.exists());
    }
}
