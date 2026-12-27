//! File-read auditing against a real Windows: needs administrator rights and is
//! skipped without them. It changes the machine's audit policy for a moment, so
//! the tests run one by one (`--test-threads=1` does no harm). Only folders created here are touched, and
//! everything is put back even when an assertion fails.
#![cfg(windows)]

use shield667::winaudit::{AuditSetup, ReadEvent, Subscription};
use std::fs;
use std::os::windows::fs::{symlink_file, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tempfile::TempDir;

/// The "File System" audit subcategory.
const FILE_SYSTEM: &str = "/subcategory:{0CCE921D-69AE-11D9-BED3-505054503030}";

fn auditpol(args: &[&str]) -> Option<Output> {
    Command::new("auditpol").args(args).output().ok().filter(|o| o.status.success())
}

/// The policy as `auditpol` prints it: only compared, as it is localised.
fn policy() -> String {
    let out = auditpol(&["/get", FILE_SYSTEM, "/r"]).expect("auditpol /get");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// A folder to guard, a place for the backup, and the machine's audit policy,
/// which is put back when this is dropped.
struct Fixture {
    root: TempDir,
    dir: PathBuf,
    state: PathBuf,
    _turn: MutexGuard<'static, ()>,
}

/// The policy is machine-wide, so only one test may run at a time.
static TURN: Mutex<()> = Mutex::new(());

impl Fixture {
    /// Starts with success auditing off and failure auditing on.
    fn new() -> Option<Fixture> {
        let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
        let root = tempfile::tempdir().unwrap();
        let saved = format!("/file:{}", root.path().join("policy.csv").display());
        if auditpol(&["/backup", &saved]).is_none() {
            eprintln!("ATLANDI: yönetici izni yok");
            return None;
        }
        let (dir, state) = (root.path().join("Default"), root.path().join("state"));
        fs::create_dir_all(dir.join("Cache")).unwrap();
        fs::create_dir(&state).unwrap();
        fs::write(dir.join("Login Data"), "secret").unwrap();
        fs::write(dir.join("Cache").join("data_0"), "cache").unwrap();
        let fixture = Fixture { root, dir, state, _turn };
        auditpol(&["/set", FILE_SYSTEM, "/success:disable", "/failure:enable"]).expect("auditpol /set");
        Some(fixture)
    }

    /// Set up auditing for the folder, which must work.
    fn apply(&self) {
        let setup = AuditSetup::apply(std::slice::from_ref(&self.dir), &self.state).unwrap();
        assert!(setup.failed.is_empty(), "{:?}", setup.failed);
        assert_eq!(setup.covered, std::slice::from_ref(&self.dir));
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = AuditSetup::restore(&self.state);
        let saved = format!("/file:{}", self.root.path().join("policy.csv").display());
        if auditpol(&["/restore", &saved]).is_none() {
            eprintln!("denetim ilkesi geri yüklenemedi");
        }
    }
}

/// Run PowerShell with `$env:P` set to `path`. .NET is used directly, since
/// loading modules fails when the tests are started from PowerShell 7.
fn powershell(script: &str, path: &str) -> (u32, String) {
    let child = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .env("P", path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id();
    let out = child.wait_with_output().unwrap();
    let errors = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success() && errors.trim().is_empty(), "{script}: {errors}");
    (pid, String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// `sections` of a file's or folder's security, as Windows writes them down.
fn sddl(path: &Path, sections: &str) -> String {
    let class = if path.is_dir() { "Directory" } else { "File" };
    let script = format!("[IO.{class}]::GetAccessControl($env:P, '{sections}').GetSecurityDescriptorSddlForm('{sections}')");
    powershell(&script, path.to_str().unwrap()).1
}

/// How many "Everyone" audit entries there are.
fn entries(path: &Path) -> usize {
    sddl(path, "Audit").matches(";;;WD)").count()
}

/// Add an audit entry of the user's own: Everyone, failed writes.
fn add_own_entry(dir: &Path, protect: bool) {
    let protect = if protect { "$acl.SetAuditRuleProtection($true, $true);" } else { "" };
    let script = format!(
        "$acl = [IO.Directory]::GetAccessControl($env:P, 'Audit'); {protect}
         $who = [Security.Principal.SecurityIdentifier]::new('S-1-1-0');
         $rule = [Security.AccessControl.FileSystemAuditRule]::new($who, 'WriteData', 'None', 'None', 'Failure');
         $acl.AddAuditRule($rule); [IO.Directory]::SetAccessControl($env:P, $acl)"
    );
    powershell(&script, dir.to_str().unwrap());
}

/// Read `files` in order from another process and return its pid.
fn read_elsewhere(files: &[PathBuf]) -> u32 {
    let list: Vec<_> = files.iter().map(|f| f.to_str().unwrap()).collect();
    let script = "foreach ($f in $env:P.Split('|')) { $null = [IO.File]::ReadAllBytes($f) }";
    powershell(script, &list.join("|")).0
}

/// Everything `pid` read, up to and including the file called `last`.
fn reads_until(events: &Subscription, pid: u32, last: &str) -> Vec<ReadEvent> {
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut reads = Vec::new();
    while Instant::now() < deadline {
        let Some(event) = events.next(Duration::from_millis(500)) else { continue };
        if event.pid == pid {
            let done = event.file.ends_with(&format!(r"\{last}"));
            reads.push(event);
            if done {
                return reads;
            }
        }
    }
    let files: Vec<_> = reads.iter().map(|r| &r.file).collect();
    panic!("no event for {last} by {pid}; error {:?}, dropped {}, saw {files:?}", events.error(), events.dropped());
}

#[test]
fn reads_by_another_process_are_reported() {
    let Some(f) = Fixture::new() else { return };
    let login = f.dir.join("Login Data");
    {
        // A running browser holds its files like this.
        let _held = fs::File::options().read(true).write(true).share_mode(0).open(&login).unwrap();
        f.apply();
    }
    let events = Subscription::open().unwrap();

    // A file that was there before.
    let pid = read_elsewhere(std::slice::from_ref(&login));
    let reads = reads_until(&events, pid, "Login Data");
    let read = reads.last().unwrap();
    assert!(read.exe.to_lowercase().ends_with("powershell.exe"), "{}", read.exe);
    // Short names (`RUNNER~1`) are written out.
    assert!(!read.file.contains('~'), "{}", read.file);

    // One replaced the way browsers save: a new file renamed over the old one.
    let (temp, state) = (f.dir.join("Local State.tmp"), f.dir.join("Local State"));
    fs::write(&state, "old").unwrap();
    fs::write(&temp, "new").unwrap();
    fs::rename(&temp, &state).unwrap();
    let pid = read_elsewhere(&[state]);
    reads_until(&events, pid, "Local State");

    // Subfolders are left out, for old files and new ones.
    let cache = f.dir.join("Cache");
    fs::write(cache.join("data_1"), "cache").unwrap();
    let pid = read_elsewhere(&[cache.join("data_0"), cache.join("data_1"), login]);
    let reads = reads_until(&events, pid, "Login Data");
    assert!(reads.iter().all(|r| !r.file.contains(r"\Cache\")), "a subfolder is audited");
    assert_eq!((events.error(), events.dropped()), (None, 0));
}

#[test]
fn restore_puts_everything_back_exactly() {
    let Some(f) = Fixture::new() else { return };
    let login = f.dir.join("Login Data");
    let other = f.root.path().join("Profile 1");
    let gone = f.root.path().join("Profile 2");
    fs::create_dir(&other).unwrap();
    fs::create_dir(&gone).unwrap();
    // One folder without a SACL, one with an entry and inheritance switched off.
    add_own_entry(&other, true);
    let everything = || (policy(), sddl(&f.dir, "Audit"), sddl(&login, "Audit"), sddl(&other, "Audit"));
    let before = everything();

    let setup = AuditSetup::apply(&[f.dir.clone(), other.clone(), gone.clone()], &f.state).unwrap();
    assert_eq!((setup.covered.len(), setup.failed.len()), (3, 0), "{:?}", setup.failed);
    let during = everything();
    assert!(before.0 != during.0 && before.1 != during.1 && before.2 != during.2 && before.3 != during.3);
    fs::write(f.dir.join("Cookies"), "new").unwrap();
    assert_eq!(entries(&f.dir.join("Cookies")), 1);

    fs::remove_dir(&gone).unwrap();
    AuditSetup::restore(&f.state).unwrap();
    assert_eq!(everything(), before);
    assert_eq!(entries(&f.dir.join("Cookies")), 0);
    assert_eq!(fs::read_dir(&f.state).unwrap().count(), 0, "the backup is used up");
    AuditSetup::restore(&f.state).unwrap();
}

#[test]
fn success_auditing_that_was_on_stays_on() {
    let Some(f) = Fixture::new() else { return };
    auditpol(&["/set", FILE_SYSTEM, "/success:enable", "/failure:disable"]).unwrap();
    let before = policy();
    f.apply();
    assert_eq!(policy(), before);
    AuditSetup::restore(&f.state).unwrap();
    assert_eq!(policy(), before);
}

#[test]
fn a_second_apply_adds_nothing() {
    let Some(f) = Fixture::new() else { return };
    let login = f.dir.join("Login Data");
    let backup = || {
        let file = fs::read_dir(&f.state).unwrap().next().unwrap().unwrap();
        fs::read(file.path()).unwrap()
    };
    f.apply();
    let first = (sddl(&f.dir, "Audit"), sddl(&login, "Audit"), policy(), backup());
    f.apply();
    assert_eq!((sddl(&f.dir, "Audit"), sddl(&login, "Audit"), policy(), backup()), first);
    assert_eq!((entries(&f.dir), entries(&login)), (1, 1));
}

#[test]
fn an_entry_added_meanwhile_survives_restore() {
    let Some(f) = Fixture::new() else { return };
    f.apply();
    add_own_entry(&f.dir, false);
    assert_eq!(entries(&f.dir), 2);
    AuditSetup::restore(&f.state).unwrap();
    let left = sddl(&f.dir, "Audit");
    assert!(entries(&f.dir) == 1 && left.contains("(AU;FA;"), "{left}");
}

#[test]
fn only_the_audit_list_is_written() {
    let Some(f) = Fixture::new() else { return };
    let dir = f.dir.to_str().unwrap();
    // The integrity label lives in the SACL too, but is not an audit entry.
    let labelled = Command::new("icacls").args([dir, "/setintegritylevel", "(OI)(CI)L"]).output().unwrap();
    assert!(labelled.status.success());
    // `icacls` prints the permissions and the label.
    let state = || {
        let out = Command::new("icacls").args([dir, "/T"]).output().unwrap();
        (out.stdout, sddl(&f.dir, "Owner, Group, Access"), sddl(&f.dir.join("Login Data"), "Owner, Group, Access"))
    };
    let before = state();
    f.apply();
    assert!(state() == before, "apply changed more than the audit list");
    AuditSetup::restore(&f.state).unwrap();
    assert!(state() == before, "restore changed more than the audit list");
}

#[test]
fn links_are_never_followed() {
    let Some(f) = Fixture::new() else { return };
    let outside = f.root.path().join("outside");
    fs::create_dir_all(outside.join("Default")).unwrap();
    fs::write(outside.join("file"), "x").unwrap();
    let junction = f.root.path().join("junction");
    let made = Command::new("cmd").args(["/c", "mklink", "/J"]).arg(&junction).arg(&outside).output().unwrap();
    assert!(made.status.success());
    symlink_file(outside.join("file"), f.dir.join("Cookies")).unwrap();

    // The folder itself, a folder above it, and a file inside it.
    let dirs = [junction.clone(), junction.join("Default"), f.dir.clone()];
    let setup = AuditSetup::apply(&dirs, &f.state).unwrap();
    assert_eq!((setup.covered.len(), setup.failed.len()), (0, 3), "{setup:?}");
    for path in [outside.clone(), outside.join("Default"), outside.join("file")] {
        assert_eq!(entries(&path), 0, "{}", path.display());
    }
    // What could be audited is, although it is not claimed as covered.
    assert_eq!(entries(&f.dir.join("Login Data")), 1);

    // A link planted later cannot get in the way of putting things back.
    symlink_file(outside.join("file"), f.dir.join("Web Data")).unwrap();
    AuditSetup::restore(&f.state).unwrap();
    assert_eq!(entries(&f.dir.join("Login Data")), 0);
}
