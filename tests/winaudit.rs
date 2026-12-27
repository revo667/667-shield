//! File-read auditing against a real Windows: needs administrator rights and is
//! skipped without them, except on a build server (`CI` set), where that is a
//! failure. It changes the machine's audit policy for a moment, so
//! the tests run one by one (`--test-threads=1` does no harm). Only folders created here are touched, and
//! everything is put back even when an assertion fails.
#![cfg(windows)]

use shield667::winaudit::{protect_state_dir, AuditSetup, ReadEvent, Subscription};
use std::fs;
use std::io::Write;
use std::os::windows::fs::{symlink_file, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tempfile::TempDir;

/// The "File System" audit subcategory.
const FILE_SYSTEM: &str = "/subcategory:{0CCE921D-69AE-11D9-BED3-505054503030}";

fn auditpol(args: &[&str]) -> Result<Output, String> {
    let out = Command::new("auditpol").args(args).output().map_err(|e| format!("auditpol: {e}"))?;
    if out.status.success() {
        return Ok(out);
    }
    let text = [out.stdout, out.stderr].concat();
    Err(format!("auditpol {}: {}", out.status, String::from_utf8_lossy(&text).trim()))
}

/// Written past the test harness's capture, so that a log shows it.
fn note(text: &str) {
    let _ = writeln!(std::io::stderr(), "{text}");
}

/// A build server has the rights: there, a skipped test would go unnoticed.
fn skip(why: &str) {
    assert!(std::env::var_os("CI").is_none(), "cannot run here: {why}");
    note(&format!("ATLANDI {}: {why}", std::thread::current().name().unwrap_or_default()));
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
        if let Err(why) = auditpol(&["/backup", &saved]) {
            skip(&why);
            return None;
        }
        let (dir, state) = (root.path().join("Default"), root.path().join("state"));
        fs::create_dir_all(dir.join("Cache")).unwrap();
        protect_state_dir(&state).unwrap();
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
        if let Err(why) = auditpol(&["/restore", &saved]) {
            note(&format!("denetim ilkesi geri yüklenemedi: {why}"));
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

/// Add an audit entry of the user's own for Everyone. `rule` is what follows the
/// account in `FileSystemAuditRule`. Windows applies it to existing files too.
fn add_own_entry(path: &Path, rule: &str, protect: bool) {
    let class = if path.is_dir() { "Directory" } else { "File" };
    let protect = if protect { "$acl.SetAuditRuleProtection($true, $true);" } else { "" };
    let script = format!(
        "$acl = [IO.{class}]::GetAccessControl($env:P, 'Audit'); {protect}
         $who = [Security.Principal.SecurityIdentifier]::new('S-1-1-0');
         $rule = [Security.AccessControl.FileSystemAuditRule]::new($who, {rule});
         $acl.AddAuditRule($rule); [IO.{class}]::SetAccessControl($env:P, $acl)"
    );
    powershell(&script, path.to_str().unwrap());
}

/// Failed writes to the folder itself.
const FAILED_WRITES: &str = "'WriteData', 'None', 'None', 'Failure'";
/// Successful reads, here and in subfolders: entry flags 0x43, mask 1.
const ALL_READS: &str = "'ReadData', 'ContainerInherit, ObjectInherit', 'None', 'Success'";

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
    add_own_entry(&other, FAILED_WRITES, true);
    let everything = || (policy(), sddl(&f.dir, "Audit"), sddl(&login, "Audit"), sddl(&other, "Audit"));
    let before = everything();

    let setup = AuditSetup::apply(&[f.dir.clone(), other.clone(), gone.clone()], &f.state).unwrap();
    assert_eq!((setup.covered.len(), setup.failed.len()), (3, 0), "{:?}", setup.failed);
    let during = everything();
    assert!(before.0 != during.0 && before.1 != during.1 && before.2 != during.2 && before.3 != during.3);
    fs::write(f.dir.join("Cookies"), "new").unwrap();
    let cookies = sddl(&f.dir.join("Cookies"), "Audit");
    assert!(cookies.contains("(AU;IDSA;CC;;;WD)"), "marked as inherited: {cookies}");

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
    add_own_entry(&f.dir, FAILED_WRITES, false);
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

#[test]
fn the_users_own_entries_survive() {
    let Some(f) = Fixture::new() else { return };
    let login = f.dir.join("Login Data");
    // On a file, before and after us.
    let (own, later) = (f.dir.join("Own"), f.dir.join("Later"));
    let on_file = "'ReadData', 'Success'";
    fs::write(&own, "x").unwrap();
    add_own_entry(&own, on_file, false);
    let before = sddl(&own, "Audit");
    f.apply();
    fs::write(&later, "x").unwrap();
    add_own_entry(&later, on_file, false);
    AuditSetup::restore(&f.state).unwrap();
    assert_eq!(sddl(&own, "Audit"), before);
    assert_eq!((entries(&later), entries(&login)), (1, 0), "{}", sddl(&later, "Audit"));

    // On a whole folder, for the very same reads.
    let audited = f.root.path().join("audited");
    fs::create_dir(&audited).unwrap();
    fs::write(audited.join("old"), "x").unwrap();
    add_own_entry(&audited, ALL_READS, false);
    // Moved in, so it never inherited the entry: ours has to go again.
    fs::rename(&login, audited.join("moved")).unwrap();
    let old = || (sddl(&audited, "Audit"), sddl(&audited.join("old"), "Audit"), entries(&audited.join("moved")));
    let before = old();
    assert_eq!(before.2, 0);
    let setup = AuditSetup::apply(std::slice::from_ref(&audited), &f.state).unwrap();
    assert_eq!(setup.covered.len(), 1, "{:?}", setup.failed);
    assert_eq!(entries(&audited.join("moved")), 1);
    fs::write(audited.join("new"), "x").unwrap();
    AuditSetup::restore(&f.state).unwrap();
    assert_eq!(old(), before);
    assert_eq!(entries(&audited.join("new")), 1, "its folder audits it");
}

#[test]
fn hard_links_are_refused() {
    let Some(f) = Fixture::new() else { return };
    let (outside, login) = (f.root.path().join("outside"), f.dir.join("Login Data"));
    fs::write(&outside, "x").unwrap();
    let planted = f.dir.join("Cookies");
    fs::hard_link(&outside, &planted).unwrap();

    let apply = || AuditSetup::apply(std::slice::from_ref(&f.dir), &f.state).unwrap();
    let setup = apply();
    assert!(setup.covered.is_empty());
    assert!(setup.failed[0].1.contains("sabit bağlantı"), "{:?}", setup.failed);
    assert_eq!((entries(&outside), entries(&login)), (0, 1));

    // One we changed is put back even if it has a second name by now; one we
    // did not record is left alone.
    let second = f.root.path().join("second");
    fs::hard_link(&login, &second).unwrap();
    add_own_entry(&outside, "'ReadData', 'Success'", false);
    AuditSetup::restore(&f.state).unwrap();
    assert_eq!((entries(&outside), entries(&second)), (1, 0));

    fs::remove_file(&second).unwrap();
    fs::remove_file(&planted).unwrap();
    assert_eq!(apply().covered.len(), 1);
}

#[test]
fn the_state_folder_must_belong_to_administrators() {
    let Some(f) = Fixture::new() else { return };
    let dirs = std::slice::from_ref(&f.dir);
    // The one made for us: nobody else has any access, and it can be reused.
    let security = sddl(&f.state, "Owner, Access");
    assert!(security.starts_with("O:BA") && security.contains("D:P"), "{security}");
    assert_eq!(security.matches("(A;").count(), 2, "{security}");
    protect_state_dir(&f.state).unwrap();

    // A folder anyone may have planted, and a link to a good one.
    let (planted, link) = (f.root.path().join("planted"), f.root.path().join("link"));
    fs::create_dir(&planted).unwrap();
    let everyone = Command::new("icacls").arg(&planted).args(["/grant", "*S-1-1-0:(OI)(CI)F"]).output().unwrap();
    assert!(everyone.status.success());
    let made = Command::new("cmd").args(["/c", "mklink", "/J"]).arg(&link).arg(&f.state).output().unwrap();
    assert!(made.status.success());
    let before = (policy(), sddl(&f.dir, "Audit"));
    for bad in [&planted, &link] {
        assert!(protect_state_dir(bad).is_err(), "{}", bad.display());
        assert!(AuditSetup::apply(dirs, bad).is_err(), "{}", bad.display());
        assert!(AuditSetup::restore(bad).is_err(), "{}", bad.display());
    }
    assert_eq!((policy(), sddl(&f.dir, "Audit")), before);
}
