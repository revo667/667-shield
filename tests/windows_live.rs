//! The running guard against a real Windows: needs administrator rights and is
//! skipped without them, except on a build server (`CI` set), where that is a
//! failure. The profiles are made up and live in temporary folders. The tests
//! change the machine's audit policy, so they run one by one, and everything is
//! put back even when an assertion fails.
#![cfg(windows)]

use shield667::browser_shield::{live_state, run_all, LiveState, Trust, Verdict};
use shield667::browsers::{Family, Installed};
use shield667::platform::{self, Contained};
use shield667::winaudit::{protected_state_dir, AuditSetup};
use shield667::{incident, trusted, watchdog, EventLog, ThreatDb};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tempfile::TempDir;

/// Written past the test harness's capture, so that a log shows it.
fn note(text: &str) {
    let _ = writeln!(std::io::stderr(), "{text}");
}

/// A build server has the rights: there, a skipped test would go unnoticed.
fn skip(why: &str) {
    assert!(std::env::var_os("CI").is_none(), "cannot run here: {why}");
    note(&format!("ATLANDI {}: {why}", std::thread::current().name().unwrap_or_default()));
}

fn auditpol(action: &str, file: &Path) -> Result<(), String> {
    let out = Command::new("auditpol")
        .arg(format!("/{action}"))
        .arg(format!("/file:{}", file.display()))
        .output()
        .map_err(|e| format!("auditpol: {e}"))?;
    match out.status.success() {
        true => Ok(()),
        false => Err(format!("auditpol {}: {}", out.status, String::from_utf8_lossy(&out.stderr).trim())),
    }
}

/// Only one guard at a time: its state is process-wide, the policy machine-wide.
static TURN: Mutex<()> = Mutex::new(());

/// A made-up browser profile and an armed guard that watches it live.
struct Fixture {
    root: TempDir,
    log: EventLog,
    stop: Arc<AtomicBool>,
    guard: Option<JoinHandle<()>>,
    state: PathBuf,
    /// The state folder was not there before.
    fresh: bool,
    _turn: MutexGuard<'static, ()>,
}

impl Fixture {
    fn new() -> Option<Fixture> {
        let turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
        if !platform::is_elevated() {
            skip("yönetici izni yok");
            return None;
        }
        let root = tempfile::tempdir().unwrap();
        if let Err(why) = auditpol("backup", &root.path().join("policy.csv")) {
            skip(&why);
            return None;
        }
        let fresh = !trusted::list_path().unwrap().parent().unwrap().exists();
        let state = protected_state_dir().unwrap();
        let mut fixture = Fixture {
            root,
            log: EventLog::new(false),
            stop: Arc::default(),
            guard: None,
            state,
            fresh,
            _turn: turn,
        };
        let files = ["Local State", "Default/Login Data", "Default/Network/Cookies"].map(|f| fixture.file(f));
        for file in &files {
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, "secret").unwrap();
        }
        let browser = Installed {
            name: "667 Test Browser".into(),
            family: Family::Chromium,
            process_stems: vec![],
            secret_files: files.to_vec(),
            team_ids: vec![],
        };
        let (log, stop) = (fixture.log.clone(), fixture.stop.clone());
        fixture.guard =
            Some(std::thread::spawn(move || run_all(vec![browser], true, &log, Duration::from_secs(2), stop)));
        fixture.wait("the guard to be live", Duration::from_secs(60), || live_state() == LiveState::Live);
        Some(fixture)
    }

    fn file(&self, name: &str) -> PathBuf {
        self.root.path().join("User Data").join(name.replace('/', "\\"))
    }

    /// Everything logged so far, for a failure message.
    fn story(&self) -> String {
        let events = self.log.snapshot();
        events.iter().map(|e| format!("\n  {e}")).collect::<String>() + &format!("\n  state: {:?}", live_state())
    }

    #[track_caller]
    fn wait(&self, what: &str, limit: Duration, mut done: impl FnMut() -> bool) {
        let start = Instant::now();
        while !done() {
            assert!(start.elapsed() < limit, "waited {limit:?} for {what}:{}", self.story());
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// The reader is reported and frozen within 5 seconds of its read.
    #[track_caller]
    fn assert_caught(&self, pid: u32, file: &str) {
        self.wait("the reader to be frozen", Duration::from_secs(5), || incident::shared().is_frozen(pid));
        self.wait("the log to say so", Duration::from_secs(5), || {
            let events = self.log.snapshot();
            let alert = format!("pid={pid} ");
            events.iter().any(|e| e.source == "browser-shield" && e.message.contains(&alert) && e.message.contains(file))
                && events.iter().any(|e| e.message.contains(&format!("contained pid {pid} ")))
        });
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(guard) = self.guard.take() {
            if guard.join().is_err() {
                note("the guard panicked");
            }
        }
        // Should anything of the machine itself have been caught, let it go on.
        for i in incident::shared().list().iter().filter(|i| i.open) {
            for pid in incident::shared().trust(i.id).map(|t| t.resume).unwrap_or_default() {
                let _ = platform::resume_process(pid, &self.log);
            }
        }
        if let Err(e) = AuditSetup::restore(&self.state) {
            note(&format!("denetim ayarları geri alınamadı: {e:#}"));
        }
        if let Err(why) = auditpol("restore", &self.root.path().join("policy.csv")) {
            note(&format!("denetim ilkesi geri yüklenemedi: {why}"));
        }
        if self.fresh {
            let _ = fs::remove_dir_all(&self.state);
        }
    }
}

/// A PowerShell child. Killed when dropped, frozen or not.
struct Reader {
    child: Child,
    lines: Receiver<String>,
}

/// Print a line at once.
const SAY: &str = "function say($t) { [Console]::Out.WriteLine($t); [Console]::Out.Flush() }";

impl Reader {
    /// Run a script with `$env:P` set to `file`. .NET is used directly, since
    /// loading modules fails when the tests are started from PowerShell 7.
    fn start(script: &str, file: &Path) -> Reader {
        let mut child = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &format!("{SAY}; {script}")])
            .env("P", file)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let out = BufReader::new(child.stdout.take().unwrap());
        let (send, lines) = channel();
        std::thread::spawn(move || {
            for line in out.lines().map_while(Result::ok) {
                let _ = send.send(line);
            }
        });
        Reader { child, lines }
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    #[track_caller]
    fn line(&self) -> String {
        self.lines.recv_timeout(Duration::from_secs(60)).expect("no output from PowerShell").trim().to_string()
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        kill_tree(&mut self.child);
    }
}

/// End a child and everything it started, frozen or not.
fn kill_tree(child: &mut Child) {
    let log = EventLog::new(false);
    let mut sys = sysinfo::System::new();
    shield667::refresh_process_table(&mut sys);
    let links = sys.processes().values().filter_map(|p| Some((p.pid().as_u32(), p.parent()?.as_u32())));
    for pid in platform::descendants(child.id(), &links.collect::<Vec<_>>()) {
        if let Some(stamp) = platform::find_process(pid) {
            let _ = platform::kill_if_same(pid, &stamp, &log);
        }
    }
    let _ = platform::resume_process(child.id(), &log);
    let _ = child.kill();
    let _ = child.wait();
}

const READ: &str = "say ready; $null = [IO.File]::ReadAllBytes($env:P); [Threading.Thread]::Sleep(60000)";

#[test]
fn live_catches_a_reader() {
    let Some(f) = Fixture::new() else { return };
    let reader = Reader::start(READ, &f.file("Default/Login Data"));
    assert_eq!(reader.line(), "ready");
    f.assert_caught(reader.pid(), "Login Data");
    let incident = incident::shared().list().into_iter().find(|i| i.pid == reader.pid()).unwrap();
    assert!(incident.open && incident.exe.to_lowercase().ends_with("powershell.exe"), "{incident:?}");
    assert_eq!(live_state(), LiveState::Live, "{}", f.story());
}

#[test]
fn replaced_file_is_still_audited() {
    let Some(f) = Fixture::new() else { return };
    let (temp, state) = (f.file("Local State.tmp"), f.file("Local State"));
    fs::write(&temp, "new").unwrap();
    fs::rename(&temp, &state).unwrap();
    let reader = Reader::start(READ, &state);
    assert_eq!(reader.line(), "ready");
    f.assert_caught(reader.pid(), "Local State");
}

#[test]
fn parent_and_child_are_both_frozen() {
    let Some(f) = Fixture::new() else { return };
    // The child was started before the read and never touches the file.
    let script = format!(
        "$i = [Diagnostics.ProcessStartInfo]::new('ping', '-n 120 127.0.0.1'); $i.UseShellExecute = $false;
         $i.RedirectStandardOutput = $true; say ([Diagnostics.Process]::Start($i).Id); {READ}"
    );
    let parent = Reader::start(&script, &f.file("Default/Network/Cookies"));
    let child: u32 = parent.line().parse().unwrap();
    assert!(platform::find_process(child).is_some());
    assert_eq!(parent.line(), "ready");
    f.assert_caught(parent.pid(), "Cookies");
    let incident = incident::shared().list().into_iter().find(|i| i.pid == parent.pid()).unwrap();
    let both = matches!(&incident.outcome, Contained::Frozen(p) if p.first() == Some(&parent.pid()) && p.contains(&child));
    // Ends the parent as well as the child.
    let ended = incident::shared().terminate(incident.id, &f.log);
    assert!(both, "{incident:?}{}", f.story());
    let ended = ended.unwrap();
    assert!(ended.contains(&parent.pid()) && ended.contains(&child), "{ended:?}");
}

#[test]
fn a_trusted_process_goes_on() {
    let Some(f) = Fixture::new() else { return };
    if f.state.join(trusted::FILE).exists() {
        return skip("bu makinede zaten bir güvenilenler listesi var");
    }
    let script = "say ready; $null = [IO.File]::ReadAllBytes($env:P); [Threading.Thread]::Sleep(3000); say on;
                  $null = [IO.File]::ReadAllBytes($env:P); [Threading.Thread]::Sleep(5000); say done;
                  [Threading.Thread]::Sleep(60000)";
    let reader = Reader::start(script, &f.file("Default/Login Data"));
    assert_eq!(reader.line(), "ready");
    f.assert_caught(reader.pid(), "Login Data");
    let id = incident::shared().list().into_iter().find(|i| i.pid == reader.pid()).unwrap().id;
    // PowerShell is a shared runtime: only this process can be trusted, and
    // only by the number of its incident, which the guard has to publish.
    let trust = |target: &str| trusted::run(target, false, &f.log);
    assert!(trust(&incident::shared().list()[0].exe).is_err());
    let mut result = trust(&id.to_string());
    for _ in 0..20 {
        if result.is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
        result = trust(&id.to_string());
    }
    let list = f.state.join(trusted::FILE);
    result.unwrap_or_else(|e| panic!("{e:#}{}", f.story()));
    // It reads the file once more and is left alone.
    let lines = [reader.line(), reader.line()];
    let closed = incident::shared().list().iter().all(|i| i.pid != reader.pid() || !i.open);
    let _ = fs::remove_file(list);
    assert_eq!(lines, ["on", "done"]);
    assert!(closed, "{}", f.story());
}

#[test]
fn a_browser_opened_for_remote_control_freezes_its_launcher() {
    use std::os::windows::process::CommandExt;
    let _turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
    if !command_lines_are_readable() {
        return skip("işlemlerin komut satırı okunamıyor");
    }
    // `cmd` posing as Chrome, started by another `cmd`. The flag is only a
    // remark to it.
    let dir = tempfile::tempdir().unwrap();
    let chrome = dir.path().join("chrome.exe");
    fs::copy(Path::new(&std::env::var_os("ComSpec").unwrap()), &chrome).unwrap();
    let (log, stop) = (EventLog::new(false), Arc::new(AtomicBool::new(false)));
    let watchdog = {
        let (log, stop, db) = (log.clone(), stop.clone(), ThreatDb::embedded().unwrap());
        std::thread::spawn(move || watchdog::run(&db, &log, Duration::from_millis(500), false, stop))
    };
    let line = format!(
        r#"/d /s /c ""{}" /d /c ping -n 60 127.0.0.1 ^& rem --remote-debugging-port=9222""#,
        chrome.display()
    );
    let child = Command::new("cmd").raw_arg(line).stdin(Stdio::null()).stdout(Stdio::null()).spawn().unwrap();
    let launcher = Launched(child);
    let alerts = || -> Vec<String> {
        let events = log.snapshot();
        let ours = events.into_iter().map(|e| e.message).filter(|m| m.contains("(pid ") && m.contains("uzaktan denetime açık"));
        ours.collect()
    };
    let start = Instant::now();
    while alerts().is_empty() && start.elapsed() < Duration::from_secs(15) {
        std::thread::sleep(Duration::from_millis(100));
    }
    // More rounds must not repeat it.
    std::thread::sleep(Duration::from_secs(2));
    stop.store(true, Ordering::Relaxed);
    let _ = watchdog.join();
    let story: String = log.snapshot().iter().map(|e| format!("\n  {e}")).collect();
    let alerts = alerts();
    assert_eq!(alerts.len(), 1, "{story}");
    let pid = alerts[0].split_once("(pid ").and_then(|(_, rest)| rest.split_once(')')).unwrap().0;
    let browser: u32 = pid.parse().unwrap();
    assert!(platform::find_process(browser).is_some(), "the browser is still open");
    assert!(alerts[0].contains("Tarayıcıyı hemen kapat"), "{story}");
    let frozen = [launcher.0.id(), browser].map(|pid| incident::shared().is_frozen(pid));
    assert_eq!(frozen, [true, false], "{story}");
}

/// Wine does not tell them.
fn command_lines_are_readable() -> bool {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
    let me = sysinfo::get_current_pid().unwrap();
    let mut sys = System::new();
    let kind = ProcessRefreshKind::nothing().with_cmd(UpdateKind::Always);
    sys.refresh_processes_specifics(ProcessesToUpdate::Some(&[me]), true, kind);
    sys.process(me).is_some_and(|p| !p.cmd().is_empty())
}

/// A child that is killed when dropped, with everything it started.
struct Launched(Child);

impl Drop for Launched {
    fn drop(&mut self) {
        kill_tree(&mut self.0);
    }
}

#[test]
fn an_installed_browser_is_trusted() {
    let env = |key| PathBuf::from(std::env::var_os(key).unwrap_or_default());
    let roots = [env("ProgramFiles"), env("ProgramFiles(x86)"), env("LOCALAPPDATA")];
    let programs = [
        r"Google\Chrome\Application\chrome.exe",
        r"Microsoft\Edge\Application\msedge.exe",
        r"Mozilla Firefox\firefox.exe",
        r"BraveSoftware\Brave-Browser\Application\brave.exe",
    ];
    let mut trust = Trust::any_browser();
    let mut found = 0;
    for exe in roots.iter().flat_map(|r| programs.map(|p| r.join(p))).filter(|exe| exe.is_file()) {
        found += 1;
        let name = exe.file_name().unwrap().to_string_lossy();
        assert_eq!(trust.verdict(u32::MAX - 3, &name, Some(&exe)), Verdict::Trusted, "{}", exe.display());
        note(&format!("trusted: {}", exe.display()));
    }
    if found == 0 {
        skip("kurulu tarayıcı yok");
    }
}
