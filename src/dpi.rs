//! DPI bypass — drives the vendored GoodbyeDPI engine so users (in Turkey and
//! elsewhere) can reach sites their ISP blocks via deep packet inspection, such
//! as Discord, Roblox and Wattpad.
//!
//! The engine binaries live under `vendor/goodbyedpi/` (shipped next to the
//! shield executable). We run `goodbyedpi.exe <preset> --blacklist
//! blacklist.txt`, with a blacklist limited to the sites we want to unblock.
//! Windows only (GoodbyeDPI uses the WinDivert driver); on other platforms the
//! calls return a clear message.
//!
//! **Auto-detection.** No single GoodbyeDPI method works on every Turkish ISP —
//! which of the ~7 known methods gets through depends on the provider and the
//! current blocking technique. So instead of hard-coding one, the shield tries
//! each method in turn, probes whether the blocked sites actually become
//! reachable, and keeps the first one that works — then remembers it (saved
//! under the state dir) and uses it directly from then on. If a saved method
//! later stops working, detection runs again.
//!
//! Engine: GoodbyeDPI 0.2.2 by ValdikSS (Apache-2.0). The Turkey method presets
//! and default blacklist come from SplitWire-Turkey by cagritaskn (MIT). See
//! README.

use crate::log::EventLog;
use anyhow::{anyhow, Result};
use std::path::PathBuf;
use std::process::Child;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

pub const ENGINE: &str = "GoodbyeDPI 0.2.2";

/// Default engine preset (GoodbyeDPI mode -5, as used by its own service script).
pub const DEFAULT_PRESET: &str = "-5";

/// Sites probed to decide whether a method actually got through. A method is
/// accepted only if an HTTPS request to each of these completes — proving the
/// ISP's DPI reset is no longer cutting the connection.
pub const CANARIES: &[&str] = &["discord.com", "www.roblox.com"];

/// Give the engine this long to attach the WinDivert driver before probing.
const INIT_WAIT: Duration = Duration::from_millis(2500);
/// Per-site probe timeout.
const PROBE_TIMEOUT: Duration = Duration::from_secs(4);

/// Sites this feature unblocks by default (from `vendor/goodbyedpi/blacklist.txt`).
pub const UNBLOCKS: &[&str] = &["Discord", "Roblox", "Wattpad"];

/// Current DPI-bypass state.
#[derive(Debug, Clone, Default)]
pub struct DpiStatus {
    /// Platform can run the engine (Windows).
    pub supported: bool,
    /// Vendored engine files are present.
    pub files_present: bool,
    /// Our GoodbyeDPI process is currently running.
    pub running: bool,
}

/// Locate the vendored engine directory, trying locations relative to the
/// executable first (release layout) then the working dir (dev).
pub fn vendor_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    if crate::platform::is_elevated() {
        let dir = std::env::current_exe().ok()?.parent()?.join("vendor/goodbyedpi");
        return dir.is_dir().then_some(dir);
    }
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("vendor/goodbyedpi"));
            candidates.push(dir.join("../vendor/goodbyedpi"));
            // target/debug/exe -> project root
            candidates.push(dir.join("../../vendor/goodbyedpi"));
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("vendor/goodbyedpi"));
    }
    candidates.into_iter().find(|p| p.join("blacklist.txt").exists())
}

fn engine_exe(dir: &std::path::Path) -> PathBuf {
    dir.join("x86_64").join("goodbyedpi.exe")
}

/// Is the GoodbyeDPI engine process currently running?
pub fn is_running() -> bool {
    let mut sys = sysinfo::System::new();
    crate::refresh_process_table(&mut sys);
    sys.processes().values().any(|p| {
        let n = p.name().to_string_lossy().to_ascii_lowercase();
        n == "goodbyedpi.exe" || n == "goodbyedpi"
    })
}

/// Report the current DPI-bypass status.
pub fn status() -> DpiStatus {
    let dir = vendor_dir();
    let files_present = dir
        .as_ref()
        .map(|d| engine_exe(d).exists() && d.join("blacklist.txt").exists())
        .unwrap_or(false);
    DpiStatus {
        supported: cfg!(windows),
        files_present,
        running: is_running(),
    }
}

// Pin every executable component of the shipped release, including the driver.
// Hash the bytes we copy, so swapping a source after the check has no effect.
#[cfg(any(windows, test))]
const COMPONENTS: [(&str, &str); 3] = [
    ("goodbyedpi.exe", "331ac6c1d22ba5a0a217f3f27d0d823051869cafc8b8ef7f2002fa2accebc74e"),
    ("WinDivert.dll", "a97859785a2df1d4462e7d48d33ccbd89fedd40dac4970f4afd89e63f59ee1ec"),
    ("WinDivert64.sys", "53ab28ec00be6e6f8aefa9ee76fc2735e94d7f3f9dbc06eb2b7ac8cd3084a6af"),
];

#[cfg(any(windows, test))]
fn verified_component(file: &std::path::Path, expected: &str) -> Result<Vec<u8>> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(file)?.take(1024 * 1024).read_to_end(&mut bytes)?;
    if format!("{:x}", Sha256::digest(&bytes)) != expected {
        return Err(anyhow!("DPI dosyası doğrulanamadı: {}", file.display()));
    }
    Ok(bytes)
}

#[cfg(windows)]
fn protected_engine() -> Result<PathBuf> {
    use crate::winaudit::{protect_state_dir, protected_state_dir};
    use std::io::Write;
    if !crate::platform::is_elevated() {
        return Err(anyhow!("DPI için yönetici yetkisi gerekiyor"));
    }
    let src = vendor_dir().ok_or_else(|| anyhow!("vendor/goodbyedpi bulunamadı"))?.join("x86_64");
    let dir = protected_state_dir()?.join("goodbyedpi-0.2.2");
    protect_state_dir(&dir)?;
    protect_state_dir(&dir.join("x86_64"))?;
    let install = |path: PathBuf, data: &[u8]| -> Result<()> {
        match std::fs::File::create_new(&path) {
            Ok(mut file) => file.write_all(data)?,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if std::fs::read(&path)? != data {
                    return Err(anyhow!("DPI dosyası değişmiş: {}", path.display()));
                }
            }
            Err(e) => return Err(e.into()),
        }
        Ok(())
    };
    for (name, hash) in COMPONENTS {
        install(dir.join("x86_64").join(name), &verified_component(&src.join(name), hash)?)?;
    }
    install(dir.join("blacklist.txt"), include_bytes!("../vendor/goodbyedpi/blacklist.txt"))?;
    Ok(dir)
}

/// Launch the engine with the given preset args (plus our blacklist). No
/// logging — detection calls this many times; [`start`] wraps it with logs for
/// a single deliberate launch. Requires administrator rights (WinDivert).
#[cfg(windows)]
fn spawn_engine(preset: &str) -> Result<Child> {
    use std::process::Command;
    let dir = protected_engine()?;
    let exe = engine_exe(&dir);
    if !exe.exists() {
        return Err(anyhow!("engine missing at {}", exe.display()));
    }
    let blacklist = dir.join("blacklist.txt");
    let preset = if preset.trim().is_empty() { DEFAULT_PRESET } else { preset.trim() };
    Command::new(&exe)
        .args(preset.split_whitespace())
        .arg("--blacklist")
        .arg(&blacklist)
        .current_dir(&dir)
        .spawn()
        .map_err(|e| anyhow!("failed to launch engine (run as administrator?): {e}"))
}

#[cfg(not(windows))]
fn spawn_engine(_preset: &str) -> Result<Child> {
    Err(anyhow!(
        "DPI bypass is Windows-only; build and run 667 Shield on Windows to use it"
    ))
}

/// Start the DPI-bypass engine with a single preset and log it. Kept for
/// callers that drive one explicit method; auto-detection uses [`spawn_engine`]
/// directly. Requires administrator rights (the WinDivert driver).
pub fn start(preset: &str, log: &EventLog) -> Result<Child> {
    log.action(
        "dpi",
        format!("starting DPI bypass ({ENGINE} {preset}) for {}", UNBLOCKS.join(", ")),
    );
    match spawn_engine(preset) {
        Ok(child) => {
            log.action("dpi", format!("DPI bypass active (pid {})", child.id()));
            Ok(child)
        }
        Err(e) => {
            log.warn("dpi", e.to_string());
            Err(e)
        }
    }
}

/// Stop a running engine child started by [`start`].
pub fn stop(child: &mut std::process::Child, log: &EventLog) -> Result<()> {
    child.kill().map_err(|e| anyhow!("failed to stop engine: {e}"))?;
    let _ = child.wait();
    log.action("dpi", "DPI bypass stopped");
    Ok(())
}

/// Read available preset names from the vendored presets.txt (name:args lines).
pub fn presets() -> Vec<(String, String)> {
    #[cfg(windows)]
    if crate::platform::is_elevated() {
        return default_presets();
    }
    let Some(dir) = vendor_dir() else { return default_presets() };
    match std::fs::read_to_string(dir.join("presets.txt")) {
        Ok(s) => {
            let v: Vec<(String, String)> = s
                .lines()
                .filter_map(|l| l.split_once(':'))
                .map(|(n, a)| (n.trim().to_string(), a.trim().to_string()))
                .collect();
            if v.is_empty() {
                default_presets()
            } else {
                v
            }
        }
        Err(_) => default_presets(),
    }
}

/// The built-in Turkey method set, used when `presets.txt` is missing. Kept in
/// sync with `vendor/goodbyedpi/presets.txt`. Order is the detection order:
/// fuller methods (mode + TTL + DNS redirect) first, bare TTL last.
fn default_presets() -> Vec<(String, String)> {
    const DNS: &str = "--dns-addr 77.88.8.8 --dns-port 1253 --dnsv6-addr 2a02:6b8::feed:0ff --dnsv6-port 1253";
    vec![
        ("Standart (TTL5+DNS)".into(), format!("-5 --set-ttl 5 {DNS}")),
        ("Mod5+DNS".into(), format!("-5 {DNS}")),
        ("Mod9+DNS".into(), format!("-9 {DNS}")),
        ("TTL3+DNS".into(), format!("--set-ttl 3 {DNS}")),
        ("Mod5".into(), "-5".into()),
        ("Mod9".into(), "-9".into()),
        ("Superonline (TTL3)".into(), "--set-ttl 3".into()),
    ]
}

// ------------------------------------------------------------ auto-detection

/// Which GoodbyeDPI method the shield has settled on, for the dashboard.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Phase {
    /// Not running.
    #[default]
    Off,
    /// Searching for a working method.
    Detecting { current: String, index: usize, total: usize },
    /// A working method is active.
    Active { method: String },
    /// No method got through (or the engine failed).
    Failed { msg: String },
}

impl Phase {
    /// Short machine-readable tag for the UI.
    pub fn tag(&self) -> &'static str {
        match self {
            Phase::Off => "off",
            Phase::Detecting { .. } => "detecting",
            Phase::Active { .. } => "active",
            Phase::Failed { .. } => "failed",
        }
    }
}

/// Shared, cheaply-clonable handle to the current [`Phase`].
#[derive(Clone, Default)]
pub struct DpiState(Arc<Mutex<Phase>>);

impl DpiState {
    pub fn get(&self) -> Phase {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
    fn set(&self, p: Phase) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = p;
    }
}

/// Owns the auto-detect/maintenance thread and the running engine. The engine
/// child is owned inside the worker thread and torn down when the manager is
/// stopped, so there is no cross-thread handoff of the process handle.
#[derive(Default)]
pub struct DpiManager {
    stop: Option<Arc<AtomicBool>>,
    handle: Option<JoinHandle<()>>,
    state: DpiState,
}

impl DpiManager {
    /// Current phase (safe to call from the UI thread any time).
    pub fn phase(&self) -> Phase {
        self.state.get()
    }

    /// Is the manager switched on (detecting or active)?
    pub fn is_on(&self) -> bool {
        self.stop.is_some()
    }

    /// Turn DPI bypass on: start detection in the background. Returns at once;
    /// progress shows up in [`phase`](Self::phase).
    pub fn start(&mut self, log: &EventLog) {
        if self.is_on() {
            return;
        }
        let stop = Arc::new(AtomicBool::new(false));
        let st = self.state.clone();
        let lg = log.clone();
        let s = stop.clone();
        st.set(Phase::Detecting { current: String::new(), index: 0, total: presets().len() });
        log.action("dpi", "DPI bypass on — en uygun method aranıyor");
        self.handle = Some(std::thread::spawn(move || run_auto(&s, &st, &lg)));
        self.stop = Some(stop);
    }

    /// Turn DPI bypass off and stop the engine.
    pub fn stop(&mut self, log: &EventLog) {
        if let Some(s) = self.stop.take() {
            s.store(true, Ordering::Relaxed);
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        self.state.set(Phase::Off);
        log.action("dpi", "DPI bypass turned off");
    }
}

/// Worker body: detect a working method, then hold it until stopped.
fn run_auto(stop: &AtomicBool, state: &DpiState, log: &EventLog) {
    if let Err(e) = detect_and_hold(stop, state, log) {
        log.warn("dpi", format!("DPI bypass failed: {e}"));
        state.set(Phase::Failed { msg: e.to_string() });
    }
}

/// Try each method until one unblocks the canaries; then keep it running.
fn detect_and_hold(stop: &AtomicBool, state: &DpiState, log: &EventLog) -> Result<()> {
    if !cfg!(windows) {
        return Err(anyhow!("DPI bypass is Windows-only (GoodbyeDPI/WinDivert)"));
    }

    let order = detection_order();
    let total = order.len();
    for (i, (name, args)) in order.iter().enumerate() {
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        state.set(Phase::Detecting { current: name.clone(), index: i + 1, total });
        log.info("dpi", format!("method {}/{} deneniyor: {name} ({args})", i + 1, total));

        let mut child = match spawn_engine(args) {
            Ok(c) => c,
            Err(e) => {
                log.warn("dpi", format!("method {name} başlatılamadı: {e}"));
                continue;
            }
        };

        if sleep_or_stop(stop, INIT_WAIT) {
            kill_engine(&mut child);
            return Ok(());
        }

        if probe_ok() {
            save_method_name(name);
            state.set(Phase::Active { method: name.clone() });
            log.action(
                "dpi",
                format!("method {name} çalıştı → siteler açıldı (kaydedildi, bundan sonra hep bu kullanılacak)"),
            );
            hold(stop, state, log, name, &mut child);
            kill_engine(&mut child);
            return Ok(());
        }

        log.info("dpi", format!("method {name} açamadı — sıradaki deneniyor"));
        kill_engine(&mut child);
    }
    Err(anyhow!("hiçbir DPI methodu siteleri açamadı ({total} method denendi)"))
}

/// Detection order: the previously-saved winning method first (fast path), then
/// every preset not already listed.
fn detection_order() -> Vec<(String, String)> {
    let all = presets();
    let mut order: Vec<(String, String)> = Vec::new();
    if let Some(saved) = saved_method_name() {
        if let Some(p) = all.iter().find(|(n, _)| *n == saved) {
            order.push(p.clone());
        }
    }
    for p in &all {
        if !order.iter().any(|(n, _)| n == &p.0) {
            order.push(p.clone());
        }
    }
    order
}

/// Keep the active engine up until stopped; if it dies on its own, report it.
fn hold(stop: &AtomicBool, state: &DpiState, log: &EventLog, method: &str, child: &mut Child) {
    loop {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        if matches!(child.try_wait(), Ok(Some(_))) {
            log.warn("dpi", format!("motor ({method}) beklenmedik şekilde durdu"));
            state.set(Phase::Failed { msg: format!("{method} motoru durdu") });
            return;
        }
        if sleep_or_stop(stop, Duration::from_secs(1)) {
            return;
        }
    }
}

/// Sleep in short slices, returning `true` as soon as a stop is requested.
fn sleep_or_stop(stop: &AtomicBool, dur: Duration) -> bool {
    let step = Duration::from_millis(200);
    let mut left = dur;
    while left > Duration::ZERO {
        if stop.load(Ordering::Relaxed) {
            return true;
        }
        let nap = step.min(left);
        std::thread::sleep(nap);
        left = left.saturating_sub(nap);
    }
    stop.load(Ordering::Relaxed)
}

/// Kill a detection engine child quietly (no log line — detection is noisy
/// enough; the public [`stop`] logs for deliberate user stops).
fn kill_engine(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// Do the blocked sites load right now? True only if every canary responds over
/// HTTPS — an ISP DPI reset shows up as a transport error, not an HTTP status.
pub fn probe_ok() -> bool {
    CANARIES.iter().all(|h| reachable(h))
}

fn reachable(host: &str) -> bool {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(PROBE_TIMEOUT)
        .timeout_read(PROBE_TIMEOUT)
        .timeout_write(PROBE_TIMEOUT)
        .build();
    match agent.get(&format!("https://{host}/")).call() {
        Ok(_) => true,
        // A real HTTP response (even 403/404) means the connection got through.
        Err(ureq::Error::Status(_, _)) => true,
        // Transport error: reset / timeout / refused → still blocked.
        Err(ureq::Error::Transport(_)) => false,
    }
}

// --------------------------------------------------------- saved method

/// File the winning method name is remembered in (under the shield state dir).
fn method_file() -> Option<PathBuf> {
    #[cfg(windows)]
    if crate::platform::is_elevated() {
        return Some(crate::winaudit::protected_state_dir().ok()?.join("dpi_method.txt"));
    }
    Some(crate::service::state_dir().join("dpi_method.txt"))
}

/// The method name detection settled on last time, if any.
pub fn saved_method_name() -> Option<String> {
    std::fs::read_to_string(method_file()?)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn save_method_name(name: &str) {
    let Some(f) = method_file() else { return };
    if let Some(d) = f.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    let _ = std::fs::write(f, name);
}

/// Forget the saved method so the next start re-detects from scratch.
pub fn clear_saved_method() {
    if let Some(f) = method_file() {
        let _ = std::fs::remove_file(f);
    }
}

/// The blacklisted (i.e. unblocked) domains currently configured.
pub fn blacklist_domains() -> Vec<String> {
    let Some(dir) = vendor_dir() else { return vec![] };
    std::fs::read_to_string(dir.join("blacklist.txt"))
        .map(|s| s.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_components_match_the_release_and_reject_changes() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("vendor/goodbyedpi/x86_64");
        for (name, hash) in COMPONENTS {
            assert!(verified_component(&dir.join(name), hash).is_ok());
            assert!(verified_component(&dir.join("../blacklist.txt"), hash).is_err());
        }
    }

    #[test]
    fn vendor_files_are_found_in_dev() {
        // Running `cargo test` from the project root, the vendored engine
        // should be discoverable and the blacklist should list our sites.
        if let Some(dir) = vendor_dir() {
            let domains = blacklist_domains();
            assert!(domains.iter().any(|d| d.contains("discord")));
            assert!(domains.iter().any(|d| d.contains("roblox")));
            assert!(domains.iter().any(|d| d.contains("wattpad")));
            assert!(dir.join("licenses").exists(), "engine licenses must be vendored");
        }
    }

    #[test]
    fn presets_never_empty() {
        assert!(!presets().is_empty());
    }

    #[test]
    fn built_in_presets_cover_the_seven_turkey_methods() {
        // The fallback set must carry all seven known methods, in case the
        // shipped presets.txt is ever missing.
        let d = default_presets();
        assert_eq!(d.len(), 7, "expected 7 Turkey methods");
        // Names are unique (detection de-dups on them).
        let mut names: Vec<_> = d.iter().map(|(n, _)| n.clone()).collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), 7, "method names must be unique");
        // Each carries real goodbyedpi args.
        assert!(d.iter().all(|(_, a)| !a.trim().is_empty()));
    }

    #[test]
    fn preset_args_keep_ipv6_colons() {
        // presets.txt is "name:args" split on the FIRST colon only, so an IPv6
        // DNS address in the args must survive intact.
        let p = presets();
        if let Some((_, args)) = p.iter().find(|(n, _)| n.contains("DNS")) {
            assert!(args.contains("2a02:6b8::feed:0ff"), "IPv6 DNS arg was mangled: {args}");
            assert!(args.contains("--dns-addr"));
        }
    }

    #[test]
    fn detection_order_has_no_duplicates() {
        let order = detection_order();
        let mut names: Vec<_> = order.iter().map(|(n, _)| n.clone()).collect();
        let before = names.len();
        names.sort();
        names.dedup();
        assert_eq!(before, names.len(), "detection order must not repeat a method");
        assert_eq!(before, presets().len());
    }

    #[test]
    fn phase_tags_are_stable() {
        assert_eq!(Phase::Off.tag(), "off");
        assert_eq!(Phase::Detecting { current: "x".into(), index: 1, total: 7 }.tag(), "detecting");
        assert_eq!(Phase::Active { method: "Mod5".into() }.tag(), "active");
        assert_eq!(Phase::Failed { msg: "e".into() }.tag(), "failed");
    }

    #[test]
    fn status_supported_matches_platform() {
        assert_eq!(status().supported, cfg!(windows));
    }
}
