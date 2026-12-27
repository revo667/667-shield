//! Local web UI — a small HTTP server that serves the modern dashboard and a
//! JSON API wired to the shield's modules.
//!
//! Chosen over a bundled GUI toolkit on purpose: the interface renders in the
//! browser the user already has open, so the shield process itself stays a few
//! MB resident — far below a commercial antivirus. All protection logic lives
//! in the library modules; this file is only presentation + control.

use crate::browsers::Installed;
use crate::incident::{Incident, Incidents};
use crate::log::EventLog;
use crate::{
    browser_shield, browsers, clipboard, deception, dpi, hosts, incident, inspector, platform,
    shell_integration, watchdog, ThreatDb,
};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tiny_http::{Header, Method, Response, Server};

#[cfg(windows)]
mod approval;
#[cfg(windows)]
pub use approval::approve;

const INDEX_HTML: &str = include_str!("webui_index.html");
/// Replaced in [`INDEX_HTML`] with the per-run session token.
const TOKEN_PLACEHOLDER: &str = "__SHIELD_TOKEN__";
/// Header the dashboard sends the token in on every API call.
const TOKEN_HEADER: &str = "X-Shield-Token";

/// A background guard thread plus its stop flag.
#[derive(Default)]
struct Guard {
    stop: Option<Arc<AtomicBool>>,
    handle: Option<JoinHandle<()>>,
}
impl Guard {
    fn running(&self) -> bool {
        self.handle.as_ref().is_some_and(|h| !h.is_finished())
    }
    fn start<F: FnOnce(Arc<AtomicBool>) + Send + 'static>(&mut self, body: F) {
        if self.running() {
            return;
        }
        let stop = Arc::new(AtomicBool::new(false));
        let s = stop.clone();
        self.handle = Some(std::thread::spawn(move || body(s)));
        self.stop = Some(stop);
    }
    fn stop(&mut self) {
        if let Some(s) = self.stop.take() {
            s.store(true, Ordering::Relaxed);
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// How long status that another program can change (DPI engine started
/// elsewhere, hosts edited by hand) may be served from cache.
const SLOW_STATUS_TTL: Duration = Duration::from_secs(10);

/// Status that is expensive to query — a process-table scan, `reg.exe` runs,
/// a file read. The dashboard polls every 1.5 s, so this is read at startup,
/// right after the user changes one of these, and otherwise at most every
/// [`SLOW_STATUS_TTL`].
struct SlowStatus {
    at: Instant,
    dpi: dpi::DpiStatus,
    deception: deception::DeceptionStatus,
    shell: shell_integration::ShellStatus,
    hosts_count: usize,
    /// macOS root guard daemon: `None` if not installed, else its mode
    /// ("live", "polling" or "starting").
    root_guard: Option<&'static str>,
}

impl SlowStatus {
    fn read() -> Self {
        Self {
            at: Instant::now(),
            dpi: dpi::status(),
            deception: deception::status(),
            shell: shell_integration::status(),
            hosts_count: std::fs::read_to_string(hosts::hosts_path())
                .map(|c| hosts::managed_domain_count(&c))
                .unwrap_or(0),
            root_guard: crate::service::live_guard_installed().then(|| {
                match crate::service::live_guard_status() {
                    Some(l) if l.contains("live monitoring active") => "live",
                    Some(_) => "polling",
                    None => "starting",
                }
            }),
        }
    }
}

fn elevated_panel() -> bool {
    #[cfg(windows)]
    return platform::is_elevated();
    #[cfg(not(windows))]
    false
}

struct App {
    files: Option<crate::files::Center>,
    log: EventLog,
    db: ThreatDb,
    browsers: Vec<Installed>,
    selected: usize,
    shield: Guard,
    shield_armed: bool,
    watchdog: Guard,
    watchdog_autokill: bool,
    clipper: Guard,
    clipper_restore: bool,
    dpi: dpi::DpiManager,
    quarantined: bool,
    slow: SlowStatus,
}

impl App {
    fn new(echo_log: bool, notify_desktop: bool) -> Self {
        let log = EventLog::new(echo_log).with_desktop_alerts(notify_desktop);
        let db = ThreatDb::embedded().unwrap_or_else(|_| ThreatDb {
            version: "none".into(),
            note: String::new(),
            c2_domains: vec![],
            exfil_hosts: vec![],
            c2_ports: vec![],
            stealer_process_names: vec![],
            stealer_name_fragments: vec![],
        });
        let browsers = browsers::detect_installed();
        log.info("ui", format!("{} browser(s) with protectable secrets", browsers.len()));
        Self {
            files: (!elevated_panel()).then(|| crate::files::Center::new(log.clone())),
            log,
            db,
            browsers,
            selected: 0,
            shield: Guard::default(),
            shield_armed: true,
            watchdog: Guard::default(),
            watchdog_autokill: false,
            clipper: Guard::default(),
            clipper_restore: true,
            dpi: dpi::DpiManager::default(),
            quarantined: false,
            slow: SlowStatus::read(),
        }
    }

    /// The protection a double-clicked exe turns on by itself: only guards that
    /// need no administrator rights and leave normal use untouched. System-wide
    /// changes (hosts, deception, DPI, panic) stay one click away in the UI.
    fn start_default_guards(&mut self) {
        self.set_watchdog(true);
        self.set_clipper(true);
        let mut on = vec!["process watchdog", "clipboard guard"];
        match self.browsers.get(self.selected) {
            // The root guard daemon already watches every browser, live; a
            // second, polling shield here would only duplicate its alerts.
            Some(_) if crate::service::live_guard_installed() => {
                self.log.info("ui", "Browser Shield runs in the root live guard (see 667shield status)");
                on.push("Browser Shield (root live guard)");
            }
            Some(_) => {
                self.set_shield(true);
                on.push("Browser Shield");
            }
            None => self.log.info("ui", "no browser with saved secrets found — Browser Shield idle"),
        }
        self.log.action("ui", format!("background protection on: {}", on.join(", ")));
    }

    /// Re-read [`SlowStatus`] now, after an action that changed it.
    fn refresh_slow_status(&mut self) {
        self.slow = SlowStatus::read();
    }

    fn set_shield(&mut self, on: bool) {
        if self.slow.root_guard.is_some() {
            // The root guard already watches every browser (live, armed) and
            // this non-root dashboard cannot stop it; a second shield here
            // would only poll and duplicate its alerts.
            self.shield.stop();
            self.log.info(
                "ui",
                "Browser Shield is run by the root guard for every browser; remove it with: sudo 667shield uninstall",
            );
            return;
        }
        if on {
            // Windows guards every detected entry, so a stealer cannot simply
            // read the browser (or Discord) that is not selected.
            let targets = if cfg!(windows) {
                self.browsers.clone()
            } else {
                self.browsers.get(self.selected).cloned().into_iter().collect()
            };
            if targets.is_empty() {
                self.log.warn("ui", "select a browser before enabling Browser Shield");
                return;
            }
            let log = self.log.clone();
            let armed = self.shield_armed;
            self.shield
                .start(move |stop| browser_shield::run_all(targets, armed, &log, Duration::from_secs(2), stop));
        } else {
            self.shield.stop();
        }
    }

    fn set_watchdog(&mut self, on: bool) {
        if on {
            let log = self.log.clone();
            let db = self.db.clone();
            let auto = self.watchdog_autokill;
            self.watchdog
                .start(move |stop| watchdog::run(&db, &log, Duration::from_secs(1), auto, stop));
        } else {
            self.watchdog.stop();
        }
    }

    fn set_clipper(&mut self, on: bool) {
        if on {
            let log = self.log.clone();
            let restore = self.clipper_restore;
            self.clipper.start(move |stop| clipboard::run(&log, restore, stop));
        } else {
            self.clipper.stop();
        }
    }

    fn dpi_start(&mut self) {
        self.dpi.start(&self.log);
    }

    fn dpi_stop(&mut self) {
        self.dpi.stop(&self.log);
    }

    fn panic_engage(&mut self) {
        self.log.alert("ui", "PANIC — engaging quarantine");
        let _ = platform::network_release(&self.log);
        let _ = platform::flush_dns(&self.log);
        platform::kill_browsers_and_messengers(&self.log);
        platform::lock_session_files(&self.log);
        let _ = platform::firewall_block_c2_ports(&self.db, &self.log);
        self.quarantined = true;
    }

    fn panic_release(&mut self) {
        self.log.action("ui", "releasing quarantine");
        let _ = platform::network_restore(&self.log);
        platform::unlock_session_files(&self.log);
        let _ = platform::firewall_reset(&self.db, &self.log);
        self.quarantined = false;
    }

    fn state_json(&mut self) -> Value {
        let rss = crate::process_rss_bytes().map(|b| b as f64 / 1048576.0).unwrap_or(0.0);
        let dpi_phase = self.dpi.phase();
        if self.slow.at.elapsed() >= SLOW_STATUS_TTL {
            self.refresh_slow_status();
        }
        let SlowStatus { dpi: dpi_status, deception: decep, shell, hosts_count, .. } = &self.slow;
        let hosts_count = *hosts_count;
        let sel = self.selected;
        let browsers: Vec<Value> = self
            .browsers
            .iter()
            .map(|b| {
                json!({
                    "name": b.name,
                    "family": format!("{:?}", b.family),
                    "files": b.secret_files.len(),
                    "secret_files": b.secret_files.iter().map(|f| f.display().to_string()).collect::<Vec<_>>(),
                })
            })
            .collect();
        let log: Vec<Value> = self
            .log
            .tail(300)
            .iter()
            .map(|e| {
                json!({
                    "time": e.at.format("%H:%M:%S").to_string(),
                    "sev": e.severity.tag(),
                    "source": e.source,
                    "msg": e.message,
                })
            })
            .collect();
        json!({
            "version": crate::VERSION,
            "files": self.files.as_ref().map(crate::files::Center::state),
            "monitor": crate::monitor::snapshot(),
            "admin": elevated_panel(),
            "platform": crate::platform_label(),
            "rss_mb": rss,
            "signatures": { "c2": self.db.c2_domains.len(), "exfil": self.db.exfil_hosts.len(), "ports": self.db.c2_ports.len() },
            "guards": {
                "shield": {
                    "on": self.shield.running() || self.slow.root_guard.is_some(),
                    "armed": self.shield_armed || self.slow.root_guard.is_some(),
                    "root_guard": self.slow.root_guard,
                },
                "watchdog": { "on": self.watchdog.running(), "autokill": self.watchdog_autokill },
                "clipper": { "on": self.clipper.running(), "restore": self.clipper_restore },
                "deception": { "on": decep.active, "supported": decep.supported },
                "hosts": { "on": hosts_count > 0, "count": hosts_count },
            },
            "live": live_json(&browser_shield::live_state(), self.slow.root_guard),
            "incidents": incident::shared().list().iter().map(incident_json).collect::<Vec<_>>(),
            "shell": { "supported": shell.supported, "installed": shell.installed },
            "browsers": browsers,
            "selected": sel,
            "dpi": {
                "supported": dpi_status.supported,
                "files_present": dpi_status.files_present,
                "on": self.dpi.is_on(),
                "running": matches!(dpi_phase, dpi::Phase::Active { .. }),
                "state": dpi_phase.tag(),
                "detail": match &dpi_phase {
                    dpi::Phase::Detecting { current, index, total } =>
                        if current.is_empty() { format!("en uygun method aranıyor… ({index}/{total})") }
                        else { format!("deneniyor: {current} ({index}/{total})") },
                    dpi::Phase::Active { method } => format!("aktif method: {method}"),
                    dpi::Phase::Failed { msg } => msg.clone(),
                    dpi::Phase::Off => String::new(),
                },
                "method": match &dpi_phase {
                    dpi::Phase::Active { method } => Some(method.clone()),
                    _ => dpi::saved_method_name(),
                },
                "saved": dpi::saved_method_name(),
                "methods": dpi::presets().into_iter().map(|(n, _)| n).collect::<Vec<_>>(),
                "engine": dpi::ENGINE,
                "unblocks": dpi::UNBLOCKS,
            },
            "quarantined": self.quarantined,
            "log": log,
        })
    }
}

/// Is the protection live, and if not, why. `root_guard` is the mode of the
/// macOS guard daemon, which does the watching when it is installed.
fn live_json(state: &browser_shield::LiveState, root_guard: Option<&str>) -> Value {
    use browser_shield::LiveState::*;
    let (state, reason) = match (state, root_guard) {
        (_, Some("live")) | (Live, None) => ("live", None),
        (Polling(why), _) => ("polling", Some(why.as_str())),
        (_, Some(_)) => ("polling", None),
        (Off, None) => ("off", None),
    };
    json!({ "state": state, "reason": reason })
}

/// An incident for the dashboard. The names in it were chosen by the program
/// that was caught. Holds everything [`crate::trusted::Open`] needs.
fn incident_json(i: &Incident) -> Value {
    json!({
        "id": i.id,
        "time": i.time,
        "pid": i.pid,
        "started": i.reader_started(),
        "exe": i.exe,
        "files": i.files,
        "outcome": i.outcome,
        "frozen": i.frozen(),
        "open": i.open,
        "ending": i.ending,
        "text": i.user_text(),
    })
}

/// Elevated dashboard writes pass the one-time approval gate in serve().
fn incident_action(body: &Value, incidents: &Incidents, log: &EventLog) -> Value {
    let id = body.get("id").and_then(Value::as_u64);
    let result = match (id, body.get("action").and_then(Value::as_str)) {
        (Some(id), Some("terminate")) => incidents.terminate(id, log).map_err(|e| e.to_string()),
        #[cfg(windows)]
        (Some(id), Some("trust")) => {
            let item = crate::trusted::Open::all(incidents).into_iter().find(|i|
                i.id == id && body["exe"] == i.exe && body["pid"] == i.pid);
            let Some(item) = item else {
                return json!({"ok":false,"error":"Açık olay doğrulanamadı."});
            };
            return match crate::trusted::trust_open(item, log) {
                Ok(()) => {
                    let _ = incidents.trust(id);
                    json!({"ok":true})
                }
                Err(e) => json!({"ok":false,"error":e.to_string()}),
            };
        }
        _ => Err("Geçersiz istek.".to_string()),
    };
    match result {
        Ok(killed) => json!({ "ok": true, "killed": killed }),
        Err(error) => json!({ "ok": false, "error": error }),
    }
}

fn body_json(req: &mut tiny_http::Request) -> Value {
    let mut s = String::new();
    let _ = req.as_reader().read_to_string(&mut s);
    serde_json::from_str(&s).unwrap_or(Value::Null)
}

fn json_response(v: &Value) -> Response<std::io::Cursor<Vec<u8>>> {
    let data = v.to_string().into_bytes();
    let h = Header::from_bytes(&b"Content-Type"[..], &b"application/json; charset=utf-8"[..]).unwrap();
    Response::from_data(data).with_header(h)
}

/// Random per-run secret, embedded only in the dashboard page we serve.
fn new_token() -> anyhow::Result<String> {
    let mut b = [0u8; 32];
    getrandom::getrandom(&mut b).map_err(|e| anyhow::anyhow!("no OS randomness for the UI token: {e}"))?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

fn header_value<'a>(req: &'a tiny_http::Request, name: &'static str) -> Option<&'a str> {
    req.headers().iter().find(|h| h.field.equiv(name)).map(|h| h.value.as_str())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Gate every request so that only the dashboard we served can drive the API.
/// Any web page the user visits can reach 127.0.0.1, so without this a hostile
/// site could engage panic, freeze arbitrary PIDs or switch the guards off.
///
/// * `Host` must be our loopback address — defeats DNS rebinding, where an
///   attacker's domain resolves to 127.0.0.1 but still sends its own name.
/// * `Origin`, when present, must be ours — rejects cross-site requests.
/// * `/api/*` must carry the per-run token from the page; a foreign origin can
///   neither read that page nor attach a custom header without a CORS preflight
///   we never approve.
fn request_allowed(host: Option<&str>, origin: Option<&str>, token: Option<&str>, path: &str, port: u16, expected: &str) -> bool {
    let local = [format!("127.0.0.1:{port}"), format!("localhost:{port}")];
    if !host.is_some_and(|h| local.iter().any(|l| l == h)) {
        return false;
    }
    if let Some(o) = origin {
        if !local.iter().any(|l| o == format!("http://{l}")) {
            return false;
        }
    }
    if !path.starts_with("/api/") {
        return true;
    }
    token.is_some_and(|t| constant_time_eq(t.as_bytes(), expected.as_bytes()))
}

/// Ports the UI may listen on (the first free one is used).
fn ui_ports() -> std::ops::Range<u16> {
    6670..6680
}

/// Does this HTTP body look like our dashboard page?
fn is_dashboard_page(body: &str) -> bool {
    body.contains("<title>667 Shield</title>") && body.contains("const TOKEN=\"")
}

/// URL of a 667 Shield dashboard already running on this machine, if any, so a
/// second launch just shows it instead of starting a second, competing shield.
pub fn running_instance() -> Option<String> {
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_millis(500)).build();
    ui_ports().find_map(|p| {
        let url = format!("http://127.0.0.1:{p}");
        let body = agent.get(&url).call().ok()?.into_string().ok()?;
        is_dashboard_page(&body).then_some(url)
    })
}

/// Unverified status reported by the running dashboard.
#[cfg(windows)]
pub fn running_state() -> Option<Value> {
    let (agent, url, token) = running_api()?;
    let state = agent.get(&format!("{url}/api/state")).set(TOKEN_HEADER, &token).call().ok()?;
    state.into_json().ok()
}

/// The open incidents of the 667 Shield running on this machine, asked over
/// its dashboard. Any program could answer in its place, so this is not proof.
#[cfg(windows)]
pub fn running_incidents() -> Option<Vec<crate::trusted::Open>> {
    let state = running_state()?;
    let open = state.get("incidents")?.as_array()?.iter().filter(|i| i["open"] == true);
    Some(open.filter_map(|i| serde_json::from_value(i.clone()).ok()).collect())
}

/// Tell the running dashboard that a process was resumed from the command line,
/// so that it does not go on counting it as frozen.
#[cfg(windows)]
pub fn tell_resumed(pid: u32) {
    if let Some((agent, url, token)) = running_api() {
        let body = json!({ "pid": pid, "action": "resumed" });
        let _ = agent.post(&format!("{url}/api/freeze")).set(TOKEN_HEADER, &token).send_json(body);
    }
}

/// Where to call the API of a running dashboard, and the token its page holds.
#[cfg(windows)]
fn running_api() -> Option<(ureq::Agent, String, String)> {
    let url = running_instance()?;
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(5)).build();
    let page = agent.get(&url).call().ok()?.into_string().ok()?;
    Some((agent, url, page_token(&page)?))
}

/// The session token in a dashboard page.
#[cfg(any(windows, test))]
fn page_token(page: &str) -> Option<String> {
    let (token, _) = page.split_once("const TOKEN=\"")?.1.split_once('"')?;
    (token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit())).then(|| token.to_string())
}

/// How [`serve`] starts.
pub struct ServeOptions {
    /// Open the dashboard in the default browser once the server is up.
    pub open_browser: bool,
    /// Turn on the default background guards right away (double-click mode).
    pub start_guards: bool,
    /// Print events to the console as they happen.
    pub echo_log: bool,
    /// Raise a desktop notification when the shield catches or acts on a
    /// threat. The resident background guard turns this on; the foreground
    /// dashboard leaves it off (the live log is already in view).
    pub notify_desktop: bool,
}

/// Start the UI server and open it in the browser. Blocks until the process
/// exits. If a shield is already running, just shows its dashboard.
pub fn serve(opts: ServeOptions) -> anyhow::Result<()> {
    if let Some(url) = running_instance() {
        println!("667 Shield is already running → {url}");
        if opts.open_browser {
            open_browser(&url);
        }
        return Ok(());
    }

    let mut app = App::new(opts.echo_log, opts.notify_desktop);
    let token = new_token()?;
    let index_html = INDEX_HTML.replace(TOKEN_PLACEHOLDER, &token);

    // Bind the first free port in a small range, in case one is taken.
    let server = ui_ports()
        .find_map(|p| Server::http(("127.0.0.1", p)).ok())
        .ok_or_else(|| anyhow::anyhow!("no free port in 6670..6680 for the UI"))?;
    let addr = server.server_addr();
    let port = addr.to_ip().map(|a| a.port()).unwrap_or(6670);
    let url = format!("http://127.0.0.1:{port}");

    if opts.start_guards {
        app.start_default_guards();
        println!("667 Shield is protecting this computer in the background.");
        println!("Dashboard → {url}");
        println!("Keep this window open; closing it stops the protection.");
    } else {
        println!("667 Shield UI → {url}");
        println!("(Press Ctrl+C to stop)");
    }
    if opts.open_browser {
        open_browser(&url);
    }

    #[cfg(windows)]
    let mut pending = None;
    for mut req in server.incoming_requests() {
        let method = req.method().clone();
        let raw = req.url().to_string();
        let path = raw.split('?').next().unwrap_or("/").to_string();

        let allowed = request_allowed(
            header_value(&req, "Host"),
            header_value(&req, "Origin"),
            header_value(&req, TOKEN_HEADER),
            &path,
            port,
            &token,
        );
        if !allowed {
            let h = Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap();
            let _ = req.respond(Response::from_string("{\"error\":\"forbidden\"}").with_header(h).with_status_code(403));
            continue;
        }

        let b = if method == Method::Post { body_json(&mut req) } else { Value::Null };
        #[cfg(windows)]
        if method == Method::Post && path != "/api/select" && platform::is_elevated() {
            let id = header_value(&req, "x-shield-approval");
            match approval::check(&mut pending, &path, &b, id) {
                Ok(None) => {}
                result => {
                    let msg = match result {
                        Ok(Some(v)) => v,
                        Err(e) => json!({"ok":false, "error":e.to_string()}),
                        _ => unreachable!(),
                    };
                    let _ = req.respond(json_response(&msg));
                    continue;
                }
            }
        }
        let resp = match (&method, path.as_str()) {
            (Method::Get, "/") | (Method::Get, "/index.html") => {
                let h = Header::from_bytes(&b"Content-Type"[..], &b"text/html; charset=utf-8"[..]).unwrap();
                // The page carries the session token; keep it out of caches.
                let nc = Header::from_bytes(&b"Cache-Control"[..], &b"no-store"[..]).unwrap();
                let _ = req.respond(Response::from_string(index_html.as_str()).with_header(h).with_header(nc));
                continue;
            }
            (Method::Get, "/api/state") => json_response(&app.state_json()),
            (Method::Post, "/api/files") => json_response(&match &app.files {
                Some(files) => files.action(&b),
                None => json!({"ok":false,"error":"Dosya işlemleri için masaüstü panelini aç."}),
            }),
            (Method::Post, "/api/safe-open") => {
                let file = std::path::Path::new(b["path"].as_str().unwrap_or_default());
                let result = if elevated_panel() {
                    crate::safe_open::launch(file)
                } else {
                    Err(anyhow::anyhow!("Güvenli Aç için Windows ve yönetici yetkili bekçi gerekli."))
                };
                json_response(&match result {
                    Ok(()) => json!({"ok":true}),
                    Err(e) => json!({"ok":false,"error":format!("{e:#}")}),
                })
            }
            (Method::Post, "/api/select") => {
                if let Some(i) = b.get("index").and_then(|v| v.as_u64()) {
                    if (i as usize) < app.browsers.len() {
                        app.selected = i as usize;
                    }
                }
                json_response(&json!({"ok": true}))
            }
            (Method::Post, "/api/guard") => {
                let name = b.get("name").and_then(|v| v.as_str()).unwrap_or("");
                match name {
                    "shield" => {
                        // The worker captures its mode at startup. Never report
                        // a different setting while that worker is running.
                        if !app.shield.running() {
                            if let Some(a) = b.get("armed").or_else(|| b.get("set_armed")).and_then(Value::as_bool) {
                                app.shield_armed = a;
                            }
                        }
                        if let Some(on) = b.get("on").and_then(|v| v.as_bool()) {
                            app.set_shield(on);
                        }
                    }
                    "watchdog" => {
                        if let Some(a) = b.get("autokill").and_then(|v| v.as_bool()) {
                            app.watchdog_autokill = a;
                        }
                        if let Some(on) = b.get("on").and_then(|v| v.as_bool()) {
                            app.set_watchdog(on);
                        }
                    }
                    "clipper" => {
                        if let Some(a) = b.get("restore").and_then(|v| v.as_bool()) {
                            app.clipper_restore = a;
                        }
                        if let Some(on) = b.get("on").and_then(|v| v.as_bool()) {
                            app.set_clipper(on);
                        }
                    }
                    "deception" => {
                        if let Some(on) = b.get("on").and_then(|v| v.as_bool()) {
                            let r = if on { deception::apply(&app.log) } else { deception::revert(&app.log) };
                            if let Err(e) = r {
                                app.log.warn("deception", e.to_string());
                            }
                            app.refresh_slow_status();
                        }
                    }
                    "hosts" => {
                        if let Some(on) = b.get("on").and_then(|v| v.as_bool()) {
                            let path = hosts::hosts_path();
                            let r = if on {
                                hosts::enable(&app.db, &path).map(|_| ())
                            } else {
                                hosts::disable(&path)
                            };
                            match r {
                                Ok(()) => app.log.action("hosts", if on { "C2 null-routing enabled" } else { "C2 null-routing disabled" }),
                                Err(e) => app.log.warn("hosts", format!("{e} (need admin/root?)")),
                            }
                            app.refresh_slow_status();
                        }
                    }
                    _ => {}
                }
                json_response(&json!({"ok": true}))
            }
            (Method::Post, "/api/dpi") => {
                match b.get("action").and_then(|v| v.as_str()) {
                    Some("start") => app.dpi_start(),
                    Some("stop") => app.dpi_stop(),
                    _ => {}
                }
                app.refresh_slow_status();
                json_response(&json!({"ok": true}))
            }
            (Method::Post, "/api/freeze") => {
                let action = b.get("action").and_then(|v| v.as_str()).unwrap_or("freeze");
                if let Some(pid) = b.get("pid").and_then(|v| v.as_u64()) {
                    let pid = pid as u32;
                    let r = match action {
                        "resume" => platform::resume_process(pid, &app.log)
                            .map(|()| incident::shared().mark_resumed(pid)),
                        // Done already by `shield667 resume`.
                        "resumed" => {
                            incident::shared().mark_resumed(pid);
                            Ok(())
                        }
                        // Freezing twice would take two resumes on Windows.
                        _ if incident::shared().is_frozen(pid) => Ok(()),
                        _ => platform::suspend_process(pid, &app.log),
                    };
                    if let Err(e) = r {
                        app.log.warn("edr", e.to_string());
                    }
                }
                json_response(&json!({"ok": true}))
            }
            (Method::Post, "/api/incident") => {
                json_response(&incident_action(&b, incident::shared(), &app.log))
            }
            (Method::Post, "/api/shell") => {
                let r = match b.get("action").and_then(|v| v.as_str()) {
                    Some("install") => shell_integration::install(&app.log),
                    Some("uninstall") => shell_integration::uninstall(&app.log),
                    _ => Ok(()),
                };
                if let Err(e) = r {
                    app.log.warn("shell", e.to_string());
                }
                app.refresh_slow_status();
                json_response(&json!({"ok": true}))
            }
            (Method::Post, "/api/dns-reset") => {
                let path = hosts::hosts_path();
                match hosts::factory_reset(&path) {
                    Ok(Some(prev)) => app.log.action(
                        "hosts",
                        format!("DNS factory reset — hosts restored (replaced file kept at {})", prev.display()),
                    ),
                    Ok(None) => app.log.action("hosts", "DNS factory reset — managed block removed"),
                    Err(e) => app.log.warn("hosts", format!("{e} (need admin/root?)")),
                }
                app.refresh_slow_status();
                json_response(&json!({"ok": true}))
            }
            (Method::Post, "/api/panic") => {
                match b.get("action").and_then(|v| v.as_str()) {
                    Some("engage") => app.panic_engage(),
                    Some("release") => app.panic_release(),
                    _ => {}
                }
                json_response(&json!({"ok": true}))
            }
            (Method::Post, "/api/inspect") => {
                let path = b.get("path").and_then(|v| v.as_str()).unwrap_or("");
                let v = match inspector::inspect(std::path::Path::new(path)) {
                    Ok(r) => {
                        let mut t = format!(
                            "sha256:  {}\nboyut:   {} bayt\nentropi: {:.3} / 8.000{}\nsonuç:   {}",
                            r.sha256,
                            r.size,
                            r.entropy,
                            if r.is_high_entropy() { "  [PAKETLİ/ŞİFRELİ]" } else { "" },
                            r.verdict()
                        );
                        for w in &r.webhooks {
                            t.push_str(&format!("\nwebhook: {w}"));
                        }
                        json!({"ok": true, "text": t})
                    }
                    Err(e) => json!({"ok": false, "error": e.to_string()}),
                };
                json_response(&v)
            }
            _ => {
                let h = Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap();
                let _ = req.respond(Response::from_string("{\"error\":\"not found\"}").with_header(h).with_status_code(404));
                continue;
            }
        };
        let _ = req.respond(resp);
    }
    Ok(())
}

fn open_browser(url: &str) {
    use std::process::Command;
    #[cfg(target_os = "macos")]
    let _ = Command::new("open").arg(url).spawn();
    #[cfg(windows)]
    let _ = Command::new(platform::system_tool("cmd")).args(["/C", "start", "", url]).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = Command::new("xdg-open").arg(url).spawn();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exited_worker_is_not_reported_as_running() {
        let mut guard = Guard::default();
        guard.start(|_| {});
        let limit = std::time::Instant::now() + Duration::from_secs(3);
        while guard.running() && std::time::Instant::now() < limit {
            std::thread::yield_now();
        }
        assert!(!guard.running());
        guard.stop();
    }

    const T: &str = "secret-token";
    const HOST: Option<&str> = Some("127.0.0.1:6670");
    const ORIGIN: Option<&str> = Some("http://127.0.0.1:6670");

    #[test]
    fn dashboard_requests_pass() {
        assert!(request_allowed(HOST, None, None, "/", 6670, T));
        assert!(request_allowed(HOST, ORIGIN, Some(T), "/api/panic", 6670, T));
        assert!(request_allowed(Some("localhost:6670"), Some("http://localhost:6670"), Some(T), "/api/state", 6670, T));
    }

    #[test]
    fn cross_site_request_is_rejected() {
        // A hostile page posting to the API, with or without guessing a token.
        assert!(!request_allowed(HOST, Some("https://evil.example"), Some(T), "/api/panic", 6670, T));
        assert!(!request_allowed(HOST, Some("null"), Some(T), "/api/freeze", 6670, T));
        assert!(!request_allowed(HOST, None, None, "/api/panic", 6670, T));
        assert!(!request_allowed(HOST, ORIGIN, Some("wrong"), "/api/panic", 6670, T));
    }

    #[test]
    fn dns_rebinding_is_rejected() {
        assert!(!request_allowed(Some("evil.example:6670"), None, Some(T), "/api/state", 6670, T));
        assert!(!request_allowed(Some("evil.example:6670"), None, None, "/", 6670, T));
        assert!(!request_allowed(None, None, Some(T), "/api/state", 6670, T));
        assert!(!request_allowed(Some("127.0.0.1:6671"), None, Some(T), "/api/state", 6670, T));
    }

    #[test]
    fn recognises_only_our_dashboard() {
        assert!(is_dashboard_page(&INDEX_HTML.replace(TOKEN_PLACEHOLDER, "abc")));
        assert!(!is_dashboard_page("<html><title>Some other app</title></html>"));
        assert!(!is_dashboard_page("{\"error\":\"forbidden\"}"));
    }

    #[test]
    fn the_token_is_found_in_the_page() {
        let token = new_token().unwrap();
        assert_eq!(page_token(&INDEX_HTML.replace(TOKEN_PLACEHOLDER, &token)), Some(token));
        assert_eq!(page_token(INDEX_HTML), None);
        assert_eq!(page_token("const TOKEN=\"a\r\nX: y\""), None);
    }

    #[test]
    fn page_carries_token_placeholder_and_tokens_are_unique() {
        assert!(INDEX_HTML.contains(TOKEN_PLACEHOLDER));
        let (a, b) = (new_token().unwrap(), new_token().unwrap());
        assert_eq!(a.len(), 64);
        assert_ne!(a, b);
    }

    /// Record a reader that had already exited.
    fn gone_reader(all: &Incidents, log: &EventLog) -> u64 {
        let done = platform::Containment {
            outcome: platform::Contained::AlreadyGone { frozen: Vec::new() },
            processes: Vec::new(),
        };
        all.add(0x7fff_fff0, r"C:\Games\CoolGame.exe", "Cookies", done, log)
    }

    #[test]
    fn an_incident_is_shown_with_its_text_and_understood_by_the_trust_command() {
        let (all, log) = (Incidents::new(), EventLog::new(false));
        let id = gone_reader(&all, &log);
        let shown = incident_json(&all.list()[0]);
        assert_eq!(shown["id"], id);
        assert_eq!(shown["open"], true);
        assert_eq!(shown["files"], json!(["Cookies"]));
        assert!(shown["text"].as_str().unwrap().contains("Çerezlerin okunmuş olabilir"));
        let open: crate::trusted::Open = serde_json::from_value(shown).unwrap();
        assert_eq!(vec![open], crate::trusted::Open::all(&all));
    }

    #[test]
    fn the_panel_can_end_a_program_but_not_trust_it() {
        let (all, log) = (Incidents::new(), EventLog::new(false));
        let id = gone_reader(&all, &log);
        for bad in [
            json!({"id": id, "action": "trust"}),
            json!({"id": id}),
            json!({"action": "terminate"}),
            json!({"id": id + 1, "action": "terminate"}),
            Value::Null,
        ] {
            let answer = incident_action(&bad, &all, &log);
            assert_eq!(answer["ok"], false, "{bad}");
            assert!(answer["error"].is_string(), "{bad}");
            assert!(all.list()[0].open, "{bad}");
        }
        assert_eq!(incident_action(&json!({"id": id, "action": "terminate"}), &all, &log), json!({"ok": true, "killed": []}));
        assert!(!all.list()[0].open);
    }

    #[test]
    fn live_state_is_told_with_its_reason() {
        use browser_shield::LiveState::*;
        assert_eq!(live_json(&Live, None), json!({"state": "live", "reason": null}));
        assert_eq!(live_json(&Polling("x".into()), None), json!({"state": "polling", "reason": "x"}));
        assert_eq!(live_json(&Off, None), json!({"state": "off", "reason": null}));
        // On macOS another process guards.
        assert_eq!(live_json(&Off, Some("live"))["state"], "live");
        assert_eq!(live_json(&Off, Some("polling"))["state"], "polling");
        assert_eq!(live_json(&Off, Some("starting"))["state"], "polling");
    }
}
