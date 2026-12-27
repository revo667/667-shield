//! Passive snapshots for the panel. No hooks, input events, image data,
//! packet contents, or command lines leave the scanner. A finding is a lead,
//! never permission to stop a process.
use crate::{browser_shield::printable, ThreatDb};
use serde::Serialize;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

#[derive(Serialize)]
struct Section {
    id: &'static str,
    title: &'static str,
    status: &'static str,
    checked: usize,
    detail: String,
    findings: Vec<Value>,
    #[serde(skip)]
    omitted: usize,
}

impl Section {
    fn new(id: &'static str, title: &'static str, detail: &str) -> Self {
        Self {
            id,
            title,
            status: "pending",
            checked: 0,
            detail: detail.into(),
            findings: vec![],
            omitted: 0,
        }
    }

    fn note(&mut self, name: &str, pid: Option<u32>, reason: &str) {
        if self.findings.len() == 32 {
            self.omitted += 1;
        } else {
            self.findings
                .push(json!({"name": printable(name), "pid":pid, "reason":reason}));
        }
    }
}

fn sections() -> [Section; 4] {
    [
        Section::new("startup", "Başlangıç girdileri", if cfg!(windows) {
            "Run, RunOnce ve başlangıç klasöründeki dosya adları. Kısayol hedefleri ve zamanlanmış görevler incelenmez."
        } else if cfg!(target_os = "macos") {
            "LaunchAgents ve LaunchDaemons metin dosyaları. İkili plist ve giriş öğeleri kapsam dışı."
        } else {
            "XDG autostart metin dosyaları. Sistem servisleri kapsam dışı."
        }),
        Section::new("network", "Ağ bağlantıları", "Görülebilen etkin TCP bağlantılarında uzak port ve süreç göstergeleri. Yön kesin bilinmez. UDP ve kısa bağlantılar gözden kaçabilir."),
        Section::new("keyboard", "Tuş kaydı belirtileri", "Süreç adları ve görülebilen betik komutları taranır. Tuşlara erişilmez. Gizli kayıt kanıtlanamaz."),
        Section::new("screen", "Ekran yakalama belirtileri", "Süreç adı ve komut satırı ipuçları. Ekran okunmaz. Meşru paylaşım araçları da eşleşebilir."),
    ]
}

/// First call starts one worker. The UI can show the age of the last completed
/// snapshot even if a platform lookup stalls.
pub fn snapshot() -> Value {
    static DATA: OnceLock<Mutex<Value>> = OnceLock::new();
    static START: OnceLock<()> = OnceLock::new();
    let data = DATA
        .get_or_init(|| Mutex::new(json!({"ready":false,"scanned_at":0,"sections":sections()})));
    START.get_or_init(|| {
        let _ = std::thread::Builder::new()
            .name("monitor".into())
            .spawn(move || loop {
                let result = scan();
                *data.lock().unwrap_or_else(|e| e.into_inner()) = result;
                std::thread::sleep(Duration::from_secs(30));
            });
    });
    data.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn scan() -> Value {
    let [mut startup, mut network, mut keyboard, mut screen] = sections();
    let db = ThreatDb::embedded().expect("embedded signature database");
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing()
            .with_exe(UpdateKind::Always)
            .with_cmd(UpdateKind::Always),
    );
    let mut missing = 0;
    for (pid, p) in sys.processes() {
        if pid.as_u32() == std::process::id() {
            continue;
        }
        let name = p.name().to_string_lossy();
        let args = p.cmd();
        missing += usize::from(args.is_empty());
        let command = args
            .iter()
            .take(64)
            .map(|a| a.to_string_lossy())
            .collect::<Vec<_>>()
            .join(" ");
        let (key, capture) = indicators(&name, &command);
        if let Some(reason) = key {
            keyboard.note(&name, Some(pid.as_u32()), reason);
        }
        if let Some(reason) = capture {
            screen.note(&name, Some(pid.as_u32()), reason);
        }
        keyboard.checked += 1;
    }
    screen.checked = keyboard.checked;
    for section in [&mut keyboard, &mut screen] {
        section.status = if section.checked == 0 {
            "unavailable"
        } else if missing > 0 {
            "limited"
        } else {
            "ok"
        };
        if missing > 0 {
            section
                .detail
                .push_str(&format!(" {missing} süreçte yalnızca ad görüldü."));
        }
    }
    scan_network(&mut network, &sys, &db);
    scan_startup(&mut startup, &db);
    let mut all = [startup, network, keyboard, screen];
    for s in &mut all {
        if s.omitted > 0 {
            s.status = "limited";
            s.detail
                .push_str(&format!(" {} ek bulgu gösterilmedi.", s.omitted));
        }
    }
    json!({"ready":true, "scanned_at":chrono::Utc::now().timestamp(), "sections":all})
}

fn indicators(name: &str, command: &str) -> (Option<&'static str>, Option<&'static str>) {
    let name = name.to_ascii_lowercase();
    let stem = name.strip_suffix(".exe").unwrap_or(&name);
    let cmd = command.to_ascii_lowercase();
    let script = [
        "powershell",
        "pwsh",
        "python",
        "pythonw",
        "python3",
        "osascript",
        "node",
        "wscript",
        "cscript",
    ]
    .contains(&stem);
    let key = if ["keylogger", "keylog", "keystroke", "logkeys"]
        .iter()
        .any(|k| stem.contains(k))
    {
        Some("Süreç adı tuş kaydı aracıyla eşleşiyor.")
    } else if script
        && [
            "getasynckeystate",
            "wh_keyboard_ll",
            "keyboard.hook(",
            "keyboard.on_press(",
            "pynput.keyboard",
            "cgeventtapcreate",
        ]
        .iter()
        .any(|k| cmd.contains(k))
    {
        Some("Betikte klavye veya giriş olaylarını izleme işareti.")
    } else {
        None
    };
    let screen = if [
        "screencapture",
        "snippingtool",
        "screenclippinghost",
        "obs",
        "obs64",
        "simplescreenrecorder",
        "gnome-screenshot",
        "flameshot",
    ]
    .contains(&stem)
    {
        Some("Bilinen ekran yakalama aracı açık. Kayıt durumu bilinmiyor.")
    } else if (stem == "ffmpeg"
        && ["gdigrab", "x11grab", "ddagrab"]
            .iter()
            .any(|k| cmd.contains(k)))
        || (script
            && [
                "copyfromscreen",
                "imagegrab.grab(",
                "pyautogui.screenshot(",
                "cgwindowlistcreateimage",
            ]
            .iter()
            .any(|k| cmd.contains(k)))
    {
        Some("Komut satırında ekran yakalama işareti.")
    } else {
        None
    };
    (key, screen)
}

fn transient(command: &str) -> bool {
    let path = command.replace('\\', "/").to_ascii_lowercase();
    [
        "/temp/",
        "/tmp/",
        "/downloads/",
        "%temp%/",
        "%tmp%/",
        "/dev/shm/",
        "/users/public/",
    ]
    .iter()
    .any(|p| path.contains(p))
}

fn startup_reason(command: &str, db: &ThreatDb) -> Option<&'static str> {
    let lower = command.to_ascii_lowercase();
    if transient(&lower) {
        return Some("Geçici, paylaşılan veya indirme klasörüne başvuru.");
    }
    if [
        " -encodedcommand ",
        " -enc ",
        " -windowstyle hidden",
        " -w hidden",
        "javascript:",
        "mshta ",
        "mshta.exe ",
        "curl ",
        "wget ",
    ]
    .iter()
    .any(|s| lower.contains(s))
    {
        return Some("Gizli veya kodlanmış komut ya da indirme aracı.");
    }
    if lower.ends_with(".ps1")
        || lower.ends_with(".vbs")
        || lower.ends_with(".js")
        || lower.ends_with(".cmd")
        || lower.ends_with(".bat")
    {
        return Some("Oturum açılışında betik çalıştırma.");
    }
    if lower
        .split(|c: char| !c.is_ascii_alphanumeric() && !".-_".contains(c))
        .any(|token| db.is_suspicious_process(token).is_some())
    {
        return Some("Başlangıç girdisi şüpheli süreç adıyla eşleşiyor.");
    }
    None
}

fn output(mut command: Command) -> Option<String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000);
    }
    let out = command.output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

fn scan_startup(s: &mut Section, db: &ThreatDb) {
    let mut dirs: Vec<std::path::PathBuf> = vec![];
    let mut partial = false;
    let mut sources = 0;
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::Shell::{FOLDERID_CommonStartup, FOLDERID_Startup};
        for id in [FOLDERID_Startup, FOLDERID_CommonStartup] {
            let dir = crate::browser_shield::known_folder(&id);
            if dir.is_empty() {
                partial = true;
            } else {
                dirs.push(dir.into());
            }
        }
        for hive in ["HKCU", "HKLM"] {
            for key in ["Run", "RunOnce"] {
                let mut cmd = Command::new(crate::platform::system_tool("reg"));
                cmd.args([
                    "query",
                    &format!(r"{hive}\Software\Microsoft\Windows\CurrentVersion\{key}"),
                ]);
                let Some(values) = output(cmd) else {
                    partial = true;
                    continue;
                };
                sources += 1;
                for line in values.lines() {
                    if let Some((name, data)) = registry_entry(line) {
                        s.checked += 1;
                        if let Some(reason) = startup_reason(data, db) {
                            s.note(&format!("{hive}/{key} · {name}"), None, reason);
                        }
                    }
                }
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        dirs.push("/Library/LaunchAgents".into());
        dirs.push("/Library/LaunchDaemons".into());
        if let Some(home) = std::env::var_os("HOME") {
            dirs.push(std::path::PathBuf::from(home).join("Library/LaunchAgents"));
        } else {
            partial = true;
        }
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        dirs.push("/etc/xdg/autostart".into());
        if let Some(config) = std::env::var_os("XDG_CONFIG_HOME")
            .map(std::path::PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|d| std::path::PathBuf::from(d).join(".config"))
            })
        {
            dirs.push(config.join("autostart"));
        } else {
            partial = true;
        }
    }
    for dir in dirs {
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                partial = true;
                continue;
            }
        };
        sources += 1;
        for (i, entry) in entries.enumerate() {
            if i >= 512 {
                partial = true;
                break;
            }
            let Ok(entry) = entry else {
                partial = true;
                continue;
            };
            if !entry.file_type().is_ok_and(|t| t.is_file()) {
                partial = true;
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            #[cfg(windows)]
            let data = &name;
            #[cfg(not(windows))]
            let data = {
                use std::io::Read;
                if !name.ends_with(if cfg!(target_os = "macos") {
                    ".plist"
                } else {
                    ".desktop"
                }) {
                    continue;
                }
                let mut body = String::new();
                if std::fs::File::open(entry.path())
                    .and_then(|f| f.take(65537).read_to_string(&mut body))
                    .is_err()
                    || body.len() > 65536
                    || body.starts_with("bplist")
                {
                    partial = true;
                    continue;
                }
                body
            };
            s.checked += 1;
            if let Some(reason) = startup_reason(data.as_str(), db) {
                s.note(&name, None, reason);
            }
        }
    }
    s.status = if sources == 0 {
        "unavailable"
    } else if partial {
        "limited"
    } else {
        "ok"
    };
    if partial {
        s.detail.push_str(" Bazı kaynaklar okunamadı veya atlandı.");
    }
}

#[cfg(any(windows, test))]
fn registry_entry(line: &str) -> Option<(&str, &str)> {
    ["    REG_SZ    ", "    REG_EXPAND_SZ    "]
        .iter()
        .find_map(|sep| line.split_once(sep))
        .map(|(name, data)| (name.trim(), data.trim()))
}

#[cfg(any(windows, test))]
fn netstat_row(row: &str) -> Option<(Option<u32>, SocketAddr)> {
    let mut fields = row.split_whitespace();
    if fields.next()? != "TCP" {
        return None;
    }
    fields.next()?;
    let peer = fields.next()?.parse().ok()?;
    if fields.next()? != "ESTABLISHED" {
        return None;
    }
    Some((Some(fields.next()?.parse().ok()?), peer))
}

#[cfg(any(target_os = "macos", test))]
fn lsof_rows(text: &str) -> Vec<(Option<u32>, SocketAddr)> {
    let mut pid = None;
    let mut peers = vec![];
    for line in text.lines() {
        if let Some(id) = line.strip_prefix('p') {
            pid = id.parse().ok();
        }
        if let Some((_, remote)) = line.strip_prefix('n').and_then(|n| n.split_once("->")) {
            if let Ok(addr) = remote.parse() {
                peers.push((pid, addr));
            }
        }
    }
    peers
}

#[cfg(any(not(any(windows, target_os = "macos")), test))]
fn ss_row(row: &str) -> Option<(Option<u32>, SocketAddr)> {
    let peer = row.split_whitespace().nth(3)?.parse().ok()?;
    let pid = row
        .split_once("pid=")
        .and_then(|(_, s)| s.split(',').next()?.parse().ok());
    Some((pid, peer))
}

fn peers() -> Option<Vec<(Option<u32>, SocketAddr)>> {
    #[cfg(windows)]
    {
        let mut cmd = Command::new(crate::platform::system_tool("netstat"));
        cmd.args(["-ano"]);
        let text = output(cmd)?;
        Some(text.lines().filter_map(netstat_row).collect())
    }
    #[cfg(target_os = "macos")]
    {
        let mut cmd = Command::new("/usr/sbin/lsof");
        cmd.args(["-nP", "-iTCP", "-sTCP:ESTABLISHED", "-Fpn"]);
        Some(lsof_rows(&output(cmd)?))
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let mut cmd = Command::new("/usr/bin/ss");
        cmd.args(["-Htnp", "state", "established"]);
        Some(output(cmd)?.lines().filter_map(ss_row).collect())
    }
}

fn scan_network(s: &mut Section, sys: &System, db: &ThreatDb) {
    let Some(peers) = peers() else {
        s.status = "unavailable";
        s.detail.push_str(" Bağlantı tablosu alınamadı.");
        return;
    };
    s.status = "ok";
    for (pid, remote) in peers {
        if remote.ip().is_loopback() || remote.ip().is_unspecified() {
            continue;
        }
        s.checked += 1;
        let process = pid.and_then(|id| sys.process(Pid::from_u32(id)));
        let name = process
            .map(|p| p.name().to_string_lossy())
            .unwrap_or("Bilinmeyen süreç".into());
        if process.is_none() {
            s.status = "limited";
        }
        let reason = if db.c2_ports.contains(&remote.port()) {
            "Uzak port izleme listesinde"
        } else if db.is_suspicious_process(&name).is_some() {
            "Süreç adı izleme listesinde"
        } else if process
            .and_then(|p| p.exe())
            .is_some_and(|p| transient(&p.to_string_lossy()))
        {
            "Program geçici, paylaşılan veya indirme dizininde"
        } else {
            continue;
        };
        s.note(&name, pid, &format!("{reason} · {remote}"));
    }
    if s.status == "limited" {
        s.detail.push_str(" Bazı süreçler belirlenemedi.");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_established_peers_are_parsed() {
        assert_eq!(netstat_row(" TCP 0.0.0.0:80 0.0.0.0:0 LISTENING 90"), None);
        let remote = (Some(42), "[2001:db8::1]:4444".parse().unwrap());
        assert_eq!(
            netstat_row(" TCP [::1]:123 [2001:db8::1]:4444 ESTABLISHED 42"),
            Some(remote)
        );
        assert_eq!(
            lsof_rows("p42\nf3\nn[::1]:123->[2001:db8::1]:4444\n"),
            vec![remote]
        );
        assert_eq!(
            ss_row("0 0 [::1]:123 [2001:db8::1]:4444 users:((app,pid=42,fd=5))"),
            Some(remote)
        );
    }
    #[test]
    fn startup_commands_are_not_in_reports() {
        let (name, data) =
            registry_entry(r"    My App    REG_EXPAND_SZ    %TEMP%\app.exe SECRET").unwrap();
        let db = ThreatDb::embedded().unwrap();
        let reason = startup_reason(data, &db).unwrap();
        assert_eq!(name, "My App");
        assert!(!reason.contains("SECRET"));
        assert_eq!(
            startup_reason(r"C:\Program Files\Example\app.exe", &db),
            None
        );
    }
    #[test]
    fn indicators_do_not_match_general_shell_text() {
        assert_eq!(indicators("cmd", "echo keylogger"), (None, None));
        assert!(indicators("pwsh.exe", "GetAsyncKeyState").0.is_some());
        assert!(indicators("ffmpeg", "-f gdigrab").1.is_some());
        assert!(indicators("ffmpeg", "-i music.mp3").1.is_none());
    }
}
