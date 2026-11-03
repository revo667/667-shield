//! Live file-access events on macOS, read from `eslogger` (Endpoint Security).
//!
//! Polling `lsof` only sees a file while something holds it open, so a stealer
//! that copies a cookie database in a few milliseconds slips between polls.
//! Endpoint Security reports *every* open / clone / copy / link / rename as it
//! happens. `eslogger` (macOS 13+) is Apple's command-line client for it. It
//! must run as root, and the app that launched the shield (Terminal, iTerm, …)
//! needs Full Disk Access. It can only *report*, not block, so the shield still
//! reacts after the fact, but within milliseconds instead of seconds.
//!
//! eslogger's JSON is explicitly not a stable API, so parsing is lenient and
//! the Browser Shield verifies the whole pipeline at startup by opening a
//! secret file itself and waiting to see that event come back.

use anyhow::{Context, Result};
use regex::bytes::Regex;
use std::io::{BufRead, BufReader, Read};
use std::os::unix::process::CommandExt;
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};

pub const ESLOGGER: &str = "/usr/bin/eslogger";

/// Ways to get at a secret file's contents (open, or a copy made without
/// opening it: clone/copyfile), to give it a second name that is then read
/// (link), or to move it away (rename).
pub const EVENTS: &[&str] = &["open", "clone", "copyfile", "link", "rename"];

/// One file access, reduced to what the shield needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEvent {
    /// Event short name: "open", "clone", …
    pub kind: String,
    /// The file acted on (for clone/copyfile/link/rename: the source).
    pub path: String,
    pub pid: u32,
    pub ppid: Option<u32>,
    pub exe: Option<String>,
    /// Signer Team ID as attested by the kernel; `None` for Apple's own
    /// platform binaries and for unsigned / ad-hoc signed code.
    pub team_id: Option<String>,
    pub signing_id: Option<String>,
    pub platform_binary: bool,
}

impl FileEvent {
    /// Short human description of who signed the code, for alerts.
    pub fn signer(&self) -> String {
        match (&self.team_id, self.platform_binary) {
            (Some(t), _) => format!("team {t}"),
            (None, true) => format!("Apple ({})", self.signing_id.as_deref().unwrap_or("?")),
            (None, false) => "unsigned/ad-hoc".into(),
        }
    }
}

/// Parse one eslogger JSON line (modelled on `es_message_t`).
pub fn parse_line(line: &[u8]) -> Option<FileEvent> {
    let v: serde_json::Value = serde_json::from_slice(line).ok()?;
    let proc_ = v.get("process")?;
    let pid = u32::try_from(proc_.get("audit_token")?.get("pid")?.as_u64()?).ok()?;
    // `event` holds exactly one key, named after the event type.
    let (kind, body) = v.get("event")?.as_object()?.iter().next()?;
    let path = ["file", "source"]
        .iter()
        .find_map(|k| body.get(*k)?.get("path")?.as_str())?;
    let text = |x: Option<&serde_json::Value>| {
        x.and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    Some(FileEvent {
        kind: kind.clone(),
        path: path.to_string(),
        pid,
        ppid: proc_.get("ppid").and_then(|x| x.as_u64()).and_then(|x| u32::try_from(x).ok()),
        exe: text(proc_.get("executable").and_then(|e| e.get("path"))),
        team_id: text(proc_.get("team_id")),
        signing_id: text(proc_.get("signing_id")),
        platform_binary: proc_.get("is_platform_binary").and_then(|x| x.as_bool()).unwrap_or(false),
    })
}

/// The path as the user sees it: Endpoint Security may report files on the
/// data volume through its firmlink form (/System/Volumes/Data/Users/…).
pub fn canonical(path: &str) -> &str {
    path.strip_prefix("/System/Volumes/Data")
        .filter(|p| p.starts_with('/'))
        .unwrap_or(path)
}

/// A clonable handle that can stop the eslogger child from another thread.
#[derive(Clone)]
pub struct Killer(Arc<Mutex<Child>>);

impl Killer {
    pub fn kill(&self) {
        let mut child = self.0.lock().unwrap_or_else(|e| e.into_inner());
        // Safe after exit too: std never signals a child it has already reaped.
        let _ = child.kill();
        let _ = child.wait();
    }
}

/// A running eslogger subscription.
pub struct Stream {
    child: Killer,
    reader: BufReader<ChildStdout>,
    stderr: Arc<Mutex<String>>,
    prefilter: Regex,
    buf: Vec<u8>,
}

impl Stream {
    /// Start eslogger. eslogger reports every open on the system, so only
    /// lines containing one of `needles` (the secret files' names) are
    /// JSON-decoded; everything else is skipped with a cheap byte search.
    pub fn spawn(needles: &[String]) -> Result<Stream> {
        let pattern = needles.iter().map(|n| regex::escape(n)).collect::<Vec<_>>().join("|");
        let prefilter = Regex::new(&pattern).context("prefilter")?;
        let mut child = Command::new(ESLOGGER)
            .args(EVENTS)
            // eslogger hides events from its own process group. Give it a
            // group of its own so nothing else is hidden (the shield's own
            // startup self-test included).
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("could not start {ESLOGGER}"))?;
        let stdout = child.stdout.take().context("eslogger stdout")?;
        let mut err_pipe = child.stderr.take().context("eslogger stderr")?;
        let stderr = Arc::new(Mutex::new(String::new()));
        let sink = stderr.clone();
        std::thread::spawn(move || {
            let mut chunk = [0u8; 1024];
            while let Ok(n) = err_pipe.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                let mut s = sink.lock().unwrap_or_else(|e| e.into_inner());
                if s.len() < 4096 {
                    s.push_str(&String::from_utf8_lossy(&chunk[..n]));
                }
            }
        });
        Ok(Stream {
            child: Killer(Arc::new(Mutex::new(child))),
            reader: BufReader::with_capacity(1 << 16, stdout),
            stderr,
            prefilter,
            buf: Vec::with_capacity(16 * 1024),
        })
    }

    pub fn killer(&self) -> Killer {
        self.child.clone()
    }

    /// Next event that mentions a needle. `None` once eslogger has exited.
    pub fn next_event(&mut self) -> Option<FileEvent> {
        loop {
            self.buf.clear();
            match self.reader.read_until(b'\n', &mut self.buf) {
                Ok(0) | Err(_) => return None,
                Ok(_) => {}
            }
            if !self.prefilter.is_match(&self.buf) {
                continue;
            }
            if let Some(ev) = parse_line(&self.buf) {
                return Some(ev);
            }
        }
    }

    /// What eslogger printed on stderr (e.g. why it refused to start).
    pub fn error_text(&self) -> String {
        self.stderr.lock().unwrap_or_else(|e| e.into_inner()).trim().to_string()
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.child.kill();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OPEN: &str = r#"{"schema_version":1,"event_type":10,"process":{"audit_token":{"pid":4242,"euid":501},"ppid":4200,"is_platform_binary":false,"team_id":null,"signing_id":"a.out","executable":{"path":"\/private\/tmp\/stealer","path_truncated":false}},"event":{"open":{"fflag":1,"file":{"path":"\/Users\/u\/Library\/Application Support\/zen\/Profiles\/p\/cookies.sqlite","path_truncated":false}}}}"#;

    #[test]
    fn parses_open_event_with_escaped_slashes() {
        let ev = parse_line(OPEN.as_bytes()).unwrap();
        assert_eq!(ev.kind, "open");
        assert_eq!(ev.pid, 4242);
        assert_eq!(ev.ppid, Some(4200));
        assert_eq!(ev.path, "/Users/u/Library/Application Support/zen/Profiles/p/cookies.sqlite");
        assert_eq!(ev.exe.as_deref(), Some("/private/tmp/stealer"));
        assert_eq!(ev.team_id, None);
        assert_eq!(ev.signer(), "unsigned/ad-hoc");
    }

    #[test]
    fn copy_events_report_their_source() {
        let line = r#"{"process":{"audit_token":{"pid":7},"is_platform_binary":true,"signing_id":"com.apple.cp","team_id":"","executable":{"path":"/bin/cp"}},"event":{"clone":{"source":{"path":"/Users/u/Cookies"},"target_dir":{"path":"/tmp"},"target_name":"x"}}}"#;
        let ev = parse_line(line.as_bytes()).unwrap();
        assert_eq!(ev.kind, "clone");
        assert_eq!(ev.path, "/Users/u/Cookies");
        assert_eq!(ev.signer(), "Apple (com.apple.cp)");
    }

    #[test]
    fn garbage_and_partial_lines_are_ignored() {
        assert!(parse_line(b"not json").is_none());
        assert!(parse_line(br#"{"process":{}}"#).is_none());
        assert!(parse_line(br#"{"process":{"audit_token":{"pid":1}},"event":{"exit":{"stat":0}}}"#).is_none());
    }

    #[test]
    fn data_volume_paths_are_canonicalised() {
        assert_eq!(canonical("/System/Volumes/Data/Users/u/x"), "/Users/u/x");
        assert_eq!(canonical("/Users/u/x"), "/Users/u/x");
        assert_eq!(canonical("/System/Volumes/DataX"), "/System/Volumes/DataX");
    }
}
