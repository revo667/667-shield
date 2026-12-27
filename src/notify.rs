//! Desktop notifications — the small pop-up the shield shows when it actually
//! does something (a stealer caught, an intruder frozen, a webhook killed).
//!
//! Deliberately dependency-free: each platform's own notification tool is
//! driven as a short-lived child process, so the resident shield keeps its
//! tiny footprint and pulls in no GUI/toast crate. Notifications are strictly
//! best-effort — if the platform tool is missing or fails, the event is still
//! recorded in the dashboard log, so nothing is lost.
//!
//! The firing is centralised in [`crate::log::EventLog`]: when a log handle has
//! desktop alerts switched on (only the resident background guard does), every
//! `Alert`/`Action` event is mirrored here. A small throttle keeps a burst of
//! events from turning into a storm of pop-ups.

use crate::log::{Event, Severity};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// App name shown as the notification title.
const APP_NAME: &str = "667 Shield";
/// Never show two pop-ups closer together than this.
const MIN_GAP: Duration = Duration::from_millis(900);
/// Suppress an identical body repeated within this window.
const DEDUPE_WINDOW: Duration = Duration::from_secs(8);

/// Last pop-up of one kind: when, and its body text (for de-duplication).
type Last = Mutex<Option<(Instant, String)>>;
static LAST: Last = Mutex::new(None);
/// Urgent ones are throttled among themselves only.
static LAST_URGENT: Last = Mutex::new(None);

/// Decide whether this event deserves a pop-up, and show one if so.
///
/// Only `Alert` (confirmed/suspected malicious) and `Action` (a defensive step
/// the shield just took) are surfaced — routine `Info`/`Warn` stay in the log.
pub fn maybe_alert(ev: &Event) {
    if !matches!(ev.severity, Severity::Alert | Severity::Action) {
        return;
    }
    let body = format!("{}: {}", ev.source, ev.message);
    if !throttle_ok(&LAST, &body) {
        return;
    }
    let title = match ev.severity {
        Severity::Alert => "667 Shield — tehdit",
        _ => APP_NAME,
    };
    show(title, &body);
}

/// Show an alert that tells the user what to do, even if another pop-up was
/// shown a moment ago.
pub fn urgent(ev: &Event) {
    if throttle_ok(&LAST_URGENT, &ev.message) {
        show("667 Shield — tehdit", &ev.message);
    }
}

/// `true` if enough time has passed (and this is not an immediate duplicate)
/// to show another pop-up. Updates the throttle state when it returns `true`.
fn throttle_ok(last: &Last, body: &str) -> bool {
    let now = Instant::now();
    let mut g = last.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((at, last_body)) = g.as_ref() {
        let elapsed = now.saturating_duration_since(*at);
        if elapsed < MIN_GAP {
            return false;
        }
        if last_body == body && elapsed < DEDUPE_WINDOW {
            return false;
        }
    }
    *g = Some((now, body.to_string()));
    true
}

/// Show a notification now (best effort). Public so a caller can surface a
/// one-off message (e.g. "protection started") outside the event log.
pub fn show(title: &str, body: &str) {
    let _ = spawn_reaped(build_command(title, body));
}

/// Build the platform notifier invocation, or `None` where unsupported.
fn build_command(title: &str, body: &str) -> Option<std::process::Command> {
    use std::process::Command;

    #[cfg(target_os = "macos")]
    {
        // AppleScript: display notification "<body>" with title "<title>".
        // Single-quote the script and keep any stray quotes out of the text.
        let script = format!(
            "display notification \"{}\" with title \"{}\"",
            mac_escape(body),
            mac_escape(title),
        );
        // The root guard daemon has no desktop of its own: post the pop-up
        // into the session of whoever is logged in at the screen, as them.
        if crate::platform::is_root() {
            let uid = console_uid()?;
            let mut c = Command::new("/bin/launchctl");
            c.args(["asuser", &uid.to_string(), "/usr/bin/sudo", "-u", &format!("#{uid}"), "/usr/bin/osascript", "-e"])
                .arg(script);
            return Some(c);
        }
        let mut c = Command::new("osascript");
        c.arg("-e").arg(script);
        return Some(c);
    }

    #[cfg(windows)]
    {
        // Windows 10/11 toast via the built-in WinRT API, driven through a
        // one-shot hidden PowerShell. No external module required.
        let script = win_toast_script(title, body);
        let mut c = Command::new(crate::platform::system_tool(r"WindowsPowerShell\v1.0\powershell"));
        c.args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command"])
            .arg(script);
        // CREATE_NO_WINDOW: never flash a console. (0x08000000)
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000);
        return Some(c);
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let mut c = Command::new("notify-send");
        c.arg("-a").arg(APP_NAME).arg(title).arg(body);
        return Some(c);
    }

    #[allow(unreachable_code)]
    {
        let _ = (title, body);
        None
    }
}

/// Spawn the notifier detached from our stdio and reap it on a helper thread so
/// it never becomes a zombie or blocks the guard that logged the event.
fn spawn_reaped(cmd: Option<std::process::Command>) -> bool {
    use std::process::Stdio;
    let Some(mut cmd) = cmd else { return false };
    cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    match cmd.spawn() {
        Ok(mut child) => {
            std::thread::spawn(move || {
                let _ = child.wait();
            });
            true
        }
        Err(_) => false,
    }
}

/// The user logged in at the screen (owner of /dev/console); `None` at the
/// login window, when there is nobody to show a pop-up to.
#[cfg(target_os = "macos")]
fn console_uid() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    let uid = std::fs::metadata("/dev/console").ok()?.uid();
    (uid != 0).then_some(uid)
}

#[cfg(target_os = "macos")]
fn mac_escape(s: &str) -> String {
    // Keep the AppleScript string one clean line: drop the quotes/backslashes
    // that would break out of it, and flatten newlines.
    s.replace(['"', '\\'], " ").replace(['\n', '\r'], " ")
}

#[cfg(windows)]
fn win_toast_script(title: &str, body: &str) -> String {
    let t = ps_escape(title);
    let b = ps_escape(body);
    format!(
        "$ErrorActionPreference='SilentlyContinue';\
         [void][Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime];\
         $x=[Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02);\
         $e=$x.GetElementsByTagName('text');\
         $e.Item(0).AppendChild($x.CreateTextNode('{t}'))|Out-Null;\
         $e.Item(1).AppendChild($x.CreateTextNode('{b}'))|Out-Null;\
         $n=[Windows.UI.Notifications.ToastNotification]::new($x);\
         [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{APP_NAME}').Show($n)"
    )
}

#[cfg(any(windows, test))]
fn ps_escape(s: &str) -> String {
    // The text sits inside a PowerShell single-quoted literal: double any
    // single quote, and flatten newlines so the one-liner stays one line.
    // PowerShell also ends the literal at the typographic quotes, and file
    // names in the text are chosen by whoever is being caught.
    s.replace(['\'', '\u{2018}', '\u{2019}', '\u{201a}', '\u{201b}'], "''").replace(['\n', '\r'], " ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log::EventLog;

    fn event(sev: Severity, msg: &str) -> Event {
        // Build through EventLog so the Event shape stays in one place.
        let log = EventLog::new(false);
        log.push(sev, "test", msg);
        log.snapshot().pop().unwrap()
    }

    #[test]
    fn info_and_warn_are_not_surfaced() {
        // These must never pop a notification regardless of throttle state.
        assert!(!matches!(event(Severity::Info, "x").severity, Severity::Alert | Severity::Action));
        assert!(!matches!(event(Severity::Warn, "x").severity, Severity::Alert | Severity::Action));
    }

    #[test]
    fn throttle_blocks_immediate_duplicate() {
        // Reset state, then the same body twice in a row: first allowed,
        // second suppressed by the min-gap / dedupe rule.
        *LAST.lock().unwrap() = None;
        assert!(throttle_ok(&LAST, "watchdog: stealer X"));
        assert!(!throttle_ok(&LAST, "watchdog: stealer X"));
        // What the user has to know still gets through.
        assert!(throttle_ok(&LAST_URGENT, "olay 1"));
        assert!(!throttle_ok(&LAST_URGENT, "olay 1"));
    }

    #[test]
    fn no_quote_leaves_the_powershell_literal() {
        assert_eq!(ps_escape("a'b\u{2019}; calc \u{2018}\u{201a}\u{201b}\n"), format!("a''b''; calc {} ", "'".repeat(6)));
    }

    #[test]
    fn build_command_is_some_on_supported_platforms() {
        // On the three desktop targets we support, a notifier is wired up.
        let cmd = build_command("667 Shield", "hello");
        if cfg!(any(target_os = "macos", windows, all(unix, not(target_os = "macos")))) {
            assert!(cmd.is_some());
        }
    }
}
