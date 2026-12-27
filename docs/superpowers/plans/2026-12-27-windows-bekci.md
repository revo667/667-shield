# Windows Çerez/Şifre Bekçisi Implementation Plan (1/3)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** On Windows, catch and contain any non-browser process the moment it reads a browser's cookie/password files or Discord's token files.

**Architecture:** The existing Browser Shield gains a Windows live engine beside the macOS one: audit entries (SACLs) on the secret folders make Windows write Security event 4663 on each read, and `EvtSubscribe` delivers it. Trust comes from the Authenticode signer plus install path. If the live engine cannot prove itself, the existing 2 s polling runs instead and says so.

**Tech Stack:** Rust 2021, existing `windows-sys` 0.61, `sysinfo` 0.33, GitHub Actions `windows-latest`.

**Spec:** `docs/superpowers/specs/2026-12-27-windows-cookie-koruma-design.md`

**Roadmap:** Plan 2 = app window, tray, installer, UAC on weakening actions, existing features merged into the UI. Plan 3 = Güvenli Aç and download prompt. Each gets its own plan after the previous one works. **Do not release plan 1 alone:** until plan 2, a program running as the user can switch protection off through the local panel.

## Global Constraints

- No existing feature, CLI command or default is removed; macOS/Linux behaviour is unchanged.
- Never freeze a browser, never modify or delete browser data.
- Never report live protection unless the self-test passed.
- No kernel driver. No new crates; only extra `windows-sys` features.
- User-facing new text is Turkish; code and comments English, like the codebase.
- Local check for every task: `cargo test`, and `cargo clippy --target x86_64-pc-windows-gnu --all-targets -- -D warnings`.
- Tests use fake profiles in temp dirs, never real browser data or real malware.
- `src/browser_shield.rs` already has an uncommitted user change (macOS `is_trusted_event`). Commit it separately, first, with the user's approval; never mix it into a task commit.

## Review Focus

- Reader exits before it can be frozen → still alerted, with exe path and "Çerezlerin okunmuş olabilir" (Task 5).
- Malware runs inside `javaw.exe`/`python.exe` → frozen, but no firewall rule on the shared interpreter (Task 5).
- `chrome.exe` running from Downloads, or signed by someone else → not trusted (Task 2).
- Browser replaces `Local State` by rename → the new file is still audited (Task 4).
- Not administrator, or audit policy overridden by Group Policy → polling plus a visible warning (Task 4).

## Files

| File | Responsibility |
|---|---|
| `src/browsers.rs` | All profiles, Discord stores |
| `src/authenticode.rs` (new, Windows) | Who signed this exe |
| `src/winaudit.rs` (new) | Parse 4663; Windows: audit policy, SACL, subscription |
| `src/incident.rs` (new) | What was caught, and its state |
| `src/browser_shield.rs` | Windows trust and `run_live` |
| `src/platform/mod.rs` | Process-tree containment |
| `src/watchdog.rs` | Remote-debugging launch check |
| `tests/windows_live.rs` (new) | End-to-end on the CI runner |

---

### Task 1: Every profile, plus Discord

**Files:** Modify `src/browsers.rs`, `src/webui.rs` (`set_shield`).

**Interfaces — Produces:** `Family::App`; `fn chromium_secret_files(user_data: &Path) -> Vec<PathBuf>` (now all profiles); `fn discord_secret_files(root: &Path) -> Vec<PathBuf>`; `detect_installed()` also returns `Discord`, `Discord PTB`, `Discord Canary` on Windows only.

- [ ] **Step 1: Failing tests** in `browsers.rs`

```rust
#[test]
fn chromium_covers_every_profile() {
    let d = tempfile::tempdir().unwrap();
    for p in ["Default/Network", "Profile 1/Network", "Guest Profile", "Crashpad"] {
        std::fs::create_dir_all(d.path().join(p)).unwrap();
    }
    std::fs::write(d.path().join("Default/Network/Cookies"), b"x").unwrap();
    std::fs::write(d.path().join("Profile 1/Network/Cookies"), b"x").unwrap();
    std::fs::write(d.path().join("Profile 1/Login Data For Account"), b"x").unwrap();
    let f = chromium_secret_files(d.path());
    assert!(f.contains(&d.path().join("Default/Network/Cookies")));
    assert!(f.contains(&d.path().join("Profile 1/Network/Cookies")));
    assert!(f.contains(&d.path().join("Profile 1/Login Data For Account")));
}

#[test]
fn opera_profile_at_user_data_root_is_covered() {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("Login Data"), b"x").unwrap();
    assert!(chromium_secret_files(d.path()).contains(&d.path().join("Login Data")));
}

#[test]
fn discord_token_store_is_covered() {
    let d = tempfile::tempdir().unwrap();
    let db = d.path().join("Local Storage/leveldb");
    std::fs::create_dir_all(&db).unwrap();
    std::fs::write(d.path().join("Local State"), b"{}").unwrap();
    std::fs::write(db.join("000005.ldb"), b"x").unwrap();
    std::fs::write(db.join("000006.log"), b"x").unwrap();
    assert_eq!(discord_secret_files(d.path()).len(), 3);
}
```

- [ ] **Step 2:** `cargo test browsers` → new tests fail.
- [ ] **Step 3: Implement.** A profile is the user-data root itself or any direct child directory holding one of `Network/Cookies`, `Cookies`, `Login Data`, `Login Data For Account`, `Web Data`. Discord roots: `%APPDATA%\discord`, `discordptb`, `discordcanary`; stems `discord`, `discordptb`, `discordcanary`.
- [ ] **Step 4:** On Windows `set_shield` calls `browser_shield::run_all` with every detected entry; other platforms keep the selected browser.
- [ ] **Step 5:** `cargo test` → all pass. Commit `feat: guard every browser profile and Discord tokens`.

### Task 2: Trust by Authenticode signer

**Files:** Create `src/authenticode.rs`; modify `src/browser_shield.rs`, `src/lib.rs`, `Cargo.toml` (`Win32_Security_WinTrust`, `Win32_Security_Cryptography`).

**Interfaces — Produces:**
- `pub fn signer_org(exe: &Path) -> Option<String>`: organization (O=) of the leaf certificate, only if `WinVerifyTrust` accepts the embedded signature.
- `pub enum Verdict { Trusted, AlertOnly, Intruder }`
- `pub fn windows_verdict(exe: &str, signer: Option<&str>, env: &WinDirs) -> Verdict`: pure, compiled on all platforms. `WinDirs { system_root, program_files, program_files_x86, program_data, local_app_data: String }`.

- [ ] **Step 1: Failing tests** in `browser_shield.rs`, with `W` = `C:\Windows`, `C:\Program Files`, `C:\Program Files (x86)`, `C:\ProgramData`, `C:\Users\u\AppData\Local`

| exe | signer | verdict |
|---|---|---|
| `C:\Program Files\Google\Chrome\Application\chrome.exe` | `Google LLC` | Trusted |
| same, uppercase path | `Google LLC` | Trusted |
| same | `None` | Intruder |
| `C:\Users\u\Downloads\chrome.exe` | `Google LLC` | Intruder |
| `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe` | `Microsoft Corporation` | Trusted |
| `C:\Program Files\PowerShell\7\pwsh.exe` | `Microsoft Corporation` | Intruder |
| `C:\Users\u\AppData\Local\Discord\app-1.0.9\Discord.exe` | `Discord Inc.` | Trusted |
| `C:\Program Files\Java\bin\javaw.exe` | `Oracle America, Inc.` | Intruder |
| `C:\Program Files\Zen Browser\zen.exe` | `None` | Trusted |
| `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe` | any | Trusted |
| `C:\Windows\System32\SearchProtocolHost.exe` | any | Trusted |
| `C:\Windows\explorer.exe` | any | AlertOnly |
| `C:\Windows\System32\svchost.exe` | any | AlertOnly |
| `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` | any | Intruder |

- [ ] **Step 2:** `cargo test windows_verdict` → fails.
- [ ] **Step 3: Implement** as a table of (path prefix, required signer): Chrome `Google LLC`; Edge `Microsoft Corporation`; Firefox `Mozilla Corporation`; Brave `Brave Software, Inc.`; Vivaldi `Vivaldi Technologies AS`; Opera `Opera Norway AS`; Discord `Discord Inc.`. Zen has no pinned signer: trusted only under `Program Files`, which needs administrator rights to write. Compare paths case-insensitively and on component boundaries.
- [ ] **Step 4:** Windows test in `authenticode.rs`: `signer_org` of the runner's installed Chrome, Edge and Firefox equals the table values; of `current_exe()` it is `None`. Check Brave, Vivaldi, Opera and Discord names against the vendors' real installers before relying on them; if one cannot be checked, say so in the final report.
- [ ] **Step 5:** `Trust::is_trusted` uses this on Windows, caching the signer by (path, mtime, size). `cargo test` passes. Commit `feat: trust Windows browsers by code signature`.

### Task 3: Read event 4663

**Files:** Create `src/winaudit.rs`; modify `src/lib.rs`.

**Interfaces — Produces:** `pub struct ReadEvent { pub pid: u32, pub exe: String, pub file: String }`; `pub fn parse_4663(xml: &str) -> Option<ReadEvent>` (all platforms).

- [ ] **Step 1: Failing test**

```rust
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
```

- [ ] **Step 2:** `cargo test parses_a_read` → fails.
- [ ] **Step 3: Implement**; accept only masks with bit `0x1` (read data). Accept both quote styles and the five XML entities.
- [ ] **Step 4:** Test passes. Commit `feat: parse Windows file-read audit events`.

### Task 4: Live engine

**Files:** Modify `src/winaudit.rs`, `src/browser_shield.rs`, `Cargo.toml` (`Win32_System_EventLog`, `Win32_Security_Authorization`), `src/service.rs` (`uninstall`). Create `tests/windows_live.rs`.

**Interfaces:**
- Consumes: `parse_4663`, `windows_verdict`.
- Produces (Windows): `AuditSetup::apply(dirs: &[PathBuf], state: &Path) -> Result<AuditSetup>`; `AuditSetup::restore(state: &Path) -> Result<()>`; `Subscription::open() -> Result<Subscription>`; `Subscription::next(&self, timeout: Duration) -> Option<ReadEvent>`; `browser_shield::live_state() -> LiveState { Live, Polling(String), Off }` (all platforms).

- [ ] **Step 1: Failing end-to-end test** (`#![cfg(windows)]`): `live_catches_a_reader` builds a fake `Installed` in a temp dir, starts `run_all` armed, waits for `LiveState::Live`, runs `powershell -Command "[IO.File]::ReadAllBytes('<Login Data>'); Start-Sleep 60"`, and asserts within 5 s that the log contains that pid with `browser-shield` and `contained pid`. `replaced_file_is_still_audited` writes `Local State.tmp` in the same folder, renames it over `Local State`, reads it and expects an alert. Both kill their child at the end.
- [ ] **Step 2: Audit policy and SACL.** Save the current File System subcategory setting (`{0CCE921D-69AE-11D9-BED3-505054503030}`) and each folder's SACL to `state`, once, never overwriting an earlier backup. Enable success auditing with `auditpol`. Merge into each folder's SACL one entry: Everyone, success, `FILE_READ_DATA`, object-inherit + no-propagate. That covers files directly in the folder, including ones created later and renamed into place, but not cache subfolders. Never touch the DACL.
- [ ] **Step 3: Subscription.** `EvtSubscribe` on `Security`, query `*[System[(EventID=4663)]]`, future events only, bounded channel of 4096; on overflow log a warning.
- [ ] **Step 4: `run_live` for Windows.** Self-test: the shield reads one secret file and must see its own event within 5 s; otherwise fall back to polling with the reason. Ignore own pid and files outside the secret set (match `-wal`, `-journal`, `-shm` and new leveldb files too). `AlertOnly` logs without containing. One report per pid per 10 s. Rescan profiles every 60 s and add new ones.
- [ ] **Step 5:** `uninstall` calls `AuditSetup::restore`. Test `restore_puts_settings_back`: policy and SACL equal their original values.
- [ ] **Step 6:** Not elevated → `LiveState::Polling("yönetici izni yok")`; unit-test the reason text through a pure `fn live_blocker(elevated: bool) -> Option<&'static str>`.
- [ ] **Step 7:** Local tests and Windows clippy pass; CI passes. Commit `feat: live cookie-read detection on Windows`.

### Task 5: Contain the whole program and keep a record

**Files:** Create `src/incident.rs`; modify `src/platform/mod.rs`, `src/browser_shield.rs`, `src/notify.rs`, `src/webui.rs`, `src/main.rs`.

**Interfaces — Produces:**
- `pub fn descendants(pid: u32, table: &[(u32, u32)]) -> Vec<u32>`: (pid, parent) pairs; excludes `pid`, survives cycles.
- `pub fn is_shared_runtime(exe: &str) -> bool`: `java javaw python pythonw node powershell pwsh cmd wscript cscript mshta rundll32 regsvr32`.
- `pub fn contain_tree(pid: u32, exe: Option<&str>, log: &EventLog) -> Contained` where `enum Contained { Frozen(Vec<u32>), AlreadyGone, Failed(String) }`.
- `pub struct Incident { id: u64, time: String, pid: u32, exe: String, files: Vec<String>, outcome: Contained, open: bool }`; `Incidents::{add, list, terminate(id), trust(id)}`.

- [ ] **Step 1: Failing tests:** `descendants(1, &[(2,1),(3,2),(4,9),(1,3)]) == [2,3]`; `is_shared_runtime(r"C:\x\JAVAW.EXE")` true and `CoolGame.exe` false; two files read by one pid give one incident with two files; text for `AlreadyGone` and `Frozen` both contain `Çerezlerin okunmuş olabilir`; `terminate` refuses when the pid now belongs to a different exe.
- [ ] **Step 2:** Run → fail.
- [ ] **Step 3: Implement.** Freeze the reader first, then its descendants, skipping `Trusted` and `AlertOnly` processes. Add the firewall block unless `is_shared_runtime`. The tree never goes upward, so the Minecraft launcher or Explorer is not frozen.
- [ ] **Step 4: Expose.** `/api/state` gains `incidents` and `live`; `POST /api/incident {id, action:"terminate"}`. Trusting is CLI only for now: `shield667 trust <id|exe>`, requires administrator, stores path + SHA-256 in `%ProgramData%\667Shield\trusted.json` in an administrators-only folder, and then resumes the process and removes its firewall rule. A changed file is no longer trusted. Shared runtimes are trusted for that pid only, never permanently.
- [ ] **Step 5:** Extend the CI test: a parent PowerShell that spawns a child has both frozen. All tests pass. Commit `feat: contain the whole process tree and record incidents`.

### Task 6: Browser started for remote control

**Files:** Modify `src/watchdog.rs`, `src/lib.rs` (process table also reads command lines on Windows).

**Interfaces — Produces:** `pub fn is_hijack_launch(args: &[String], real_user_data: &[PathBuf]) -> bool`.

- [ ] **Step 1: Failing tests:** `--remote-debugging-port=9222` without `--user-data-dir` → true; with the real user-data folder → true; with another folder (Playwright, Selenium) → false; `--remote-debugging-pipe` same rules; no flag → false.
- [ ] **Step 2:** Run → fail. Implement; pass.
- [ ] **Step 3:** On a hit, alert and `contain_tree` the parent if it is an `Intruder`. The browser itself is never frozen: the alert tells the user to close it.
- [ ] **Step 4:** Commit `feat: detect browsers launched for remote control`.

### Task 7: Truthful status, docs, CI

**Files:** Modify `src/main.rs` (`status`), `src/webui_index.html`, `README.md`, `.github/workflows/windows-build.yml`.

- [ ] **Step 1:** `status` and the panel show `Canlı koruma` only for `LiveState::Live`; for polling show `Sınırlı koruma` plus the reason.
- [ ] **Step 2:** CI runs `cargo test --test windows_live -- --test-threads=1` as its own step; the general test step skips it.
- [ ] **Step 3:** README: Windows live mode, administrator need, and the spec's known limits (reads are caught, not prevented; code injected into a browser can evade; administrator-level malware can bypass).
- [ ] **Step 4:** Full CI green. On a real Windows PC: use Chrome, Firefox and Discord for 30 minutes with the guard armed and expect no freeze; then run the PowerShell reader and expect a catch. Until done, report it as not done.
- [ ] **Step 5:** Commit `docs: Windows live protection`.
