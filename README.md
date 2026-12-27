# 667 Shield

Cross-platform, low-footprint **anti-stealer / anti-RAT guard**. It defends
browser secrets — Chrome/Chromium & Firefox cookies, saved passwords and
encryption keys — plus crypto clipboard and Discord exfiltration channels,
against infostealers and RATs. It also includes a **DPI-bypass** feature so
users (in Turkey and elsewhere) can reach ISP-blocked sites like Discord,
Roblox and Wattpad. The Rust guard runs independently of the Windows desktop window or browser dashboard.

> Defensive only. It detects and contains threats to **your own** machine. It
> deliberately does **not** attack anyone's infrastructure (no webhook
> "poisoning" / flooding) — it only neutralizes exfil channels found locally.

## Layers

| Layer | What it does |
|-------|--------------|
| **Browser Shield** | Watches sensitive files such as Cookies, Login Data and Local State. It alerts on untrusted readers and, when armed, attempts to freeze them and block network access. Live monitoring requires elevated rights on [Windows](#browser-shield-on-windows) and [macOS](#browser-shield-on-macos). Polling can miss fast copies. |
| **Process Watchdog** | Scans running processes against a known stealer/dropper signature set; on a match it contains the process (freeze + internet cut) immediately, and optionally terminates it. |
| **Exfil block** | Known anonymous upload/paste hosts that stealers use to ship stolen data (gofile, transfer.sh, api.telegram.org, …) are null-routed system-wide, alongside C2 domains. |
| **Clipboard Clipper Guard** | Detects "clipper" malware swapping a copied BTC/ETH/TRON address for the attacker's, and restores the original. |
| **Static Inspector** | SHA-256, Shannon entropy (packer/cryptor detection), and extraction of embedded Discord webhooks / C2 URLs — without running the file. |
| **Deep Scanner** | Walks temp/AppData/cache dirs for files carrying embedded webhooks or known-C2 URLs. |
| **Webhook Neutralizer** | Probes and (on `--confirm`) **deletes** Discord webhooks found embedded in local malware. Detect + delete only. |
| **C2 Null-Routing** | Points known C2 domains at `0.0.0.0` in the hosts file (reversible "DNS factory reset"). |
| **Panic Switch** | Drops the network, flushes DNS, kills browsers/messengers, locks Discord/Telegram session stores read-only, and (Windows) adds outbound C2 port blocks. Fully reversible. |
| **EDR freeze** | Suspend/resume a process for analysis (SIGSTOP/SIGCONT on Unix). |
| **DPI Bypass** | Runs the vendored GoodbyeDPI engine so ISP deep-packet-inspection can't keep you off Discord / Roblox / Wattpad. No single method works on every Turkish ISP, so it **auto-tries the 7 known methods, probes which actually unblocks the sites, keeps the first that works and remembers it** for next time. Windows only. See [Credits](#credits--thanks). |
| **Desktop Alerts** | When running in the background, raises a native pop-up on every catch/contain/neutralize event (Windows toast, macOS/Linux native notification) so you notice threats with the dashboard closed. |
| **Background Service** | `start`/`stop` run the shield detached so it keeps protecting after the window closes; `install` registers a per-user login auto-start (Windows Task Scheduler, no admin) plus the right-click "667 Shield ile Tara" scan menu. |

## Windows masaüstü uygulaması (önizleme)

1. GitHub Actions içindeki başarılı **Windows build** çalışmasından
   **shield667-installer** arşivini indirip çıkar. Daha önce elle açtığın
   bekçiyi kapat. Kurucu aynı adlı başlangıç görevini değiştirir.
2. **667-Shield-Setup.exe** dosyasını normal şekilde aç. Kendi Windows
   hesabında yönetici onayı ver. Farklı bir yönetici hesabının bilgilerini
   girersen görev o hesaba kurulabilir. Panel için WebView2 Runtime gerekir.
3. Başlat menüsünden **667 Shield** aç. Pencereyi kapatınca simge sistem
   tepsisinde kalır. Çift tıklayarak geri açabilirsin. Panelden çıkmak
   arka plan görevini durdurmaz. Durumu panelden kontrol et.
4. Yetkili bekçi ayar değişikliği için masaüstü uygulamasından yönetici onayı
   ister. İşlemi kontrol et ve yalnızca kendi başlattığın isteği onayla.
   Onay tek kullanımlıktır ve 90 saniye geçerlidir. Bekçi düşük yetkiyle
   çalışıyorsa bu ek kontrol yoktur.
5. Kaldırmak için tepsi menüsünden panelden çık ve Windows **Yüklü uygulamalar**
   ekranından 667 Shield'ı kaldır. Kurucu görevini siler ve kayıtlı denetim
   ayarlarını geri yüklemeyi dener.

Bu önizleme kod imzalı değildir. Gerçek bilgisayarda kurulum, yeniden başlatma,
yönetici onayı, günlük kullanım ve kaldırma testleri gereklidir. Dosya okuma
olayları erişimden sonra gelir. Tarayıcı içine yerleşen veya yönetici yetkisi
alan zararlılar fark edilmeyebilir.

## Build & run

```sh
cargo build --release
```

On Windows this produces `target\release\shield667.exe`. **Double-click it**:
background protection starts (process watchdog, Browser Shield for all detected
browser profiles and Discord stores, clipboard guard) and the dashboard opens in your browser. A
console window stays open showing what the shield does; closing it stops the
protection. Opening the exe again while it runs just shows the dashboard of
the running shield instead of starting a second one. Guards that change the
system (hosts null-routing, deception, DPI bypass, panic) stay off until you
turn them on in the dashboard.

### Run in the background (keep protecting after the window closes)

The double-click/`run` mode is tied to its console window. To keep the shield
running after you close the terminal — and start it automatically when you log
in — use the service commands:

```sh
shield667 start       # start protection in the background (no window); survives closing this terminal
shield667 stop        # stop the background protection
shield667 install     # auto-start on login + add the right-click "667 Shield ile Tara" menu, then start now
shield667 uninstall   # remove auto-start and the right-click menu, and stop
```

On Windows the background resident runs in your own user session (so the
clipboard guard, your browser's secret files and the dashboard all work),
launched with no console window; auto-start is a per-user **Task Scheduler**
logon task that needs no administrator rights. `start`/`stop` also work on
macOS/Linux. On macOS `install` needs `sudo` and sets up two launchd jobs (see
[below](#always-on-at-boot-macos)); on Linux login auto-start is not built yet.

When running in the background the shield raises a small **desktop
notification** whenever it catches or acts on something (a stealer detected, an
intruder frozen, a webhook neutralized) — so you see it even with the dashboard
closed. The full history is always in the dashboard's live log.

```sh
# Same from a terminal (any platform)
./target/release/shield667            # = shield667 run
./target/release/shield667 ui         # dashboard only, all guards off

# Or drive it from the command line
./target/release/shield667 status
./target/release/shield667 browsers
./target/release/shield667 inspect ./suspect.exe
./target/release/shield667 shield "Google Chrome" --arm   # Browser Shield, foreground
./target/release/shield667 scan                           # temp/appdata webhook hunt
./target/release/shield667 start                          # background protection (survives closing the terminal)
./target/release/shield667 install                        # + auto-start on login, + right-click scan menu
```

The UI is a small local web server (127.0.0.1:6670) serving a single dashboard;
it renders in a browser you already have open, which is why the shield stays
tiny in RAM. A legacy native window is still available behind a cargo feature
(`cargo run --release --features gui --bin shield667-gui`).

Some actions need elevated rights: `hosts enable/disable`, the panic switch and
Windows firewall rules require admin/root.

### Browser Shield on Windows

For a manual CLI installation without the desktop installer, close the foreground shield or run `shield667 stop` for a
background instance. Start `shield667.exe run` **as administrator** under your
usual account. Opening the executable again only reconnects to an existing
dashboard. The CLI login task runs without elevation. The desktop installer creates a highest-privilege task instead. Do not mix the two installation methods.

Check the dashboard or run `shield667 status` in another terminal. The command
reports the dashboard's monitoring mode. It cannot see a standalone
`shield667 shield <browser>` session.

- **Canlı koruma** means the guard verified that a test read appeared in the
  Windows Security log (event 4663) and has live coverage for its targets.
- **Sınırlı koruma** includes the reason, such as missing administrator
  rights. The guard checks uncovered files every two seconds with Restart
  Manager. A quick read and close can fall between checks.

Live setup changes Windows file auditing and audit entries on monitored paths.
Run `shield667 uninstall` as administrator after closing the shield to restore
the saved settings. This also removes auto-start and the scan context menu.

**Limits.** Windows reports reads after they happen. Data may already have left
the computer before containment. Code injected into a trusted browser can
evade detection, and malware with administrator rights can bypass the guard.
The local dashboard and its status are accessible to local programs. They
cannot establish that a compromised machine is safe.

### Browser Shield on macOS

Run it with `sudo` for full protection:

```sh
sudo shield667 shield "Zen Browser" --arm
```

As root it subscribes to Endpoint Security file events through Apple's
`eslogger` (macOS 13+), so every open, clone, copy, hard link or rename of a
secret file (and its `-wal`/`-shm`/`-journal` companions) is seen as it
happens, including a copy that takes a few milliseconds. On startup it opens a
secret file itself and waits for that event to come back, which proves the
pipeline works; if it does not, it says why and falls back to polling.

- **Full Disk Access is required** for the app you start it from (Terminal,
  iTerm, …): System Settings → Privacy & Security → Full Disk Access.
- **Without sudo** it polls `lsof` every 2 s. That only catches a reader that
  keeps a file open across a poll; in testing a 5 s reader was caught 3/3
  times and a `cat` of the file 0/30 times.
- **Trust is by code signature.** A process counts as the browser only if it
  runs code signed with the vendor's Apple Team ID (checked with `codesign`
  against the running process), not because of its name or folder. Pinned:
  Chrome `EQHXZ8M8AV`, Firefox `43AQ936H96`, Zen `9V5K9TP787`; Edge, Brave,
  Vivaldi and Opera take theirs from the installed app. SIP-protected OS
  daemons (Spotlight, Time Machine, XProtect) are also trusted.

Limits: the access is reported, not blocked (blocking needs Apple's Endpoint
Security entitlement), so a stealer that reads and exits within milliseconds
is alerted on but is gone before it can be frozen. eslogger reports every file
open on the system, which costs some CPU while the shield runs (about 2% of
one core in a 35 s test on an otherwise quiet machine).

#### Always on at boot (macOS)

```sh
sudo "$(which shield667)" install
```

This installs:

- **`com.667shield.guard`**, a root LaunchDaemon running `shield667 guard`:
  the live Browser Shield for every browser with saved secrets, armed, from
  boot. Its events go to `/Library/Logs/667shield-guard.log`, and alerts pop
  up in the session of whoever is logged in at the screen.
- **`com.667shield.agent`**, a LaunchAgent for the installing user: the usual
  background resident (dashboard, watchdog, clipboard guard) at login. It
  leaves Browser Shield to the root guard.

Both run a root-owned copy of the binary at
`/Library/PrivilegedHelperTools/667shield`, so nothing running as the user
can swap the program that runs as root. Re-run `install` to deploy a new
build. Give that copy Full Disk Access (System Settings → Privacy & Security
→ Full Disk Access → + → Cmd+Shift+G → the path above), then restart the
guard with `sudo launchctl kickstart -k system/com.667shield.guard`. A new
build may need the permission again. `shield667 status` shows whether the
guard is live or polling. `sudo shield667 uninstall` removes everything.

Armed means a false positive gets frozen too. Third-party backup or antivirus
tools that read every file are not trusted. If one stops responding,
`shield667 resume <pid>` unfreezes it.

### Windows builds (CI)

[`.github/workflows/windows-build.yml`](.github/workflows/windows-build.yml)
builds the Windows exe on a `windows-latest` runner for every push to `main`
and every pull request: it runs `cargo test`, `cargo clippy --all-targets -- -D
warnings` and `cargo build --release`.

- **Latest build:** open the [Actions tab](https://github.com/revo667/667-shield/actions/workflows/windows-build.yml),
  pick a green run and download the `shield667-windows-x86_64` artifact
  (needs a GitHub login; artifacts expire after 90 days).
- **Releases:** pushing a `v*` tag (e.g. `git tag v0.1.0 && git push origin
  v0.1.0`) also attaches `shield667-<tag>-windows-x86_64.zip` to the
  [GitHub Release](https://github.com/revo667/667-shield/releases) for that tag.

Both contain `shield667.exe` with `vendor/goodbyedpi/` next to it. Keep that
layout when you unpack: the exe finds the DPI-bypass engine through
`vendor/goodbyedpi` beside itself. Double-click `shield667.exe` to start
protection and open the dashboard, as described above.

## Platform status

| Capability | macOS / Linux | Windows |
|------------|---------------|---------|
| Browser detection, inspector, scanner, clipper, watchdog, webhook, hosts | ✅ | ✅ |
| Browser Shield open-handle detection | ✅ macOS as root: live (Endpoint Security via `eslogger`); otherwise 2 s `lsof` polling | Live Security log events with administrator rights and a successful self-test, otherwise 2 s polling (Restart Manager) |
| Browser Shield trust by code signature | ✅ macOS (`codesign`, Team ID); Linux: name + install folder | ✅ install folder + Authenticode signer (Zen: install folder only) |
| Process freeze/resume | ✅ (SIGSTOP/CONT) | ✅ (`NtSuspendProcess`/`NtResumeProcess`) |
| Panic network/DNS/session-lock | ✅ | ✅ |
| Firewall C2 port block | ⏳ pf/nftables module planned | ✅ (`netsh`) |
| DPI bypass (Discord/Roblox/Wattpad) | — (not applicable) | ✅ (GoodbyeDPI + WinDivert, needs admin) |

"⏳ planned" items return a clear error rather than pretending to act.

## Low-RAM design

- One shared `sysinfo::System` reused across scans, refreshing only process
  names and exe paths (no per-process CPU/memory/disk sampling); bounded (5k)
  ring-buffer log.
- Guards poll on intervals (watchdog 1 s, shield/clipper ~0.4–2 s) rather than
  hooking everything; no continuous full-disk scanning.
- Files are inspected and scanned in 64 KB chunks, so memory stays flat no
  matter how large the file is.
- The dashboard poll is cheap: slow status (process scan, registry, hosts) is
  cached and re-read only after a change or every 10 s, only the newest 300
  log lines are sent, and polling pauses while the tab is hidden.
- The UI renders in your existing browser via a tiny local server, so the
  shield process holds ~15 MB resident instead of bundling a GUI runtime.
- The legacy native window is behind the `gui` cargo feature; the default build
  pulls no desktop-GUI crates.

## Signatures

`src/signatures/default.json` is the embedded baseline (C2 domains, ports,
stealer process indicators). It is a starting point, not an exhaustive
blocklist, and can be extended/overridden with a runtime JSON file.

## Tests

`cargo test` — 84 unit tests cover the pure logic (entropy, hashing, IOC
extraction, hosts-file editing and factory reset, clipper state machine, lsof
parsing, browser file selection and legitimate-process checks, code-signature trust, eslogger event parsing, deception
revert bookkeeping, session-lock permissions, UI request gating, DPI vendor
resolution). Network-dependent tests are `#[ignore]`d.

## Credits & thanks

The DPI-bypass feature stands entirely on other people's open-source work, and
we're grateful for it:

- **[GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI)** by **ValdikSS**
  (Apache-2.0) — the DPI-circumvention engine. Its binaries (and the bundled
  **WinDivert** driver by Basil00, LGPLv3/GPLv3) are vendored unmodified under
  [`vendor/goodbyedpi/`](vendor/goodbyedpi/VENDOR.md).
- **[SplitWire-Turkey](https://github.com/cagritaskn/SplitWire-Turkey)** by
  **cagritaskn** (MIT) — the Turkey-focused restriction-bypass tool that
  inspired this feature and its Discord/Roblox/Wattpad default list.

Teşekkürler **ValdikSS** ve **cagritaskn** — lütfen asıl projelerini de
destekleyin. Full upstream licenses are kept in `vendor/goodbyedpi/licenses/`.
