//! Detect browsers installed on this machine and locate the files that
//! infostealers target: the cookie, saved-password and encryption-key stores.
//!
//! Only browsers whose on-disk profile actually exists are reported — those are
//! the ones that have secrets worth protecting.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Family {
    /// Chromium-based (Chrome, Edge, Brave, Opera, Vivaldi…): SQLite cookie/
    /// Login Data stores plus a `Local State` holding the encryption key.
    Chromium,
    /// Gecko-based (Firefox): cookies.sqlite / logins.json / key4.db per profile.
    Gecko,
    /// A desktop app keeping a login token on disk (Discord).
    App,
}

/// A browser found installed on this machine.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Installed {
    /// Display name, e.g. "Google Chrome".
    pub name: String,
    pub family: Family,
    /// Process-name stems used to recognise this browser's own processes
    /// (lowercase, no extension), e.g. ["chrome"].
    pub process_stems: Vec<String>,
    /// The sensitive files a stealer would read. Only existing paths are kept.
    pub secret_files: Vec<PathBuf>,
    /// macOS: Apple Team IDs whose signed code *is* this browser (main app and
    /// helpers). Browser Shield trusts a process by its signature, not by its
    /// name or folder. Empty elsewhere, or if the signer could not be learned.
    #[serde(default)]
    pub team_ids: Vec<String>,
}

impl Installed {
    pub fn has_secrets(&self) -> bool {
        !self.secret_files.is_empty()
    }
}

struct Candidate {
    name: &'static str,
    family: Family,
    stems: &'static [&'static str],
    /// Profile/user-data directory, relative to a base dir chosen per platform.
    chromium_user_data: Option<PathBuf>,
    gecko_profiles_dir: Option<PathBuf>,
}

#[cfg(not(windows))]
fn home() -> Option<PathBuf> {
    // As root (sudo, or the macOS guard daemon) the secrets to guard are still
    // the user's, not root's.
    crate::platform::guarded_user_home().or_else(|| std::env::var_os("HOME").map(PathBuf::from))
}

/// Apple Team IDs that sign each browser's code. Pinned where read from the
/// vendor's notarized build (`codesign -dv`); otherwise learned from the
/// installed app bundle, so only code from that same vendor is trusted.
#[cfg(target_os = "macos")]
fn mac_team_ids(name: &str) -> Vec<String> {
    let pinned: &[&str] = match name {
        "Google Chrome" => &["EQHXZ8M8AV"],
        "Mozilla Firefox" => &["43AQ936H96"],
        "Zen Browser" => &["9V5K9TP787"],
        _ => &[],
    };
    if !pinned.is_empty() {
        return pinned.iter().map(|s| s.to_string()).collect();
    }
    let bundle = match name {
        "Microsoft Edge" => "Microsoft Edge.app",
        "Brave" => "Brave Browser.app",
        "Vivaldi" => "Vivaldi.app",
        "Opera" => "Opera.app",
        _ => return Vec::new(),
    };
    let mut roots = vec![PathBuf::from("/Applications")];
    roots.extend(home().map(|h| h.join("Applications")));
    roots
        .iter()
        .map(|r| r.join(bundle))
        .filter(|b| b.exists())
        .find_map(|b| crate::codesign::bundle_team_id(&b))
        .into_iter()
        .collect()
}

#[cfg(windows)]
fn env_dir(key: &str) -> Option<PathBuf> {
    std::env::var_os(key).map(PathBuf::from)
}

/// Build the platform candidate list.
fn candidates() -> Vec<Candidate> {
    let mut v = Vec::new();

    #[cfg(windows)]
    {
        let local = env_dir("LOCALAPPDATA");
        let roaming = env_dir("APPDATA");
        let chromium = |sub: &str| local.as_ref().map(|b| b.join(sub));
        v.push(Candidate { name: "Google Chrome", family: Family::Chromium, stems: &["chrome"], chromium_user_data: chromium(r"Google\Chrome\User Data"), gecko_profiles_dir: None });
        v.push(Candidate { name: "Microsoft Edge", family: Family::Chromium, stems: &["msedge", "edge"], chromium_user_data: chromium(r"Microsoft\Edge\User Data"), gecko_profiles_dir: None });
        v.push(Candidate { name: "Brave", family: Family::Chromium, stems: &["brave"], chromium_user_data: chromium(r"BraveSoftware\Brave-Browser\User Data"), gecko_profiles_dir: None });
        v.push(Candidate { name: "Vivaldi", family: Family::Chromium, stems: &["vivaldi"], chromium_user_data: chromium(r"Vivaldi\User Data"), gecko_profiles_dir: None });
        v.push(Candidate { name: "Opera", family: Family::Chromium, stems: &["opera"], chromium_user_data: roaming.as_ref().map(|b| b.join(r"Opera Software\Opera Stable")), gecko_profiles_dir: None });
        v.push(Candidate { name: "Opera GX", family: Family::Chromium, stems: &["opera", "opera_gx"], chromium_user_data: roaming.as_ref().map(|b| b.join(r"Opera Software\Opera GX Stable")), gecko_profiles_dir: None });
        v.push(Candidate { name: "Mozilla Firefox", family: Family::Gecko, stems: &["firefox"], chromium_user_data: None, gecko_profiles_dir: roaming.as_ref().map(|b| b.join(r"Mozilla\Firefox\Profiles")) });
        v.push(Candidate { name: "Zen Browser", family: Family::Gecko, stems: &["zen"], chromium_user_data: None, gecko_profiles_dir: roaming.as_ref().map(|b| b.join(r"zen\Profiles")) });
        // Discord is Electron: `chromium_user_data` is its data dir.
        let app = |sub: &str| roaming.as_ref().map(|b| b.join(sub));
        v.push(Candidate { name: "Discord", family: Family::App, stems: &["discord"], chromium_user_data: app("discord"), gecko_profiles_dir: None });
        v.push(Candidate { name: "Discord PTB", family: Family::App, stems: &["discordptb"], chromium_user_data: app("discordptb"), gecko_profiles_dir: None });
        v.push(Candidate { name: "Discord Canary", family: Family::App, stems: &["discordcanary"], chromium_user_data: app("discordcanary"), gecko_profiles_dir: None });
    }

    #[cfg(target_os = "macos")]
    {
        let as_ = home().map(|h| h.join("Library/Application Support"));
        let cu = |sub: &str| as_.as_ref().map(|b| b.join(sub));
        v.push(Candidate { name: "Google Chrome", family: Family::Chromium, stems: &["google chrome", "chrome"], chromium_user_data: cu("Google/Chrome"), gecko_profiles_dir: None });
        v.push(Candidate { name: "Microsoft Edge", family: Family::Chromium, stems: &["microsoft edge", "edge"], chromium_user_data: cu("Microsoft Edge"), gecko_profiles_dir: None });
        v.push(Candidate { name: "Brave", family: Family::Chromium, stems: &["brave browser", "brave"], chromium_user_data: cu("BraveSoftware/Brave-Browser"), gecko_profiles_dir: None });
        v.push(Candidate { name: "Vivaldi", family: Family::Chromium, stems: &["vivaldi"], chromium_user_data: cu("Vivaldi"), gecko_profiles_dir: None });
        v.push(Candidate { name: "Opera", family: Family::Chromium, stems: &["opera"], chromium_user_data: cu("com.operasoftware.Opera"), gecko_profiles_dir: None });
        v.push(Candidate { name: "Mozilla Firefox", family: Family::Gecko, stems: &["firefox"], chromium_user_data: None, gecko_profiles_dir: cu("Firefox/Profiles") });
        // Zen is Firefox-based: same Gecko profile files. Its processes are
        // `zen` and `Zen GPU Helper` inside /Applications/Zen.app.
        v.push(Candidate { name: "Zen Browser", family: Family::Gecko, stems: &["zen"], chromium_user_data: None, gecko_profiles_dir: cu("zen/Profiles") });
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let cfg = home().map(|h| h.join(".config"));
        let cu = |sub: &str| cfg.as_ref().map(|b| b.join(sub));
        v.push(Candidate { name: "Google Chrome", family: Family::Chromium, stems: &["chrome"], chromium_user_data: cu("google-chrome"), gecko_profiles_dir: None });
        v.push(Candidate { name: "Chromium", family: Family::Chromium, stems: &["chromium"], chromium_user_data: cu("chromium"), gecko_profiles_dir: None });
        v.push(Candidate { name: "Brave", family: Family::Chromium, stems: &["brave"], chromium_user_data: cu("BraveSoftware/Brave-Browser"), gecko_profiles_dir: None });
        v.push(Candidate { name: "Mozilla Firefox", family: Family::Gecko, stems: &["firefox"], chromium_user_data: None, gecko_profiles_dir: home().map(|h| h.join(".mozilla/firefox")) });
        v.push(Candidate { name: "Zen Browser", family: Family::Gecko, stems: &["zen"], chromium_user_data: None, gecko_profiles_dir: home().map(|h| h.join(".zen")) });
    }

    v
}

/// The real data folders of the Chromium-based programs, installed or not.
#[cfg(windows)]
pub fn user_data_dirs() -> Vec<PathBuf> {
    candidates().into_iter().filter_map(|c| c.chromium_user_data).collect()
}

/// Chromium secret files across all profiles of a user-data dir. A profile is a
/// direct child directory (`Default`, `Profile 1`, …) or, as in Opera, the
/// user-data dir itself.
fn chromium_secret_files(user_data: &Path) -> Vec<PathBuf> {
    let mut profiles = vec![user_data.to_path_buf()];
    if let Ok(rd) = std::fs::read_dir(user_data) {
        profiles.extend(rd.flatten().map(|e| e.path()).filter(|p| p.is_dir()));
    }
    let mut files = vec![user_data.join("Local State")]; // AES key (DPAPI/Keychain wrapped)
    for p in profiles {
        files.extend([
            p.join("Network/Cookies"),        // newer Chromium
            p.join("Cookies"),                // older Chromium
            p.join("Login Data"),             // saved passwords
            p.join("Login Data For Account"), // passwords synced to the account
            p.join("Web Data"),               // autofill, cards
        ]);
    }
    files.retain(|f| f.exists());
    // A root profile's `Network/Cookies` is also found as child `Network`'s `Cookies`.
    files.sort();
    files.dedup();
    files
}

/// Discord's token stores: the LevelDB behind its Local Storage, and the
/// `Local State` key that decrypts the tokens in it.
#[cfg_attr(not(windows), allow(dead_code))]
fn discord_secret_files(root: &Path) -> Vec<PathBuf> {
    let mut files = vec![root.join("Local State")];
    files.retain(|f| f.exists());
    if let Ok(rd) = std::fs::read_dir(root.join("Local Storage/leveldb")) {
        files.extend(
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|x| x == "ldb" || x == "log")),
        );
    }
    files
}

/// Gecko secret files across all profiles under the profiles dir.
fn gecko_secret_files(profiles: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    if let Ok(rd) = std::fs::read_dir(profiles) {
        for entry in rd.flatten() {
            let prof = entry.path();
            if !prof.is_dir() {
                continue;
            }
            for name in ["cookies.sqlite", "logins.json", "key4.db"] {
                let f = prof.join(name);
                if f.exists() {
                    files.push(f);
                }
            }
        }
    }
    files
}

/// Detect installed browsers that have an on-disk profile with secrets.
pub fn detect_installed() -> Vec<Installed> {
    let mut out = Vec::new();
    for c in candidates() {
        let secret_files = match c.family {
            Family::Chromium => c.chromium_user_data.as_deref().map(chromium_secret_files).unwrap_or_default(),
            Family::Gecko => c.gecko_profiles_dir.as_deref().map(gecko_secret_files).unwrap_or_default(),
            Family::App => c.chromium_user_data.as_deref().map(discord_secret_files).unwrap_or_default(),
        };
        if secret_files.is_empty() {
            continue; // not installed, or no profile/secrets yet
        }
        #[cfg(target_os = "macos")]
        let team_ids = mac_team_ids(c.name);
        #[cfg(not(target_os = "macos"))]
        let team_ids = Vec::new();
        out.push(Installed {
            name: c.name.to_string(),
            family: c.family,
            process_stems: c.stems.iter().map(|s| s.to_string()).collect(),
            secret_files,
            team_ids,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detection_runs_without_panic() {
        // On a dev box this may be empty or not; just assert structural validity.
        for b in detect_installed() {
            assert!(!b.name.is_empty());
            assert!(!b.process_stems.is_empty());
            assert!(b.has_secrets());
        }
    }

    #[test]
    fn chromium_files_filtered_to_existing() {
        let dir = tempfile::tempdir().unwrap();
        let ud = dir.path().to_path_buf();
        std::fs::create_dir_all(ud.join("Default/Network")).unwrap();
        std::fs::write(ud.join("Local State"), b"{}").unwrap();
        std::fs::write(ud.join("Default/Network/Cookies"), b"x").unwrap();
        std::fs::write(ud.join("Default/Login Data"), b"x").unwrap();

        let files = chromium_secret_files(&ud);
        assert!(files.iter().any(|f| f.ends_with("Local State")));
        assert!(files.iter().any(|f| f.ends_with("Cookies")));
        assert!(files.iter().any(|f| f.ends_with("Login Data")));
        // "Web Data" was never created, so it must be absent.
        assert!(!files.iter().any(|f| f.ends_with("Web Data")));
    }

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
    fn root_profile_cookies_are_listed_once() {
        // The root's `Network` child itself holds a `Cookies` file.
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("Network")).unwrap();
        std::fs::write(d.path().join("Network/Cookies"), b"x").unwrap();
        assert_eq!(chromium_secret_files(d.path()), [d.path().join("Network/Cookies")]);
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

    #[test]
    fn discord_leveldb_bookkeeping_is_not_a_secret() {
        let d = tempfile::tempdir().unwrap();
        let db = d.path().join("Local Storage/leveldb");
        std::fs::create_dir_all(&db).unwrap();
        for name in ["CURRENT", "LOCK", "LOG", "MANIFEST-000001"] {
            std::fs::write(db.join(name), b"x").unwrap();
        }
        assert!(discord_secret_files(d.path()).is_empty());
    }
}
