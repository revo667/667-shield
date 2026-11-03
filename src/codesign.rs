//! macOS code-signature checks, driven through the system `codesign` tool.
//!
//! Browser Shield trusts a process because of *who signed the code it is
//! running*, not because of its name or folder: anyone who can write to
//! /Applications (every admin user, no password needed) can drop a binary
//! called "zen" or "Google Chrome Helper" there, but nobody can produce code
//! that satisfies "anchored at Apple, issued to Mozilla's Team ID" without
//! Mozilla's signing key.
//!
//! The check runs against the *running process* (`codesign --verify <pid>`),
//! so it reflects the kernel's dynamic validity status of the code actually in
//! memory, not a file on disk that could have been swapped after launch.

use std::path::Path;
use std::process::{Command, Stdio};

/// An Apple Team ID is exactly ten upper-case letters or digits. Anything else
/// is rejected before it can be spliced into a requirement string.
pub fn is_team_id(s: &str) -> bool {
    s.len() == 10 && s.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

/// Code requirement satisfied only by code signed with an Apple-issued
/// certificate (Developer ID / App Store) belonging to one of `team_ids`.
/// `None` if no valid Team ID is given (there would be nothing to trust).
pub fn team_requirement(team_ids: &[String]) -> Option<String> {
    let clauses: Vec<String> = team_ids
        .iter()
        .filter(|t| is_team_id(t))
        .map(|t| format!("certificate leaf[subject.OU] = \"{t}\""))
        .collect();
    if clauses.is_empty() {
        return None;
    }
    Some(format!("anchor apple generic and ({})", clauses.join(" or ")))
}

/// Is the process `pid` running code validly signed by one of `team_ids`?
/// A process that has already exited, or any `codesign` failure, is `false`.
pub fn running_signed_by(pid: u32, team_ids: &[String]) -> bool {
    let Some(req) = team_requirement(team_ids) else { return false };
    Command::new("/usr/bin/codesign")
        .arg("--verify")
        .arg(format!("-R={req}"))
        .arg(pid.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// The Team ID an installed app bundle is signed with (`None` if unsigned,
/// ad-hoc signed, or missing).
pub fn bundle_team_id(bundle: &Path) -> Option<String> {
    let out = Command::new("/usr/bin/codesign")
        .args(["-d", "--verbose=2"])
        .arg(bundle)
        .stdin(Stdio::null())
        .output()
        .ok()?;
    // codesign prints the signature details on stderr.
    parse_team_id(&String::from_utf8_lossy(&out.stderr))
}

/// Pull `TeamIdentifier=XXXXXXXXXX` out of `codesign -d` output.
fn parse_team_id(output: &str) -> Option<String> {
    output
        .lines()
        .find_map(|l| l.strip_prefix("TeamIdentifier="))
        .map(str::trim)
        .filter(|t| is_team_id(t))
        .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn team_id_shape_is_enforced() {
        assert!(is_team_id("9V5K9TP787"));
        assert!(!is_team_id("not set"));
        assert!(!is_team_id("9v5k9tp787"));
        assert!(!is_team_id("ABC\" or 1"));
        assert!(!is_team_id("ABCDEFGHIJK"));
    }

    #[test]
    fn requirement_lists_only_valid_team_ids() {
        let req = team_requirement(&["43AQ936H96".into(), "bad\"id".into(), "9V5K9TP787".into()]).unwrap();
        assert_eq!(
            req,
            "anchor apple generic and (certificate leaf[subject.OU] = \"43AQ936H96\" \
             or certificate leaf[subject.OU] = \"9V5K9TP787\")"
        );
        assert!(team_requirement(&[]).is_none());
        assert!(team_requirement(&["nope".into()]).is_none());
    }

    #[test]
    fn parses_codesign_display_output() {
        let out = "Executable=/Applications/Zen.app/Contents/MacOS/zen\n\
                   Identifier=app.zen-browser.zen\n\
                   TeamIdentifier=9V5K9TP787\n";
        assert_eq!(parse_team_id(out).as_deref(), Some("9V5K9TP787"));
        assert_eq!(parse_team_id("TeamIdentifier=not set\n"), None);
    }

    #[test]
    fn unsigned_test_process_is_not_a_browser() {
        // The test binary is ad-hoc signed, so it can never match a vendor team.
        assert!(!running_signed_by(std::process::id(), &["9V5K9TP787".into()]));
    }
}
