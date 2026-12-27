//! Windows code-signature checks through `WinVerifyTrust`.
//!
//! Browser Shield trusts a Windows browser because of *who signed the file it
//! runs*: a folder under `%LOCALAPPDATA%` is writable by any program the user
//! starts, but nobody can sign as "Discord Inc." without Discord's key.
//!
//! The organization is read from the very signature that was just verified,
//! never from a separate parse of the file. The check shows no UI and fetches
//! nothing from the network, so it cannot stall the guard; the price is that a
//! revoked certificate is not noticed.

use std::path::Path;
use windows_sys::Win32::Security::Cryptography::{
    szOID_ORGANIZATION_NAME, CertFreeCertificateChain, CertGetCertificateChain, CertGetNameStringW, CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL,
    CERT_CHAIN_PARA, CERT_CONTEXT, CERT_NAME_ATTR_TYPE, CERT_TRUST_IS_NOT_SIGNATURE_VALID, CERT_TRUST_IS_PARTIAL_CHAIN,
    CERT_TRUST_IS_UNTRUSTED_ROOT, HCERTCHAINENGINE,
};
use windows_sys::Win32::Security::WinTrust::{
    WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
    CRYPT_PROVIDER_SGNR, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_DISABLE_MD2_MD4, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE,
    WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};

/// `HCCE_LOCAL_MACHINE`: build chains from the machine's root certificates
/// only, leaving out the current user's.
const MACHINE_ENGINE: HCERTCHAINENGINE = 1 as HCERTCHAINENGINE;

/// The organization (`O=`) that signed `exe`, if Windows accepts the signature
/// embedded in the file. `None` for an unsigned, altered or unreadable file.
pub fn signer_org(exe: &Path) -> Option<String> {
    use std::os::windows::ffi::OsStrExt;
    let path: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: path.as_ptr(),
        ..Default::default()
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_DISABLE_MD2_MD4,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: `path`, `file` and `data` outlive both calls. The signer data
    // belongs to the state handle, so it is read before that is closed, and
    // the handle is closed whatever the outcome.
    unsafe {
        let window = std::ptr::null_mut();
        let accepted = WinVerifyTrust(window, &mut action, (&raw mut data).cast()) == 0;
        let org = if accepted { verified_org(&data) } else { None };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(window, &mut action, (&raw mut data).cast());
        org
    }
}

/// The leaf certificate's organization out of a finished verification.
///
/// # Safety
/// `data` must hold the open state handle of a successful `WinVerifyTrust`.
unsafe fn verified_org(data: &WINTRUST_DATA) -> Option<String> {
    let provider = WTHelperProvDataFromStateData(data.hWVTStateData);
    if provider.is_null() {
        return None;
    }
    let signer = WTHelperGetProvSignerFromChain(provider, 0, 0, 0);
    if signer.is_null() {
        return None;
    }
    let leaf = WTHelperGetProvCertFromChain(signer, 0).as_ref()?.pCert;
    if leaf.is_null() || !machine_trusts(leaf, &*signer) {
        return None;
    }
    organization(leaf)
}

/// Does the certificate lead to a root trusted by the whole machine?
/// `WinVerifyTrust` also accepts the current user's own roots, and a stealer
/// running as that user could add one and sign itself as any vendor.
///
/// # Safety
/// `leaf` must be a valid certificate belonging to `signer`.
unsafe fn machine_trusts(leaf: *const CERT_CONTEXT, signer: &CRYPT_PROVIDER_SGNR) -> bool {
    let para = CERT_CHAIN_PARA { cbSize: size_of::<CERT_CHAIN_PARA>() as u32, ..Default::default() };
    let mut chain = std::ptr::null_mut();
    let built = CertGetCertificateChain(
        MACHINE_ENGINE,
        leaf,
        &signer.sftVerifyAsOf,
        (*leaf).hCertStore, // the intermediates shipped in the signature
        &para,
        CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL,
        std::ptr::null(),
        &mut chain,
    );
    if built == 0 || chain.is_null() {
        return false;
    }
    // Dates and usage were already settled by `WinVerifyTrust`.
    let broken = CERT_TRUST_IS_UNTRUSTED_ROOT | CERT_TRUST_IS_PARTIAL_CHAIN | CERT_TRUST_IS_NOT_SIGNATURE_VALID;
    let trusted = (*chain).TrustStatus.dwErrorStatus & broken == 0;
    CertFreeCertificateChain(chain);
    trusted
}

/// # Safety
/// `cert` must be a valid certificate.
unsafe fn organization(cert: *const CERT_CONTEXT) -> Option<String> {
    let mut buf = [0u16; 256];
    let oid = szOID_ORGANIZATION_NAME.cast();
    // The returned length counts the terminating NUL; 1 means "no such field".
    let len = CertGetNameStringW(cert, CERT_NAME_ATTR_TYPE, 0, oid, buf.as_mut_ptr(), buf.len() as u32) as usize;
    if len <= 1 {
        return None;
    }
    String::from_utf16(&buf[..len - 1]).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browser_shield::{Trust, WinDirs};
    use std::path::PathBuf;

    /// Written past the test harness's capture, so a CI log shows which
    /// browsers were really checked.
    fn note(text: &str) {
        use std::io::Write;
        let _ = writeln!(std::io::stderr(), "{text}");
    }

    /// Where the installer put `sub`, or `None` (with a note) if it is absent.
    fn installed(sub: &str) -> Option<PathBuf> {
        let dirs = WinDirs::current();
        let found = [&dirs.program_files, &dirs.program_files_x86, &dirs.local_app_data]
            .iter()
            .filter(|base| !base.is_empty())
            .map(|base| Path::new(base).join(sub))
            .find(|exe| exe.exists());
        if found.is_none() {
            note(&format!("SKIPPED: {sub} is not installed on this machine"));
        }
        found
    }

    #[track_caller]
    fn check_browser(sub: &str, org: &str) {
        let Some(exe) = installed(sub) else { return };
        note(&format!("checking the signature of {}", exe.display()));
        assert_eq!(signer_org(&exe).as_deref(), Some(org), "{}", exe.display());
        // The whole path from a process to a verdict, twice to use the cache.
        let mut trust = Trust::with_peers(&nothing(), &[]);
        assert!(trust.is_trusted(7, "x", Some(&exe)));
        assert!(trust.is_trusted(7, "x", Some(&exe)));

        // The same file with one byte changed is no longer signed by anyone.
        let dir = tempfile::tempdir().unwrap();
        let altered = dir.path().join("altered.exe");
        let mut bytes = std::fs::read(&exe).unwrap();
        let middle = bytes.len() / 2;
        bytes[middle] ^= 0xff;
        std::fs::write(&altered, bytes).unwrap();
        assert_eq!(signer_org(&altered), None);
    }

    fn nothing() -> crate::browsers::Installed {
        crate::browsers::Installed {
            name: "none".into(),
            family: crate::browsers::Family::App,
            process_stems: vec![],
            secret_files: vec![],
            team_ids: vec![],
        }
    }

    #[test]
    fn chrome_is_signed_by_google() {
        check_browser(r"Google\Chrome\Application\chrome.exe", "Google LLC");
    }

    #[test]
    fn edge_is_signed_by_microsoft() {
        check_browser(r"Microsoft\Edge\Application\msedge.exe", "Microsoft Corporation");
    }

    #[test]
    fn firefox_is_signed_by_mozilla() {
        check_browser(r"Mozilla Firefox\firefox.exe", "Mozilla Corporation");
    }

    #[test]
    fn other_vendors_sign_with_the_expected_names() {
        check_browser(r"BraveSoftware\Brave-Browser\Application\brave.exe", "Brave Software, Inc.");
        check_browser(r"Vivaldi\Application\vivaldi.exe", "Vivaldi Technologies AS");
        check_browser(r"Programs\Opera\opera.exe", "Opera Norway AS");
        check_browser(r"Discord\Update.exe", "Discord Inc.");
    }

    #[test]
    fn unsigned_and_missing_files_have_no_signer() {
        assert_eq!(signer_org(&std::env::current_exe().unwrap()), None);
        assert_eq!(signer_org(Path::new(r"C:\no\such\file.exe")), None);
    }
}
