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
//!
//! What is checked is the file on disk, not the running image: a program could
//! swap its file for a genuine one after starting.

use crate::browser_shield::Signature;
use std::path::Path;
use windows_sys::core::HRESULT;
use windows_sys::Win32::Foundation::{
    GetLastError, SetLastError, CERT_E_CHAINING, CERT_E_CN_NO_MATCH, CERT_E_CRITICAL, CERT_E_EXPIRED, CERT_E_INVALID_NAME,
    CERT_E_INVALID_POLICY, CERT_E_ISSUERCHAINING, CERT_E_MALFORMED, CERT_E_PATHLENCONST, CERT_E_PURPOSE, CERT_E_REVOKED,
    CERT_E_ROLE, CERT_E_UNTRUSTEDCA, CERT_E_UNTRUSTEDROOT, CERT_E_UNTRUSTEDTESTROOT, CERT_E_VALIDITYPERIODNESTING,
    CERT_E_WRONG_USAGE, CRYPT_E_REVOKED, CRYPT_E_SECURITY_SETTINGS, ERROR_COMMITMENT_LIMIT, ERROR_LOCK_VIOLATION,
    ERROR_NOT_ENOUGH_MEMORY, ERROR_NO_SYSTEM_RESOURCES, ERROR_OUTOFMEMORY, ERROR_RESOURCE_DATA_NOT_FOUND,
    ERROR_RESOURCE_LANG_NOT_FOUND, ERROR_RESOURCE_NAME_NOT_FOUND, ERROR_RESOURCE_TYPE_NOT_FOUND, ERROR_SHARING_VIOLATION,
    TRUST_E_BAD_DIGEST, TRUST_E_BASIC_CONSTRAINTS, TRUST_E_CERT_SIGNATURE, TRUST_E_COUNTER_SIGNER,
    TRUST_E_EXPLICIT_DISTRUST, TRUST_E_FINANCIAL_CRITERIA, TRUST_E_MALFORMED_SIGNATURE, TRUST_E_NOSIGNATURE,
    TRUST_E_NO_SIGNER_CERT, TRUST_E_SUBJECT_FORM_UNKNOWN, TRUST_E_SUBJECT_NOT_TRUSTED, TRUST_E_TIME_STAMP,
};
use windows_sys::Win32::Security::Cryptography::{
    szOID_ORGANIZATION_NAME, CertFreeCertificateChain, CertGetCertificateChain, CertGetNameStringW, CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL,
    CERT_CHAIN_PARA, CERT_CONTEXT, CERT_NAME_ATTR_TYPE, CERT_TRUST_IS_NOT_SIGNATURE_VALID, CERT_TRUST_IS_PARTIAL_CHAIN,
    CERT_TRUST_IS_UNTRUSTED_ROOT, HCERTCHAINENGINE,
};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileVersionInfoExW, GetFileVersionInfoSizeExW, VerQueryValueW, FILE_SHARE_READ, FILE_VER_GET_NEUTRAL,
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

/// The outcome of checking an executable's signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Check {
    /// Windows accepts the signature embedded in the file. The version fields
    /// are left empty if it is not by the expected organization.
    Signed(Signature),
    /// The file was read, and is unsigned, altered or signed by someone the
    /// machine does not trust.
    Unsigned,
    /// The check could not be completed just now (file missing or locked, an
    /// error inside Windows), which says nothing about who signed the file.
    Unchecked,
}

/// Windows failed to answer, as opposed to answering "no".
struct CouldNotCheck;

/// The organization (`O=`) that signed `exe`, if its signature is valid.
pub fn signer_org(exe: &Path) -> Option<String> {
    match check(exe, "") {
        Check::Signed(signature) => Some(signature.org),
        _ => None,
    }
}

/// Verify the signature embedded in `exe` and read what it vouches for. The
/// version data is only parsed if `org` signed the file, so that a stranger's
/// file cannot feed crafted data to the parser.
pub fn check(exe: &Path, org: &str) -> Check {
    use std::os::windows::{ffi::OsStrExt, fs::OpenOptionsExt, io::AsRawHandle};
    // While this handle is open nobody can write to, rename or delete the file,
    // so the signature and the version resource come from the same content.
    let Ok(open) = std::fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(exe) else {
        return Check::Unchecked;
    };
    let path: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: path.as_ptr(),
        hFile: open.as_raw_handle(),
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
    // SAFETY: `open`, `path`, `file` and `data` outlive both calls. The signer
    // data belongs to the state handle, so it is read before that is closed,
    // and the handle is closed whatever the outcome.
    let signer = unsafe {
        let window = std::ptr::null_mut();
        SetLastError(0);
        let status = WinVerifyTrust(window, &mut action, (&raw mut data).cast());
        let error = GetLastError();
        let signer = match status {
            0 => verified_org(&data),
            _ if is_negative(status, error) => Ok(None),
            _ => Err(CouldNotCheck),
        };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(window, &mut action, (&raw mut data).cast());
        signer
    };
    let signer = match signer {
        Ok(Some(signer)) => signer,
        Ok(None) => return Check::Unsigned,
        Err(CouldNotCheck) => return Check::Unchecked,
    };
    let (product, original_name) = if signer == org {
        match version_strings(&path) {
            Ok(strings) => strings,
            Err(CouldNotCheck) => return Check::Unchecked,
        }
    } else {
        Default::default()
    };
    Check::Signed(Signature { org: signer, product, original_name })
}

/// Is a failed `WinVerifyTrust` a verdict on the file? Any status not listed
/// is taken for trouble inside Windows and tried again. `error` is the last
/// error, which tells a file without a signature from one that Windows failed
/// to search.
fn is_negative(status: HRESULT, error: u32) -> bool {
    match status {
        TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN => !matches!(
            error,
            ERROR_NOT_ENOUGH_MEMORY
                | ERROR_OUTOFMEMORY
                | ERROR_SHARING_VIOLATION
                | ERROR_LOCK_VIOLATION
                | ERROR_NO_SYSTEM_RESOURCES
                | ERROR_COMMITMENT_LIMIT
        ),
        TRUST_E_BAD_DIGEST
        | TRUST_E_BASIC_CONSTRAINTS
        | TRUST_E_CERT_SIGNATURE
        | TRUST_E_COUNTER_SIGNER
        | TRUST_E_EXPLICIT_DISTRUST
        | TRUST_E_FINANCIAL_CRITERIA
        | TRUST_E_MALFORMED_SIGNATURE
        | TRUST_E_NO_SIGNER_CERT
        | TRUST_E_SUBJECT_NOT_TRUSTED
        | TRUST_E_TIME_STAMP
        | CERT_E_CHAINING
        | CERT_E_CN_NO_MATCH
        | CERT_E_CRITICAL
        | CERT_E_EXPIRED
        | CERT_E_INVALID_NAME
        | CERT_E_INVALID_POLICY
        | CERT_E_ISSUERCHAINING
        | CERT_E_MALFORMED
        | CERT_E_PATHLENCONST
        | CERT_E_PURPOSE
        | CERT_E_REVOKED
        | CERT_E_ROLE
        | CERT_E_UNTRUSTEDCA
        | CERT_E_UNTRUSTEDROOT
        | CERT_E_UNTRUSTEDTESTROOT
        | CERT_E_VALIDITYPERIODNESTING
        | CERT_E_WRONG_USAGE
        | CRYPT_E_REVOKED
        | CRYPT_E_SECURITY_SETTINGS => true,
        _ => false,
    }
}

/// `ProductName` and `OriginalFilename` of a file's version resource, empty
/// where missing. `path` must be NUL-terminated.
fn version_strings(path: &[u16]) -> Result<(String, String), CouldNotCheck> {
    // Neutral: read the file itself, never a translated `.mui` file beside it,
    // which the signature does not cover.
    const FLAGS: u32 = FILE_VER_GET_NEUTRAL;
    // SAFETY: `path` is NUL-terminated and `block` has the size asked for.
    unsafe {
        let size = GetFileVersionInfoSizeExW(FLAGS, path.as_ptr(), &mut 0);
        if size == 0 {
            return match GetLastError() {
                // The file simply has no version resource.
                ERROR_RESOURCE_DATA_NOT_FOUND
                | ERROR_RESOURCE_TYPE_NOT_FOUND
                | ERROR_RESOURCE_NAME_NOT_FOUND
                | ERROR_RESOURCE_LANG_NOT_FOUND => Ok(Default::default()),
                _ => Err(CouldNotCheck),
            };
        }
        let mut block = vec![0u32; (size as usize).div_ceil(4)]; // DWORD-aligned
        if GetFileVersionInfoExW(FLAGS, path.as_ptr(), 0, size, block.as_mut_ptr().cast()) == 0 {
            return Err(CouldNotCheck);
        }
        Ok(strings_in(&block))
    }
}

/// `ProductName` and `OriginalFilename` in a version resource, empty where
/// missing or malformed.
fn strings_in(block: &[u32]) -> (String, String) {
    // A value inside `block`. `VerQueryValueW` passes on the length the file
    // claims, in bytes or in UTF-16 units depending on the value.
    let query = |key: &str, unit: usize| -> Option<&[u16]> {
        let key: Vec<u16> = key.encode_utf16().chain(Some(0)).collect();
        let (mut value, mut len) = (std::ptr::null_mut(), 0u32);
        // SAFETY: `block` is a version resource and `key` is NUL-terminated.
        let found = unsafe { VerQueryValueW(block.as_ptr().cast(), key.as_ptr(), &mut value, &mut len) } != 0;
        found.then(|| units_in(block, value.cast(), len as usize / unit)).flatten()
    };
    // The first (language, code page) pair.
    let Some(&[language, codepage, ..]) = query(r"\VarFileInfo\Translation", 2) else { return Default::default() };
    let text = |name: &str| {
        let units = query(&format!(r"\StringFileInfo\{language:04x}{codepage:04x}\{name}"), 1).unwrap_or_default();
        let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
        String::from_utf16_lossy(&units[..end])
    };
    (text("ProductName"), text("OriginalFilename"))
}

/// The `len` UTF-16 units at `start`, cut off at the end of `block`. `None` if
/// `start` is misaligned or not inside `block`. Neither value is trusted.
fn units_in(block: &[u32], start: *const u16, len: usize) -> Option<&[u16]> {
    let offset = (start as usize).checked_sub(block.as_ptr() as usize)?;
    if offset % size_of::<u16>() != 0 {
        return None;
    }
    // SAFETY: any initialised `u32`s can be viewed as twice as many `u16`s.
    let units = unsafe { std::slice::from_raw_parts(block.as_ptr().cast::<u16>(), block.len() * 2) };
    let rest = units.get(offset / size_of::<u16>()..).filter(|rest| !rest.is_empty())?;
    Some(&rest[..len.min(rest.len())])
}

/// The leaf certificate's organization out of a finished verification. `None`
/// if it names none or the machine does not trust the certificate.
///
/// # Safety
/// `data` must hold the open state handle of a successful `WinVerifyTrust`.
unsafe fn verified_org(data: &WINTRUST_DATA) -> Result<Option<String>, CouldNotCheck> {
    let provider = WTHelperProvDataFromStateData(data.hWVTStateData);
    if provider.is_null() {
        return Err(CouldNotCheck);
    }
    let signer = WTHelperGetProvSignerFromChain(provider, 0, 0, 0);
    if signer.is_null() {
        return Err(CouldNotCheck);
    }
    let leaf = WTHelperGetProvCertFromChain(signer, 0).as_ref().ok_or(CouldNotCheck)?.pCert;
    if leaf.is_null() {
        return Err(CouldNotCheck);
    }
    Ok(if machine_trusts(leaf, &*signer)? { organization(leaf) } else { None })
}

/// Does the certificate lead to a root trusted by the whole machine?
/// `WinVerifyTrust` also accepts the current user's own roots, and a stealer
/// running as that user could add one and sign itself as any vendor.
///
/// # Safety
/// `leaf` must be a valid certificate belonging to `signer`.
unsafe fn machine_trusts(leaf: *const CERT_CONTEXT, signer: &CRYPT_PROVIDER_SGNR) -> Result<bool, CouldNotCheck> {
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
        return Err(CouldNotCheck);
    }
    // Dates and usage were already settled by `WinVerifyTrust`.
    let broken = CERT_TRUST_IS_UNTRUSTED_ROOT | CERT_TRUST_IS_PARTIAL_CHAIN | CERT_TRUST_IS_NOT_SIGNATURE_VALID;
    let trusted = (*chain).TrustStatus.dwErrorStatus & broken == 0;
    CertFreeCertificateChain(chain);
    Ok(trusted)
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
            // Discord keeps its program in a folder named after the version.
            .flat_map(|exe| match (exe.exists(), exe.parent().and_then(Path::parent), exe.file_name()) {
                (false, Some(root), Some(name)) => std::fs::read_dir(root)
                    .map(|dir| dir.flatten().map(|e| e.path().join(name)).collect())
                    .unwrap_or_default(),
                _ => vec![exe],
            })
            .find(|exe| exe.exists());
        if found.is_none() {
            note(&format!("SKIPPED: {sub} is not installed on this machine"));
        }
        found
    }

    #[track_caller]
    fn check_browser(sub: &str, org: &str) {
        let Some(exe) = installed(sub) else { return };
        note(&format!("checking the signature of {}: {:?}", exe.display(), check(&exe, org)));
        assert_eq!(signer_org(&exe).as_deref(), Some(org), "{}", exe.display());
        // Another vendor's file: its version data is never parsed.
        let stranger = Signature { org: org.into(), product: String::new(), original_name: String::new() };
        assert_eq!(check(&exe, "Someone Else"), Check::Signed(stranger));
        // The whole path from a process to a verdict, twice to use the cache.
        // This also fails if the version resource is not what the table expects.
        let mut trust = Trust::with_peers(&nothing(), &[]);
        assert!(trust.is_trusted(std::process::id(), "x", Some(&exe)));
        assert!(trust.is_trusted(std::process::id(), "x", Some(&exe)));

        // The same file with one byte changed is no longer signed by anyone.
        let dir = tempfile::tempdir().unwrap();
        let altered = dir.path().join("altered.exe");
        let mut bytes = std::fs::read(&exe).unwrap();
        let middle = bytes.len() / 2;
        bytes[middle] ^= 0xff;
        std::fs::write(&altered, bytes).unwrap();
        assert_eq!(check(&altered, org), Check::Unsigned);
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
        check_browser(r"Programs\Opera GX\opera.exe", "Opera Norway AS");
        check_browser(r"Discord\app-0\Discord.exe", "Discord Inc.");
    }

    /// A version resource entry: its header, name, value and children, each
    /// aligned to four bytes. `value_len` is written as given, true or not.
    fn entry(name: &str, value_len: u16, is_text: u16, value: &[u16], children: &[Vec<u16>]) -> Vec<u16> {
        let align = |v: &mut Vec<u16>| if v.len() % 2 == 1 { v.push(0) };
        let mut out = vec![0, value_len, is_text];
        out.extend(name.encode_utf16().chain(Some(0)));
        align(&mut out);
        out.extend(value);
        for child in children {
            align(&mut out);
            out.extend(child);
        }
        out[0] = out.len() as u16 * 2;
        out
    }

    /// A version resource whose ProductName claims `claimed` units, followed by
    /// memory that is not part of it. Returns it with the resource's length.
    fn crafted(claimed: u16, translation_len: u16) -> (Vec<u32>, usize) {
        let product = entry("ProductName", claimed, 1, &[u16::from(b'P'); 9], &[]);
        let table = entry("040904b0", 0, 1, &[], &[product]);
        let strings = entry("StringFileInfo", 0, 1, &[], &[table]);
        let var = entry("VarFileInfo", 0, 1, &[], &[entry("Translation", translation_len, 0, &[0x0409, 0x04b0], &[])]);
        let mut units = entry("VS_VERSION_INFO", 0, 0, &[], &[var, strings]);
        if units.len() % 2 == 1 {
            units.push(u16::from(b'P'));
        }
        let mut block: Vec<u32> = units.chunks(2).map(|c| u32::from(c[0]) | u32::from(c[1]) << 16).collect();
        let len = block.len();
        block.resize(len + 40_000, u32::from(b'X') << 16 | u32::from(b'X'));
        (block, len)
    }

    #[test]
    fn a_lying_version_resource_is_not_read_past_its_end() {
        let (block, len) = crafted(9, 4);
        assert_eq!(strings_in(&block[..len]).0, "P".repeat(9), "the crafted block is well formed");
        for (claimed, translation_len) in [(u16::MAX, 4), (u16::MAX, u16::MAX), (9, u16::MAX), (9, 2), (0, 0)] {
            let (block, len) = crafted(claimed, translation_len);
            let (product, original) = strings_in(&block[..len]);
            assert!(!product.contains('X') && product.len() <= 10, "read {} units", product.len());
            assert_eq!(original, "");
        }
    }

    #[test]
    fn pointers_are_kept_inside_the_block() {
        let block = [0x0002_0001u32, 0x0004_0003];
        let start = block.as_ptr().cast::<u16>();
        assert_eq!(units_in(&block, start, 2), Some(&[1u16, 2][..]));
        assert_eq!(units_in(&block, start.wrapping_add(3), 65_535), Some(&[4u16][..]));
        assert_eq!(units_in(&block, start, usize::MAX).map(<[u16]>::len), Some(4));
        assert_eq!(units_in(&block, start, 0), Some(&[][..]));
        // At the end, past it, before it, misaligned, null.
        assert_eq!(units_in(&block, start.wrapping_add(4), 1), None);
        assert_eq!(units_in(&block, start.wrapping_add(100), 1), None);
        assert_eq!(units_in(&block, start.wrapping_sub(1), 1), None);
        assert_eq!(units_in(&block, start.wrapping_byte_add(1), 1), None);
        assert_eq!(units_in(&block, std::ptr::null(), 1), None);
        assert_eq!(units_in(&[], start, 1), None);
    }

    #[test]
    fn only_a_real_negative_verdict_means_unsigned() {
        use windows_sys::Win32::Foundation::{CRYPT_E_FILE_ERROR, E_OUTOFMEMORY, TRUST_E_PROVIDER_UNKNOWN, TRUST_E_SYSTEM_ERROR};
        for status in [TRUST_E_NOSIGNATURE, TRUST_E_BAD_DIGEST, CERT_E_UNTRUSTEDROOT, CERT_E_CHAINING, CERT_E_REVOKED] {
            assert!(is_negative(status, 0), "{status:#x}");
        }
        for status in [TRUST_E_SYSTEM_ERROR, TRUST_E_PROVIDER_UNKNOWN, CRYPT_E_FILE_ERROR, E_OUTOFMEMORY] {
            assert!(!is_negative(status, 0), "{status:#x}");
        }
        // "No signature" can also mean that looking for one failed.
        assert!(!is_negative(TRUST_E_NOSIGNATURE, ERROR_SHARING_VIOLATION));
        assert!(!is_negative(TRUST_E_NOSIGNATURE, ERROR_NOT_ENOUGH_MEMORY));
        assert!(is_negative(TRUST_E_NOSIGNATURE, TRUST_E_NOSIGNATURE as u32));
    }

    #[test]
    fn unsigned_is_told_apart_from_unreadable() {
        use std::os::windows::fs::OpenOptionsExt;
        let me = std::env::current_exe().unwrap();
        assert_eq!(check(&me, ""), Check::Unsigned);
        assert_eq!(signer_org(&me), None);
        assert_eq!(check(Path::new(r"C:\no\such\file.exe"), ""), Check::Unchecked);

        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("locked.exe");
        std::fs::write(&exe, b"x").unwrap();
        let _lock = std::fs::OpenOptions::new().read(true).share_mode(0).open(&exe).unwrap();
        assert_eq!(check(&exe, ""), Check::Unchecked);
    }
}
