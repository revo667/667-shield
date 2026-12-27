//! Start a copy under a one-use standard account. Never fall back to the caller.
use anyhow::{ensure, Result};
use std::path::Path;

pub fn launch(path: &Path) -> Result<()> {
    ensure!(path.is_absolute(), "Tam dosya yolu gerekli.");
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    ensure!(
        matches!(ext.as_str(), "exe" | "jar"),
        "Yalnızca .exe ve .jar dosyaları açılabilir."
    );
    #[cfg(windows)]
    return win::run(path, &ext);
    #[cfg(not(windows))]
    anyhow::bail!("Güvenli Aç yalnızca Windows'ta kullanılabilir.")
}

#[cfg(windows)]
mod win {
    use super::*;
    use anyhow::Context;
    use std::os::windows::{
        ffi::OsStrExt,
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    };
    use std::{
        fs::{self, File, OpenOptions},
        io,
        path::PathBuf,
        ptr::{null, null_mut},
    };
    use windows_sys::{
        core::w,
        Win32::{
            Foundation::{LocalFree, ERROR_ACCESS_DENIED, HANDLE},
            NetworkManagement::NetManagement::*,
            Security::{Authorization::*, *},
            Storage::FileSystem::*,
            System::Threading::*,
        },
    };

    fn check(ok: i32) -> io::Result<()> {
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
    fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
        s.as_ref().encode_wide().chain([0]).collect()
    }

    struct Account {
        name: Vec<u16>,
        password: [u16; 37],
        created: bool,
    }
    impl Account {
        fn create() -> Result<Self> {
            // Avoid domain account creation on domain controllers.
            let mut server = null_mut();
            unsafe {
                let code = NetServerGetInfo(null(), 101, &mut server);
                ensure!(code == 0, "Bilgisayar rolü belirlenemedi ({code}).");
                let flags = (*server.cast::<SERVER_INFO_101>()).sv101_type;
                NetApiBufferFree(server.cast());
                ensure!(
                    flags & (SV_TYPE_DOMAIN_CTRL | SV_TYPE_DOMAIN_BAKCTRL) == 0,
                    "Etki alanı denetleyicisi desteklenmiyor."
                );
            }
            let mut random = [0u8; 40];
            getrandom::getrandom(&mut random)
                .map_err(|_| anyhow::anyhow!("Rastgele veri alınamadı."))?;
            let name = format!(
                "667oyun-{:012x}",
                u64::from_le_bytes(random[..8].try_into().unwrap()) >> 16
            );
            let mut user = Self {
                name: wide(name),
                password: [0; 37],
                created: false,
            };
            for (dst, src) in user.password.iter_mut().zip(random[8..].iter()) {
                *dst = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"
                    [(src & 63) as usize] as u16;
            }
            user.password[32..36].copy_from_slice(&[65, 97, 51, 33]); // policy classes
            random.fill(0);
            let info = USER_INFO_1 {
                usri1_name: user.name.as_mut_ptr(),
                usri1_password: user.password.as_mut_ptr(),
                usri1_priv: USER_PRIV_USER,
                usri1_flags: UF_SCRIPT | UF_NORMAL_ACCOUNT,
                ..Default::default()
            };
            let code = unsafe { NetUserAdd(null(), 1, (&raw const info).cast(), null_mut()) };
            ensure!(code == 0, "Geçici hesap oluşturulamadı ({code}).");
            user.created = true;
            Ok(user)
        }
        fn remove(&mut self) -> Result<()> {
            if self.created {
                let code = unsafe { NetUserDel(null(), self.name.as_ptr()) };
                ensure!(code == 0, "Geçici hesap silinemedi ({code}).");
                self.created = false;
            }
            Ok(())
        }
        fn sid(&self) -> Result<String> {
            let mut buf = null_mut();
            let mut text = null_mut();
            // NetUserGetInfo owns the SID until NetApiBufferFree.
            unsafe {
                let code = NetUserGetInfo(null(), self.name.as_ptr(), 23, &mut buf);
                ensure!(code == 0, "Hesap bilgisi alınamadı ({code}).");
                let info = &*buf.cast::<USER_INFO_23>();
                let result = check(ConvertSidToStringSidW(info.usri23_user_sid, &mut text));
                NetApiBufferFree(buf.cast());
                result?;
                let mut n = 0;
                while *text.add(n) != 0 {
                    n += 1;
                }
                let sid = String::from_utf16(std::slice::from_raw_parts(text, n));
                LocalFree(text.cast());
                Ok(sid?)
            }
        }
    }
    impl Drop for Account {
        fn drop(&mut self) {
            for word in &mut self.password {
                unsafe { std::ptr::write_volatile(word, 0) };
            }
            let _ = self.remove();
        }
    }

    // Only administrators can change the staged image or plant adjacent DLLs.
    struct Stage {
        dir: PathBuf,
        file: PathBuf,
        deferred: bool,
    }
    impl Stage {
        fn create(user: &Account, ext: &str) -> Result<Self> {
            let dir = crate::winaudit::protected_state_dir()?
                .join(String::from_utf16(&user.name[..user.name.len() - 1])?);
            let acl = wide(format!(
                "O:BAG:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;GRGX;;;{})",
                user.sid()?
            ));
            let mut sd = null_mut();
            unsafe {
                check(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    acl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    null_mut(),
                ))?;
                let sa = SECURITY_ATTRIBUTES {
                    nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                    lpSecurityDescriptor: sd,
                    bInheritHandle: 0,
                };
                let result = check(CreateDirectoryW(wide(&dir).as_ptr(), &sa));
                LocalFree(sd);
                result?;
            }
            Ok(Self {
                file: dir.join(format!("game.{ext}")),
                dir,
                deferred: false,
            })
        }
    }
    impl Drop for Stage {
        fn drop(&mut self) {
            if !self.deferred {
                let _ = fs::remove_file(&self.file);
                let _ = fs::remove_dir(&self.dir);
            }
        }
    }
    struct Revert;
    impl Drop for Revert {
        fn drop(&mut self) {
            if unsafe { RevertToSelf() } == 0 {
                std::process::abort()
            }
        }
    }
    fn token(process: HANDLE) -> Result<OwnedHandle> {
        let mut raw = null_mut();
        unsafe {
            check(OpenProcessToken(
                process,
                TOKEN_QUERY | TOKEN_DUPLICATE,
                &mut raw,
            ))?;
            Ok(OwnedHandle::from_raw_handle(raw))
        }
    }

    // Open with the linked standard token, never reopen the source elevated.
    fn source(path: &Path) -> Result<File> {
        let raw = path.to_str().context("Dosya adı geçersiz.")?;
        ensure!(
            raw.as_bytes().get(1) == Some(&b':')
                && raw.as_bytes()[0].is_ascii_alphabetic()
                && !raw[2..].contains(':'),
            "Yerel dosya seçin."
        );
        let own = token(unsafe { GetCurrentProcess() })?;
        let mut linked = TOKEN_LINKED_TOKEN::default();
        let mut len = 0;
        let _linked = unsafe {
            check(GetTokenInformation(
                own.as_raw_handle(),
                TokenLinkedToken,
                (&raw mut linked).cast(),
                size_of::<TOKEN_LINKED_TOKEN>() as u32,
                &mut len,
            ))
            .context("Standart kullanıcı belirteci bulunamadı.")?;
            let handle = OwnedHandle::from_raw_handle(linked.LinkedToken);
            check(ImpersonateLoggedOnUser(handle.as_raw_handle()))?;
            handle
        };
        let _revert = Revert;
        let mut file = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        unsafe {
            check(GetFileInformationByHandle(file.as_raw_handle(), &mut info))?;
            ensure!(
                GetFileType(file.as_raw_handle()) == FILE_TYPE_DISK,
                "Normal dosya gerekli."
            );
        }
        ensure!(
            info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) == 0
                && info.nNumberOfLinks == 1,
            "Bağlantılı dosya reddedildi."
        );
        let mut final_name = [0u16; 32768];
        let n = unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle(),
                final_name.as_mut_ptr(),
                final_name.len() as u32,
                0,
            )
        } as usize;
        ensure!(
            n > 0
                && n < final_name.len()
                && String::from_utf16(&final_name[..n])?.eq_ignore_ascii_case(&format!(r"\\?\{raw}")),
            "Yönlendirilmiş dosya yolu reddedildi."
        );
        ensure!(
            file.metadata()?.len() <= 512 * 1024 * 1024,
            "Dosya 512 MiB sınırını aşıyor."
        );
        use io::{Read, Seek};
        let mut magic = [0u8; 2];
        file.read_exact(&mut magic)?;
        let expected = if raw.to_ascii_lowercase().ends_with(".exe") {
            b"MZ"
        } else {
            b"PK"
        };
        ensure!(&magic == expected, "Dosya içeriği uzantıyla eşleşmiyor.");
        file.rewind()?;
        Ok(file)
    }
    fn verify(process: HANDLE, secrets: &[PathBuf]) -> Result<()> {
        ensure!(!secrets.is_empty(), "Sınanacak profil bulunamadı.");
        let token = token(process)?;
        let mut elevation = TOKEN_ELEVATION::default();
        let mut len = 0;
        unsafe {
            check(GetTokenInformation(
                token.as_raw_handle(),
                TokenElevation,
                (&raw mut elevation).cast(),
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut len,
            ))?;
            ensure!(elevation.TokenIsElevated == 0, "Yetkili hesap reddedildi.");
            check(ImpersonateLoggedOnUser(token.as_raw_handle()))?;
        }
        let _revert = Revert;
        for path in secrets {
            let opened = OpenOptions::new()
                .read(true)
                .access_mode(FILE_READ_DATA)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                .open(path);
            ensure!(
                matches!(opened,Err(ref e) if e.raw_os_error()==Some(ERROR_ACCESS_DENIED as i32)),
                "Profil yalıtımı doğrulanamadı. Program başlatılmadı."
            );
        }
        Ok(())
    }
    fn java() -> Result<PathBuf> {
        let base = crate::browser_shield::WinDirs::current().program_files;
        ensure!(!base.is_empty(), "Program Files bulunamadı.");
        let pf = Path::new(&base);
        ["Java", "Eclipse Adoptium", "Microsoft", "Zulu", "BellSoft", "Amazon Corretto"]
            .into_iter()
            .filter_map(|vendor| fs::read_dir(pf.join(vendor)).ok())
            .flatten()
            .flatten()
            .map(|e| e.path().join(r"bin\javaw.exe"))
            .filter(|p| p.is_file())
            .max()
            .context("Program Files altında Java bulunamadı.")
    }
    pub fn run(path: &Path, ext: &str) -> Result<()> {
        ensure!(crate::platform::is_elevated(), "Yönetici izni gerekli.");
        // Discovery uses environment variables. Refuse fabricated profile roots.
        use windows_sys::Win32::UI::Shell::{FOLDERID_LocalAppData, FOLDERID_RoamingAppData};
        for (key, folder) in [
            ("LOCALAPPDATA", FOLDERID_LocalAppData),
            ("APPDATA", FOLDERID_RoamingAppData),
        ] {
            let actual = crate::browser_shield::known_folder(&folder);
            let configured = std::env::var_os(key).context("Profil klasörü bulunamadı.")?;
            ensure!(
                !actual.is_empty()
                    && configured
                        .to_str()
                        .is_some_and(|c| c.eq_ignore_ascii_case(&actual)),
                "Profil yolu doğrulanamadı."
            );
        }
        let mut input = source(path)?;
        let secrets: Vec<_> = crate::browsers::detect_installed()
            .into_iter()
            .flat_map(|b| b.secret_files)
            .collect();
        ensure!(
            !secrets.is_empty(),
            "Sınanacak tarayıcı veya Discord dosyası bulunamadı."
        );
        let mut account = Account::create()?;
        let mut stage = Stage::create(&account, ext)?;
        io::copy(&mut input, &mut File::create_new(&stage.file)?)?;
        let (program, args) = if ext == "jar" {
            (java()?, format!(r#" -jar "{}""#, stage.file.display()))
        } else {
            (stage.file.clone(), String::new())
        };
        let mut cmd = wide(format!(r#""{}"{args}"#, program.display()));
        let startup = STARTUPINFOW {
            cb: size_of::<STARTUPINFOW>() as u32,
            ..Default::default()
        };
        let mut child = PROCESS_INFORMATION::default();
        unsafe {
            check(CreateProcessWithLogonW(
                account.name.as_ptr(),
                w!("."),
                account.password.as_ptr(),
                0,
                wide(&program).as_ptr(),
                cmd.as_mut_ptr(),
                CREATE_SUSPENDED,
                // CreateProcessWithLogonW builds the named account's
                // environment on NULL, never a copy of the caller's.
                null(),
                wide(&stage.dir).as_ptr(),
                &startup,
                &mut child,
            ))?;
            let process = OwnedHandle::from_raw_handle(child.hProcess);
            let thread = OwnedHandle::from_raw_handle(child.hThread);
            let result = verify(process.as_raw_handle(), &secrets)
                .and_then(|_| account.remove())
                .and_then(|_| {
                    // Java opens the copy after startup, so remove at reboot.
                    for path in [&stage.file, &stage.dir] {
                        check(MoveFileExW(
                            wide(path).as_ptr(),
                            null(),
                            MOVEFILE_DELAY_UNTIL_REBOOT,
                        ))?;
                    }
                    stage.deferred = true;
                    ensure!(
                        ResumeThread(thread.as_raw_handle()) == 1,
                        "Program başlatılamadı."
                    );
                    Ok(())
                });
            if result.is_err() {
                TerminateProcess(process.as_raw_handle(), 1);
            }
            result
        }
    }

    // Only on a hosted, disposable Windows runner. No real user profile,
    // secret, or untrusted executable is involved. No reboot cleanup.
    #[test]
    fn temporary_account_cannot_read_private_profile() -> Result<()> {
        if std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true")
            || std::env::var("RUNNER_ENVIRONMENT").as_deref() != Ok("github-hosted")
        {
            eprintln!("Skipped: requires a disposable GitHub-hosted runner.");
            return Ok(());
        }
        let tmp = tempfile::tempdir()?;
        let private = tmp.path().join("Default");
        crate::winaudit::protect_state_dir(&private)?;
        let cookie = private.join("Cookies");
        fs::write(&cookie, b"fake cookie")?;
        let mut user = Account::create()?;
        let stage = Stage::create(&user, "exe")?;
        let app = Path::new(&crate::browser_shield::WinDirs::current().system_root)
            .join(r"System32\whoami.exe");
        io::copy(&mut File::open(app)?, &mut File::create_new(&stage.file)?)?;
        let startup = STARTUPINFOW {
            cb: size_of::<STARTUPINFOW>() as u32,
            ..Default::default()
        };
        let mut child = PROCESS_INFORMATION::default();
        unsafe {
            check(CreateProcessWithLogonW(
                user.name.as_ptr(),
                w!("."),
                user.password.as_ptr(),
                0,
                wide(&stage.file).as_ptr(),
                null_mut(),
                CREATE_SUSPENDED,
                null(),
                wide(&stage.dir).as_ptr(),
                &startup,
                &mut child,
            ))?;
            let process = OwnedHandle::from_raw_handle(child.hProcess);
            let _thread = OwnedHandle::from_raw_handle(child.hThread);
            let protected = verify(process.as_raw_handle(), &[cookie]);
            let exposed = verify(process.as_raw_handle(), std::slice::from_ref(&stage.file));
            check(TerminateProcess(process.as_raw_handle(), 1))?;
            WaitForSingleObject(process.as_raw_handle(), 5000);
            user.remove()?;
            protected?;
            ensure!(exposed.is_err(), "must reject a readable file");
        }
        Ok(())
    }
}
